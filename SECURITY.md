# Security notes

## The network guarantee

zkminer serves a permissionless market: anyone can register a program in the
ProgramRegistry (with the URLs its ELF is downloaded from) and post a job for it. So a miner
follows URLs that strangers chose. A malicious requester would aim them at the miner's own
network — a service on loopback, the LAN, the cloud metadata endpoint, the miner's own public
address, a neighbour on its link, an internal DNS name — and could have a guest commit what
came back to a public journal.

**A regular miner never connects to anything that is not on the public internet on a
requester's behalf.** Private access exists only behind the default-off developer setting
`[dev] private_network`, described below.

Every connection a requester can cause goes through one guard
(`crates/zkminer-netguard`). In the default (public) mode:

- **Only globally routable unicast addresses** are connected to (`is_global`). Refused:
  `0/8`, RFC 1918, CGNAT `100.64/10` (which holds Alibaba's metadata address), loopback,
  link-local `169.254/16` (cloud metadata), `192.0.0/24`, the TEST-NETs, benchmarking,
  multicast, `240/4`, Azure's `168.63.129.16`, the AMT relay anycast `192.52.193.0/24` and the
  AS112 anycast sinks `192.31.196.0/24` and `192.175.48.0/24`; on IPv6 everything outside
  `2000::/3` (loopback, ULA `fc00::/7` with AWS's `fd00:ec2::254`, link-local, site-local,
  multicast, discard, SRv6), documentation, 6to4, Teredo and **all of the IETF block
  `2001::/23`**, IANA's globally reachable assignments in it included: the PCP, TURN and
  DNS-SD SRP anycast addresses in `2001:1::/32`, AMT's relay anycast `2001:3::/32` and
  AS112-v6 `2001:4:112::/48` (the nearest instance of an anycast service may be a box on your
  own network), the Direct Delegation AS112 block `2620:4f:8000::/48` (the twin of
  `192.175.48.0/24`), and the ORCHIDv2 and DRIP identifier prefixes (`2001:20::/28`,
  `2001:30::/28`), which are not locators. Every entry of IANA's two special-purpose address
  registries is refused (a unit test walks them). An
  IPv6 address that carries an IPv4 one (mapped, SIIT, the well-known NAT64 prefix, and a
  **network-specific NAT64 prefix** — RFC 6052, any /32 to /96 a network picks for its
  translator) is judged by that IPv4 address, which the translator would connect to from its
  own IPv4 side; IPv4-compatible addresses are refused. The network-specific prefix is learned
  per network by asking the host's own DNS servers for `ipv4only.arpa` (RFC 7050: a DNS64
  resolver answers under its prefix; the servers in use first, those of a family the host does
  not route skipped), at startup, at once whenever the uplink changes, every 15 seconds while a
  host with IPv6 and no IPv4 route has found none, and every 5 minutes; also from a router
  advertisement's PREF64 option (RFC 8781: macOS's configuration daemon, and on Linux the
  advertisements the kernel processes, from the IPv6 default gateway only; Windows offers no way
  to read them); or named in `[egress] nat64_prefixes`, which are always in force. Windows 11's
  own CLAT takes the prefix from those advertisements, so a Windows host behind a CLAT (an
  IPv4 address in `192.0.0.0/29`, as Windows' CLAT numbers itself) that knows no prefix refuses
  every IPv6 destination until `[egress] nat64_prefixes` names it (`netsh interface clat show
  instance` shows it) or its DNS servers reveal one; IPv4 destinations still go out through the
  CLAT. The guard cannot read which prefix the CLAT itself uses (Windows gives no interface to its
  PREF64 or CLAT setting), so any prefix in force lifts that refusal, one learned from DNS64
  included: where the network's DNS64 names another prefix than its routers' PREF64 (or a forger
  on the path answers `ipv4only.arpa`), `<CLAT prefix>::<private IPv4>` is judged as an ordinary
  address again. Only a configured `nat64_prefixes` entry, the one `netsh` shows, closes that. A
  DNS answer reveals a prefix only where
  both of `ipv4only.arpa`'s addresses sit under it, at most two per answer; a router names at
  most four; learned prefixes are kept per network and source and synthesized with only on the
  network they were learned on (every one is still refused). A source that names more, or a
  prefix that cannot be held, refuses every IPv6 destination on that network. Until the round
  for a new network has finished, a host with IPv6 and no IPv4 route refuses every IPv6
  destination (an address under a prefix not learned yet can carry a private IPv4 one). Deny CIDRs and the host's prefixes match every such spelling too
  (`64:ff9b::808:808/128` denies `8.8.8.8`, and a deny of `64:ff9b::/64` holds the addresses it
  holds as written).
- **Not this host, not its neighbours, not its site.** Refused, whatever the spelling:
  - the host's own addresses, **including its public address behind NAT**: at startup and
    every 5 minutes the miner asks fixed reflectors which address its query came from
    (`o-o.myaddr.l.google.com` TXT, asked of Google's authoritative `ns1.google.com`;
    `whoami.cloudflare` CH TXT, asked of `1.1.1.1`; and Cloudflare's `/cdn-cgi/trace` over
    HTTPS at `1.1.1.1`, an IP literal whose certificate is verified for that address), each over
    IPv4 and over IPv6, and refuses every address any reports (a warning says when they
    disagree). The names and servers are compiled in: nothing a requester sends chooses them,
    and an answer can only add an address to refuse. An address is **confirmed** when the HTTPS
    reflector reports it (a box that intercepts DNS cannot forge that answer) or both DNS
    reflectors report it alike — unless the HTTPS reflector's TCP connection was made but TLS or
    its answer failed (something on the path answers for `1.1.1.1`, and could answer the DNS
    queries alike too: then DNS confirms nothing for that family), and a DNS answer that is one
    of the host's own DNS servers (an intercepting resolver reporting itself) confirms nothing
    either. A confirmation lasts 10 minutes (two discovery rounds): a family no round has
    confirmed for that long is unknown again (a round in which only one reflector answered, with
    an address already confirmed, leaves the confirmation as it was; a family whose round failed
    or confirmed nothing is asked again 15 seconds later, whatever the other family's round
    gave). Discovery also runs again at once when the host's
    uplink changes (its default routes, or the interface its internet traffic leaves by; and the
    router behind them: on Linux and Windows each default gateway's link-layer address from the
    neighbour table (`GetIpNetTable2` on Windows), on macOS the configuration daemon's network
    signature, so two networks whose routers have the same address are two uplinks; on Linux and
    Windows a link that went down and up again (Linux's carrier changes; on Windows each
    connect or disconnect of the uplink's interface the miner was notified of) is another
    uplink too, and a gateway whose address was known and that has no neighbour entry refuses
    its family until it resolves), and until it has, nothing confirmed on the old uplink counts.
    Only a confirmed address gives its IPv6 site (below), so one forged answer cannot refuse
    someone else's whole site. Facts
    read while the first discovery runs wait for it. `[egress] public_addresses` states the
    public addresses instead (or as well); `[egress] discover_public_addresses = false` turns the
    queries off, and then `public_addresses` must name an address of every family the host
    routes or the miner does not start;
  - **fail closed:** for every address family the host routes (has a default route for), a
    public address must be **known** — confirmed by discovery, or stated in `[egress]
    public_addresses` — or **no requester connection goes out over that family**: behind NAT,
    a destination at the unknown address would reach this host or its router by hairpin. The
    miner warns at startup and whenever it changes, `zkminer status` says so, and both name the
    line to add; discovery is retried every 15 seconds meanwhile. On an **IPv6-only host behind
    NAT64**, the IPv4 reflectors are asked at their addresses under the NAT64 prefix in force
    (configured, or learned from the host's DNS64), which reports the translator's own IPv4
    address: refused as the host's own, and until it is known (or an IPv4 address is stated)
    every address under that prefix is refused. A host with IPv4 of its own never connects to an
    IPv6 address that carries an IPv4 one (NAT64, SIIT): there is no translator it needs, and
    one it reached could hairpin;
  - **every address a `local`, `broadcast` or `anycast` route delivers to the host itself**, in
    any routing table: an AnyIP range (`ip route add local 185.199.108.0/24 dev lo`, as
    freebind, anycast and IPv6-proxy hosts install) is this host though no interface carries it.
    A `local` route of length `/0` (a transparent proxy's catch-all, which only a `fwmark` rule
    consults) is left alone; shorter local routes (`/1` to `/4`) refuse what they hold, and if
    they leave no public address at all the miner refuses to start and says why;
  - every network the host is connected to: each interface's network under its netmask, a
    point-to-point peer, and **every on-link route** (no gateway, not on loopback, not a
    default route) from the routing table, so a DHCPv6 host (a /128 address whose /64 is only
    a route), an IPv4 /32 with its subnet as a route, and WireGuard, Docker or VPN networks are
    covered;
  - **any destination whose route is not the default path.** Every routing table and every
    policy-routing rule (`ip rule`) is read (netlink, no privileges needed), each rule for the
    miner's own connections (firewall mark 0, its uid, input interface `lo`, no output
    interface, TCP). The default routes are those of the **ordinary tables**, the ones a rule
    with no destination selector sends every such connection to (`main` on a stock host; a
    wg-quick or Mullvad table reached by `not fwmark` too); a default route of any other table
    — a VPN table only a `from` or `to` rule reaches — is not one, and its gateway does not make
    other routes default-path. For a destination, the routes holding it with the longest
    prefix must all be such a default route (`/0`, or a "split default" no longer than `/4`, as
    full-tunnel VPNs install; with a gateway or without, as on PPPoE) or go through one's own
    gateway (a DHCP option 121 route to a DNS server via your router reaches nothing the
    default route does not). An on-link route, a route on loopback, a route through any other
    gateway (a VPN's pushed company ranges, a static route into a DMZ), in any table, refuses
    it, and so does a destination rule (`ip rule add to 52.95.0.0/16 lookup 100`) into a table
    that is not ordinary, for its whole prefix. On top of that, **the kernel itself is asked**,
    for every address a connection would go to: one unprivileged `RTM_GETROUTE` per
    destination (with the miner's uid, TCP, the connection's destination port, and the "which
    routing entry matched" and "which table matched" flags), which applies every rule exactly,
    port rules included; only a unicast route through a default route's gateway, or a default
    route of an ordinary table, is admitted (a local route, no route, a default route a
    selector picks, an on-link route or another gateway is refused); a default route must also
    be one of the facts' own default routes (its family, gateway and interface), or it is
    refused until the facts, read again at once, hold it (a VPN or a network that came up since
    the facts were read is not admitted on facts that do not know it). For IPv4 it is asked twice,
    as a `connect` does (`ip_route_connect`): once without a source address, which tells the
    source the kernel picks, then with that source; a `from` rule that sends the connection to
    another table than the first lookup used is refused. (IPv6 looks the route up once, matching
    source rules inside that lookup, and is asked once.) Answers are reused for the life of one
    facts snapshot (about a second). On Linux; macOS asks its routing socket instead (below).
    On Windows the routing table is read with
    `GetIpForwardTable2` (one table, no policy rules) and `GetBestRoute2` is asked once per
    destination (Windows does not route by port), judged the same way; interface kinds come from
    `GetIfTable2`, and only a hardware Ethernet, Wi-Fi or mobile-broadband adapter with no VPN
    name counts as physical. Elsewhere every query fails, so a public-mode miner refuses every
    requester connection, and says so at start and in `zkminer status`;
  - **the site around each of the host's global IPv6 addresses**: its enclosing `/32`
    (`[egress] ipv6_site_prefix_len`, 16 to 64), what an organisation (a campus, a company)
    usually holds, whose other networks hold its other machines. This also refuses the rest of
    the host's own ISP's `/32` over IPv6 (a name there that also has an IPv4 address still
    connects over IPv4); an operator whose site is no wider can set 48 or 56. And **the site around each
    global IPv4 address on its interfaces**: its enclosing `/16` (`[egress]
    ipv4_site_prefix_len`, 8 to 32), since a host numbered from public IPv4 space sits in a
    network (a campus, a data centre) whose other subnets the default gateway reaches;
  - **your own network's ranges, where the host cannot see them** (`[egress]
    internal_ranges`, refused like `deny_cidrs`). A host with a global IPv4 address on an
    interface, or whose uplink is not plainly physical, reaches other hosts of its own
    organisation (or a VPN's far side) by the same route as the internet. The uplink is judged
    **fail closed**, against what is known to be physical: every interface a default route of an
    ordinary table goes out of, and the one the kernel sends internet traffic out of, must have
    no kind (a NIC) or be a `bridge`, `bond`, `team`, `vlan`, `macvlan`, `ipvlan`, `veth` or `vrf`.
    Anything else needs the statement: a tunnel (WireGuard, OpenVPN's `tun` and data-channel
    offload `ovpn`/`ovpn-dco`, `tap`, `ipip`, `gre`, `sit`, `vti`, `xfrm`, `bareudp`, `amt`, …), a
    kind nobody listed, and `ppp` unless `/proc/net/pppoe` lists a PPPoE session for every `ppp`
    link (else it is a VPN: L2TP, PPTP, SSTP, openfortivpn). So does a default route in an
    ordinary routing table other than `main` and `default` (a policy-based IPsec client's, such
    as strongSwan's table 220: the IPsec policies themselves are not readable without
    privileges), and a default route through a nexthop object whose interface cannot be read
    (it is resolved with `RTM_GETNEXTHOP`). In public mode such a host **refuses to start**
    until `internal_ranges` lists those ranges (`internal_ranges = []` is the statement that
    there are none), and the error names what applies. The conditions are **judged again with
    every facts snapshot**: when one appears after startup (a VPN that comes up later, a global
    address acquired later) and the config has no statement, **every** requester-caused
    connection is refused until it does or the condition clears; the miner warns once per change
    and `zkminer status` says so;
  - **the DNS servers the host uses**: the `nameserver`s of `/etc/resolv.conf` and of
    systemd-resolved's `/run/systemd/resolve/resolv.conf` (the upstream servers behind its
    `127.0.0.53` stub), which may answer only their own customers.

  These facts are read again once they are a second old, and again before any refusal that
  rests on them. A re-read that fails (a netlink, `getifaddrs` or configuration-daemon error)
  leaves the last good facts in force, without their cached kernel answers, for 2 seconds past
  their one-second life; after that **every requester connection is refused**, naming what
  failed, until a re-read succeeds (tried again at most every 100 ms). One re-read runs at a
  time; other callers wait for it at most 500 ms. The checks run off the async runtime's
  worker threads. **Run the miner on the host's network:** a containerized miner sees only the
  container's interfaces and routes, so use host networking (`--network host`), or list the
  host's networks and addresses in `[egress] deny_cidrs`.
- **Nothing within two hops.** Right before every connection (each hop of the ELF fetch, and
  each connection the witness connector makes), **probes** ask whether the destination is near,
  and it is admitted as far **only on positive evidence (a router past the limit said a probe ran
  out of hops), never on silence**. Three fresh TCP sockets connect at once to the exact address
  and port with hop limits (`IP_TTL` / `IPV6_UNICAST_HOPS`) `N`, `N+1` and `N+2`, `N` being
  `[egress] near_hop_limit` (default 2: the first-hop router and what sits directly behind it),
  each from the source address (and interface) the real connection will use; a round waits at
  most 1.5 s and ends as soon as it is decided, and a second round follows 1 s later only when
  the first decided nothing (8 s at most for the whole decision). No data is ever written; a
  probe that connected is closed with a reset.
  - **Near** (refused): the destination answered (accepted, refused or reset) a probe limited to
    `N` hops or fewer. It is this host's own network: the home router's own global address on
    its WAN side, which many routers serve their admin page, DNS and UPnP on; a NAT router or
    NAT64 translator hairpinning its own public address; a neighbour in the same cloud VPC; the
    far side of a tunnel.
  - **Far** (admitted) only when a probe limited to `t >= N` hops got an ICMP "time exceeded",
    code 0 (IPv4 type 11, ICMPv6 type 3), that the kernel matched to that probe (its addresses,
    ports and initial sequence number), from a unicast, specified sender that is not the
    destination, and the destination answered no probe limited to `t` hops or fewer. Linux and
    Android read it from the socket's error queue (`IP_RECVERR` / `IPV6_RECVERR`,
    `MSG_ERRQUEUE`: the ICMP type, code and offender); macOS as described under "macOS" below.
  - **Everything else refuses** (`could not tell how near ... is`): no answer (a path that
    filters ICMP, or a near host dropping SYNs for a while: a full accept queue, a SYN rate
    limit, a device waking up; refused, never far), any destination unreachable, a "time
    exceeded" with code 1 or sent by the destination itself, an answer only beyond the limit,
    an unreachable whose ICMP message could not be read, inconsistent results, any local error
    (a local firewall's). An answer always outweighs an ICMP error queued for the same probe.

  **The connection that follows** leaves as the probes did: from the same source address, on
  the same interface (macOS `IP_BOUND_IF` / `IPV6_BOUND_IF`; Linux sets `IP_UNICAST_IF` /
  `IPV6_UNICAST_IF`, which a TCP connect does not follow there, measured on kernel 7.0, so on
  Linux the source address and the check once connected pin the path), and on Linux with the
  IPv6 flow label fixed (`IPV6_AUTOFLOWLABEL` off on the probes and the connection), but from a
  new local port. It does not reuse the far probe's port (the owner's decision after the S3
  review): stateful home or carrier-grade NATs keep the probe's session and drop a second SYN on the
  probe's 4-tuple (measured on this project's own IPv4 home path: every connection that reused the
  probe's port timed out, a new port connected at once). So a per-connection
  multi-WAN balancer that routes connections over unequal paths can send the connection another
  way than its probe (a documented residual, as before the S3 review). A far verdict is not
  remembered for other connections: every connection is decided afresh. At most two rounds at a time per address
  family, started at most six in a burst and three a second (one token per round of three
  probes: each router expires at most one of them, so its ICMP load is that of a single probe),
  first come first served; a name's addresses one after another per family (the two families
  at once, a family given up after two decisions that could not tell) until one of each family
  passes; and an IPv4-mapped destination is probed as its IPv4 address. Unprivileged;
  developer mode sends no probe.

  **What "within two hops" means, and what the far verdict assumes.** A hop is a router that
  decrements the hop count: "within `N` hops" is `N - 1` such routers before the destination,
  and a "time exceeded" proves only that the probe's own path crossed that many. The far verdict
  holds under four assumptions: (1) no party that sees the probe's SYN forges ICMP (root on a
  near host, an on-path or on-link attacker: **a hostile LAN gets no protection from this
  check**, as from any distance test); (2) routers send "time exceeded" only for packets they
  forward (RFC 1812 5.3.1), not for their own addresses reached through policy routing or a VRF
  leak; (3) the real connection follows the probe's path (the pin above; a stateless per-packet
  balancer, a transient loop or a route change in between can still break it); (4) the
  kernel's matching of the ICMP error to the probe (on macOS through a private `TCP_INFO`
  layout). A box that routes and hides a hop (a second NAT router behind the ISP's, a VPN, a
  userspace NAT64, a hypervisor's NAT that routes the guest's packets) moves the limit: at
  `near_hop_limit` 2 it then does not reach the ISP's first box. A NAT that re-creates each
  connection from the host instead (the NAT mode of desktop hypervisors such as VirtualBox,
  VMware Workstation or Fusion and Parallels Desktop) answers every probe itself, at any hop
  limit: every destination is near, and every requester connection is refused, at any
  `near_hop_limit`; give such a virtual machine a bridged adapter. `zkminer doctor` runs the
  decision on the real path (to the `[chain] rpc_url` endpoint's public address, then, only with
  public-address discovery on, to `1.1.1.1:443` and `8.8.8.8:443`) and says which case the host
  is in (two well-known resolvers alone, both near, could also be a firewall that resets them).
  Paths whose first hops send no "time exceeded" refuse every destination. **On Windows**
  TCP does not end a connect on a router's Time Exceeded (measured on Windows 11 with
  `TCP_FAIL_CONNECT_ON_ICMP_ERROR` / `TCP_ICMP_ERROR_INFO`: every hop-limited SYN to a public
  host times out, though `tracert` shows the routers answer). So beside each hop-limited SYN the
  check sends an ICMP echo of the same hop limit, to the same destination, from the same source
  address, through the ICMP API (`IcmpSendEcho2Ex` / `Icmp6SendEcho2`: unprivileged, the kernel
  matches the reply to the request). An echo the destination answers is an answer at its hop
  limit (near); a router's Time Exceeded for the echo at hop limit `N` or more is far evidence
  only where the SYN of the same hop limit got no answer, and nothing answered at that hop limit
  or below. What this adds to the assumptions above: a router that expires the echo but forwards
  the SYN of the same hop limit to a near destination that drops it silently, while the real
  connection gets through. Each SYN sets `TCP_FAIL_CONNECT_ON_ICMP_ERROR`, documented from
  Windows 10 version 2004 (build 19041): on an older Windows (LTSC 2019, Server 2019 or 2016)
  no probe can be sent, so every requester connection is refused and no job whose ELF must be
  downloaded is claimed; the miner says so at start, in `zkminer doctor` and in `zkminer status`,
  naming the build. Developer mode (`[dev]
  private_network`) is no substitute on a shared market, the Hemi testnet included: it lets
  every requester reach this host's network (below). See "The near-hop probe's own limits" below and
  [docs/netguard-hardening.md](docs/netguard-hardening.md), "Near-hop rule: positive evidence".
- **Host-name hygiene** before any lookup: single-label names, `localhost` and `*.localhost`,
  and names under `local`, `internal` (`metadata.google.internal`), `lan`, `home`, `arpa`
  (`home.arpa`), `corp`, `intranet`, `private`, `localdomain`, `svc`, `consul`, `test`,
  `invalid`, `example`, `onion`, `alt`, `mail`, `workgroup`, `internal.cloudapp.net` and
  `metadata.goog` are refused, as are trailing dots, non-ASCII names (write them in their
  `xn--` form), and IP addresses written other than as four decimal octets (`2130706433`,
  `0x7f.1`, `0177.0.0.1`, `127.1`). The full list is `INTERNAL_SUFFIXES` in
  `crates/zkminer-netguard/src/host.rs`.
- **Requester names never reach this host's resolver.** The system resolver answers from
  `/etc/hosts`, NSS modules and the local stub, which forwards to the LAN's, the company's or
  the ISP's resolver, whose split-horizon zones answer internal names. So every name a requester
  chooses — a storage URI's host, a redirect's, and the fixed IPFS and Arweave gateways' — is
  resolved by netguard's own **DNS-over-HTTPS** client (rustls, compiled-in roots) at public
  resolvers addressed by IP literal: Cloudflare (`1.1.1.1`, `2606:4700:4700::1111`, `1.0.0.1`),
  Google (`8.8.8.8`, `2001:4860:4860::8888`, `8.8.4.4`) and Quad9 (`9.9.9.9`, `2620:fe::fe`),
  tried in turn, or the operator's `[egress] doh_resolvers` (https URLs whose host is a public
  IP literal). Each query asks the resolver not to pass on this host's subnet (EDNS Client
  Subnet, source prefix 0); only the name's own records and its `CNAME` chain are read. On an
  IPv6-only host with a NAT64 prefix, a name with only `A` records gets the addresses a DNS64
  resolver would synthesize. A resolver the floor refuses (the host's own network) is skipped.
  Developer mode uses the system resolver, with names looked up absolute (a trailing dot added,
  so `search` domains and `ndots` never apply).
- **URL hygiene:** `http` and `https` only; no user information; nothing but printable ASCII
  (no whitespace or backslashes, which the URL standard would quietly rewrite); no IPv6 zone
  ids; and the URL must read the same — scheme, host and port — to a strict parser and to the
  standard parser the HTTP client connects with.
- **One lookup, then that address:** each hop resolves its name once, every answer passes
  the checks above, each admitted address is checked again right before the connection (the
  kernel asked with the port, the near-hop probe), and the hop's HTTP client is pinned to
  exactly the addresses that passed (it resolves nothing itself), so a name that answers
  differently a moment later (DNS rebinding) cannot move the connection. An IP-literal URL is
  checked the same way. **Once the connection is made**, before any request is written on it
  (for `https`, after the TLS handshake, which reqwest's connector makes), its own peer and
  source addresses must be the checked ones (the source the kernel chose for it right before,
  which only the route's interface holds) and the destination is admitted again with the kernel
  asked afresh; otherwise it is dropped: a route or VPN that changed between the check and the
  connection is seen. The witness connector checks its connections the same way.
- **No proxies, no automatic redirects:** proxy settings are ignored (a proxy would resolve
  the name itself). Redirects are followed by hand, at most 5, each target checked like the
  first URL before anything connects to it, within one time budget.
- **Content-addressed storage** (IPFS CIDs, Arweave ids) is fetched from fixed gateways
  (`ipfs.io`, `arweave.net`). The id and its path are syntax-checked against an alphabet with
  no URL metacharacters, so a requester names only content, never the gateway's scheme, host
  or port.
- On top of that, unchanged: every ELF is checked against its registry and content hashes,
  capped at 248 MiB, and fetched within a time budget, no compression is decoded, and the
  `User-Agent` is a constant `zkminer`.
- **Before a claim, downloads are bounded by the day too.** A requester lists a program's
  download addresses and can leave jobs open for as long as it likes, so the miner counts what
  it reads for jobs it has not claimed: one program's addresses may serve 992 MiB in 24 hours
  and all programs together 15.5 GiB, whether or not the bytes turn out to be the program (a
  program keeps 64 MiB of its own when the total is spent, far more than a real guest). An
  address that failed is not read again for a time that doubles with each failure in a row:
  from one minute up to six hours, or from ten minutes up to a day when it served a whole file
  that was another ELF, which the miner then remembers instead of downloading it again. An
  address whose declared content hash is not the expected ELF's, or whose file is known to be
  larger than what its program may still read that day, is not asked at all. While a program is
  held this way its jobs are skipped, not failed. A lock the miner already holds is never
  subject to any of this: its ELF is fetched without these limits.

### The network guard on macOS

The same decisions, from what macOS shows an unprivileged process (evidence, commands and tests:
[docs/netguard-macos.md](docs/netguard-macos.md)):

- **Routing table:** the `NET_RT_DUMP` sysctl of the BSD routing socket (a consistent snapshot,
  read again if the table grew meanwhile), parsed from bytes with every length checked; a
  malformed message (a non-contiguous netmask included) fails the read. `RTF_GATEWAY` routes go
  through their gateway, others are
  on-link; `RTF_LOCAL` and `RTF_BROADCAST` routes deliver to this host; reject, blackhole, down
  and multicast routes and the kernel's clones are not read, as on Linux.
- **No policy rules; scoped routes.** macOS has no `ip rule`. Interface-scoped routes
  (`RTF_IFSCOPE`) are used only by sockets bound to their interface, so each interface's scoped
  routes are read as a table no rule reaches: a scoped default route (the system `utun`
  interfaces' IPv6 defaults, a second network interface's default, a VPN that does not take over
  the default route) is no default route and no uplink, and any other scoped route off the
  default path still refuses what it holds.
- **The kernel per destination:** an `RTM_GET` on a fresh routing socket, sent as
  `RTM_GET_SILENT` (the answer goes to this socket alone; a kernel that refuses that type fails
  the query, and the destination is refused: there is no fallback to a plain `RTM_GET`, whose
  answers every routing socket sees), with a sequence number drawn for it from the system
  CSPRNG. Only a datagram received whole (into 16 KiB, without `MSG_TRUNC`) that is exactly one
  `RTM_GET` message (its length its `rtm_msglen`) with the kernel-set `rtm_pid` of this process
  and that sequence number is the answer: the kernel hands a write it refuses to every routing
  socket as written, so another local process can put this process's pid and sequence number in
  front of it, but never in a message of that exact shape (measured for 134 kinds of write,
  oversized ones included). Its `RTA_IFP` must be the
  header's interface, and it is judged exactly as the Linux answer is (`ESRCH` is no route;
  0.0.0.0 and `::` are this host). A default-like answer must also be one of the facts' own
  default routes (its gateway and interface), or it is refused until the facts are read again: a
  VPN or network that came up since is not admitted on facts that do not know it. A local
  process that floods every routing socket can still make queries time out, which refuses (fail
  closed). Network Extension policies (a per-app or include-all-networks VPN, a
  content filter) can send a socket elsewhere with no route saying so; so for an answer that could
  be admitted, a UDP socket is connected to the destination (no packet is sent) and the source
  address the kernel chose must be on the interface the route names and on no other, or the
  destination is refused.
- **Uplinks:** interface types from `getifaddrs` (Apple's own Ethernet and Wi-Fi interfaces, by
  name, are physical; another Ethernet-type interface such as ZeroTier's `feth` is not; `utun` is
  a tunnel, `ppp` always needs `[egress] internal_ranges` since macOS lists no PPPoE sessions,
  any type the guard does not know is not physical).
- **DNS servers:** `/etc/resolv.conf`, `/etc/resolver/*` and every resolver the configuration
  daemon knows (`State:/Network/Service/*/DNS`, `State:/Network/Global/DNS`: scoped, VPN and
  secondary-interface resolvers; `Setup:/Network/Service/*/DNS`: servers set by hand for any
  service), each `nameserver` read as every macOS parser reads it (a daemon entry no parser reads,
  which the system skips too, is skipped with a warning); a configuration that cannot be read (a
  resolver file this user may not read, a daemon that does not answer within 2 s) fails the facts
  read.
- **Facts that cannot be read again:** the last good facts stay in force (without their cached
  kernel verdicts) for 2 s past their one-second life; after that every requester connection is
  refused, naming what failed, until a re-read succeeds. One re-read runs at a time, and other
  callers wait for it at most 500 ms (then the facts in force within their grace, or a refusal).
- **NAT64 prefixes** are learned again whenever the network changes (and every 15 s while a host
  with IPv6 and no IPv4 route, or with IPv4 only through a CLAT, has found none), also from the
  configuration daemon's NAT64 state; until the new network's round has finished, such a host
  refuses every IPv6 destination.
- **Near hops:** the probes are the same hop-limited TCP connects and the same rule. macOS gives
  an unprivileged process no per-socket ICMP error, so an unprivileged `SOCK_DGRAM`
  `IPPROTO_ICMP` (`IPPROTO_ICMPV6`) socket is opened before the probes, and a copy of an ICMP
  error counts for a probe only when it quotes the probe's destination address and port, source
  address and port and initial sequence number, and the probe's own socket failed with
  `EHOSTUNREACH` / `ENETUNREACH` (late copies are drained for 30 ms). The sequence number comes
  from the **private** `getsockopt(IPPROTO_TCP, TCP_INFO)` (0x200: `tcpi_snd_nxt` - 1, read only
  in `SYN_SENT`, its length checked; a zero or repeated number refuses): an undocumented layout
  Apple may change, and a Mac where the ICMP socket cannot be opened or `TCP_INFO` cannot be read
  refuses every requester connection (said once at startup). An error `connect` itself reports
  before the connection is in progress (Local Network privacy, a Network Extension policy) is a
  local failure, refused, never evidence. The connection is bound to the probe's interface with
  `IP_BOUND_IF` / `IPV6_BOUND_IF`. An IPv4-mapped destination is probed as its IPv4 address.
- **Public addresses:** a public address is confirmed for one network, which macOS identifies by
  its routes and by the configuration daemon's network signature (the router's address and
  hardware address); moving to another network behind a router of the same address learns it
  again.
- **Not seen on macOS** (list what they reach in `[egress] deny_cidrs`): `pf` rules (`route-to`,
  NAT), which need root to read; Network Extension policies that treat TCP differently from UDP.
  A VPN built as a Network Extension flow-divert or app proxy is expected to accept every probe
  itself, so every requester connection is refused as near (it fails closed): see
  docs/netguard-macos.md.

### The same hardening on every platform

What the macOS review rounds added to shared decisions applies on Linux (and Android), and on
Windows where it has the code path (details, what was run on Linux and what was only
type-checked: [docs/netguard-hardening.md](docs/netguard-hardening.md)): facts that cannot be
read again refuse after their grace; one re-read at a time, callers waiting at most 500 ms, and
the checks off the async runtime's workers; the uplink signature tells two networks behind the
same router address apart (Linux: the gateways' link-layer addresses); IPv4-mapped addresses
unmapped before the near-hop probes (Windows too; the near-hop rule itself is the S3 review's
positive-evidence rule above); a default-like kernel answer must be a default
route the facts hold (on Linux, through the same nexthop object); NAT64 prefixes learned per
network (Linux also from the default gateway's PREF64), configured ones always in force, IPv6
refused on an IPv6-only host (or one behind a CLAT) until the new network's round ends; and every connection checked
again once made, from the source the kernel chose for it, before anything (a TLS ClientHello
included) is written on it (macOS too: new everywhere).

## Developer mode: `[dev] private_network`

Local test networks serve programs from the same machine, which the guard refuses. For them,
and only for them:

```toml
[dev]
private_network = true
chain_id = 743111   # the test network's chain id: must equal [chain] chain_id
```

It admits every destination for requester-caused connections (scheme and URL syntax checks
still apply), resolves names through the system resolver, and sends no near-hop probe. It is
gated as follows:

- **The config file is the only switch.** There is no environment variable or command-line
  flag; `ZKMINER_ELF_ALLOW_PRIVATE_URLS`, which older builds read, is gone. `[dev]` refuses
  unknown keys, so a typo is an error, not a silent no-op.
- **It names the network it is for.** `[dev] chain_id` must be set and equal `[chain]
  chain_id`, which the RPC must confirm at startup (`eth_chainId`); otherwise `zkminer` stops
  with an error and the mode stays public even on a code path that skipped validation. A
  developer config copied to another network — a production deployment under a chain id
  zkminer does not list as one included — does not open the guard there.
- **Refused on Hemi mainnet (43111)** whatever `[dev] chain_id` says: `zkminer` stops with an
  error on a config that sets it there, before connecting anywhere, and the mode stays public
  on mainnet even on a code path that skipped validation.
- **Announced every time:** every start logs
  `DEV MODE: private network access enabled — never run on a public market`, `zkminer status`
  prints it, and the TUI's status bar shows a red `DEV MODE: PRIVATE NETWORK` badge on every
  frame.

Never set it on a miner that serves a public market, testnet included: anyone who can post a
job there could then reach this host's private network.

## Outbound connections zkminer makes

| Connection | Destination chosen by | Guard |
|---|---|---|
| Program ELF downloads (measure, claim, prove, recovery; `simulate`) and their redirects | **the requester** (ProgramRegistry storage URIs) | the network guard, as above |
| IPFS / Arweave gateways for those downloads | fixed in the build; path from the requester | content ids syntax-checked; then the network guard |
| Chain JSON-RPC (`[chain] rpc_url`) | the operator | none needed: requesters cannot change it. It may be a local node: `localhost` is connected to as `127.0.0.1`, no proxy is used for it, and on Windows the process listening there is checked before each request ("Known limits", "A node on this host"). A proxy that carries another endpoint's requests (a variable, or Windows' proxy setting) is said at start and by `zkminer doctor` |
| risc0 Groth16 component download (worker warm-up) | fixed in the build (RISC Zero's artifact store), SHA-256 pinned | none needed |
| SP1 Groth16 circuit artifacts download and size probe (SP1 worker warm-up) | fixed in the build (the SP1 SDK's artifact URL) | none needed |
| `sp1-gpu-server` | local IPC between the SP1 worker and its server | not a network destination; both ends confined (below) |
| `sp1-demo` (optional command) | serves an ELF on 127.0.0.1 for a local miner | the miner needs developer mode to fetch it |
| Witness builder fetches (`evm-rpc/v1`) | the operator's `[[evm_rpc]]` endpoints; the request body from **the builder** | the broker's connections are made by the miner's connector (below); the broker has no network |
| Witness `blob/v1` fetches | the operator's `[[blob_mirror]]` templates; the hash from **the builder** | the connector; the URL is built by the broker |
| `hemi-code` artifact reads | the operator's `[artifacts]` endpoint and mirror; the address from **the job** | the connector |
| The connector's DNS resolver (in the miner) | the operator (`[dns] servers`, else `/etc/resolv.conf`) | dials only those servers, for the operator's endpoint names only; never a fetch destination |
| Public-address discovery (miner and broker, at startup and every 5 minutes; every 15 seconds while a family is unknown) | fixed in the build: `ns1.google.com` and `1.1.1.1` (and their IPv6 addresses), UDP port 53; `https://1.1.1.1/cdn-cgi/trace` and its IPv6 twin (the miner); on an IPv6-only host, the same IPv4 reflectors through the NAT64 prefix | none needed: requesters cannot change them; `[egress] discover_public_addresses = false` turns it off |
| DNS-over-HTTPS resolution of requester names (public mode) | fixed in the build (Cloudflare, Google, Quad9 by IP literal), or the operator's `[egress] doh_resolvers`; the **name** from the requester | the resolver's address must pass the floor (being one of the host's DNS servers is allowed); certificate verified for the IP literal |
| The near-hop probe (public mode, right before each guarded connection) | the destination being vetted, with at most `near_hop_limit` hops | three SYNs with no data, limited to `near_hop_limit`, one more and two more hops (a second round a second later when the first told nothing); one that connects is reset, never data |
| The builder runner and the execute worker | none | seccomp denies `socket`, `socketpair`, `connect`, and every `setsockopt` but the socket timeouts |
| The broker itself | none | seccomp denies `socket`, `connect`, `bind`, `listen`, `accept*` (and `socketpair` once its runtime is up), and every `setsockopt` but `TCP_NODELAY`; Landlock grants no TCP port |
| The inline measure and prove workers (risc0, SP1, OpenVM) and `sp1-gpu-server` | none | confined before their first guest: no sockets, Unix ones included; Landlock (below) |
| The miner's witness host (pipeline, builder runs, store) | none | talks to the broker over a Unix socket pair only |
| `zkminer simulate --descriptor` (a requester's dry run) | the broker configuration given (`--broker-config`); the chain RPC of the configuration for the fulfil's DA estimate and, without `--elf`, the ProgramRegistry | the same broker and connector as the miner, under the configuration's `[egress]` and `[dev]`; the ELF download through the guard as above |
| `zkminer artifact publish` | **the publisher** (`--rpc-url`, and `--verify-rpc-url` when given) | every JSON-RPC request through the guard (`post_json`: no proxy, no redirect followed, each address vetted and pinned); `https://` only, unless `[dev] private_network` is for that very chain (which also allows a node on loopback or the LAN); never the miner's `[chain] rpc_url` while a miner runs. The RPC is trusted for the pacing readings and the key checks: the local clock also spaces sends at least a block time apart, and a second RPC, when given, must show each deployment before the next is signed |

Job inputs come from the chain (calldata), not from URLs. A zkVM guest runs in a process that is
confined before the guest runs, and assumed compromised if the guest escapes its executor: see
the next section.

## Inline workers: confined

The inline measure and prove workers run requester guests in their own process, and the GPU
stack they need (device nodes, ioctls, threads, helper processes) rules out the sandbox profiles
of the builder runner and the execute worker. Workers that run requester guests are confined
instead (`zkminer_witness_sandbox::confine`), on the assumption that a guest can escape its
executor:

- **When.** Before the first command that runs a guest or uses the GPU (`Execute`, `Prove`,
  `ProgramId`, a benchmark or calibration, an Intel warm-up's proof), for the rest of the process's
  life, on every thread at once (seccomp `TSYNC`, Landlock `RESTRICT_SELF_TSYNC`), and inherited by
  everything it starts. No requester's bytes are parsed and no guest runs before it is in place.
  The one-time setup that downloads (the Groth16 artifacts, in `Warmup`) runs before; a `Warmup`
  after refuses to download, and the miner runs it on a fresh worker. Any failure fails closed:
  the worker answers the command with an error and runs nothing.
- **What a worker starts with.** Of the miner's environment, only the names a worker, its SDKs
  and its GPU runtime read (matched without case on Windows, whose lookups ignore case): the
  system's (`SystemRoot`, `windir`, `SystemDrive`, `ComSpec`, `PATHEXT`, `APPDATA`,
  `LOCALAPPDATA`, `ProgramData`, `ALLUSERSPROFILE`, `ProgramFiles`, `ProgramFiles(x86)`,
  `ProgramW6432`, `CommonProgramFiles`, `CommonProgramFiles(x86)`, `CommonProgramW6432`,
  `PUBLIC`, `OS`, `NUMBER_OF_PROCESSORS`, `COMPUTERNAME`, `USERNAME`, `USERDOMAIN`, `HOMEDRIVE`,
  `HOMEPATH`, `DriverData`, `PATH`, `HOME`, `USERPROFILE`, `TEMP`, `TMP`, `TMPDIR`, `USER`,
  `LOGNAME`, `SHELL`, `LANG`, `LANGUAGE`, `TZ`, `LD_LIBRARY_PATH`, `DYLD_LIBRARY_PATH`,
  `DYLD_FALLBACK_LIBRARY_PATH`, and every `PROCESSOR_*`, `LC_*` and `XDG_*`), the proxies and
  certificates (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY` in either case,
  `SSL_CERT_FILE`, `SSL_CERT_DIR`), the Go runtime's (`GOGC`, `GOMAXPROCS`, `GOMEMLIMIT`,
  `GODEBUG`, `GOTRACEBACK`), `NVCC`, and the families `CUDA_*`, `NVIDIA_*`, `__NV_*`, `HIP_*`,
  `HSA_*`, `ROCR_*`, `ROCM_*`, `AMD_*`, `GPU_*`, `HCC_*`, `ZE_*`, `SYCL_*`, `ONEAPI_*`, `UR_*`,
  `IGC_*`, `NEO*`, `OCL_*`, `MTL_*`, `DOCKER_*`, `RISC0_*`, `SP1_*`, `ZKMINER_*`, `RUST_*`,
  `RAYON_*`, and `MOCK_*` (the settings of the tests' stand-in worker, which no shipped worker
  reads). Any other variable, a secret under a name of a launcher's or a secrets manager's
  own included, never reaches a worker (nor does a runtime's setting of another name: report one
  a worker needs, to have it listed). Of those, a name like a secret's (keys, tokens, passwords, credentials, RPC URLs) is
  dropped too, as is a proxy setting that carries a user name or password (a proxy named without
  credentials is kept, as a worker's one-time downloads may need it: behind a proxy that wants
  credentials, give the workers one that does not, or install what they download yourself), and
  so are the SDKs' switches that hand proving to someone else, fake or weaken proofs or write a
  file where they say (`RISC0_SKIP_VERIFY`, `RISC0_DEV_MODE`, `RISC0_EVAL_CHECK_SKIP_SYNC`,
  `RISC0_PPROF_OUT`, `RISC0_DUMP_PATH`, `RISC0_WORK_DIR`, `CUDA_INJECTION64_PATH`,
  `SP1_WRAP_VERIFY_FAIL_INJECT`, `SP1_PROVER`, `SP1_CIRCUIT_MODE` and the
  rest in `worker.rs`), and the workers' own test hooks (`RISC0_TEST_INJECT_INVALID`,
  `ZKMINER_TEST_FORCE_FAIL`), which only a worker started by hand reads. `RISC0_KECCAK_PO2` is
  passed: the miner reads it too, and both must agree. On Linux a worker inherits no open file
  of the miner's but its three pipes: every other descriptor is closed as it starts.
- **Sockets (seccomp).** The risc0 and OpenVM workers have none at all: no `socket` or
  `socketpair` of any domain, Unix included, and no `connect`, `bind`, `listen` or `accept`. (The
  CUDA driver opens a listening Unix socket at `cuInit`, so a CUDA worker initialises the driver
  first; with `accept` gone, nothing comes in through it.) The SP1 worker likewise creates no
  socket and connects nowhere, but it and its server may make Unix stream and seqpacket
  `socketpair`s (the SDK's tokio runtime and Rust's `Command` use them), which connect only their
  two ends: a seqpacket socket ignores any address `sendto` gives it, and datagram pairs, which
  would not, are refused. A proving SP1 worker starts its server and connects to it first, then
  keeps that one connection. A socket left open from before that the policy does not allow fails
  the confinement.
- **Files (Landlock).** Read the system's files (`/usr`, `/etc`, `/opt`, the `lib`/`bin`
  directories, `/sys`), of `/proc` only the process's own entries (`/proc/self`, its threads
  included) and the host-wide files GPU runtimes read (`cpuinfo`, `meminfo`, `stat`, `uptime`,
  `loadavg`, `version`, `devices`, `driver`, two `sys/vm` values) — traced, that is all the CUDA,
  ROCm and Intel workers read once confined — so another process's command line, status or
  anything else under `/proc/<pid>` is out of reach. The SP1 worker and its server keep all of
  `/proc`: the executor's memory monitor reads its runner child's `/proc/<pid>/{stat,statm,io,exe}`
  and the worker its server's `/proc/<pid>/stat`, at pids no rule can name ahead. Read also the
  worker's own executable and, of the directory it is in, only what a release ships beside a
  worker (the worker binaries, `sp1-gpu-server*` and their `-lib` directories, `zkminer-rocm/`,
  `zkminer-intel/`, `cuda12/`, shared libraries and their licence files): never that directory as
  a whole, nor the list of its names, nor anything through a symbolic link in it, because a worker
  installed beside the miner is in the directory that holds the key file. Read the directories of
  `LD_LIBRARY_PATH` (one that is the worker's own directory or holds it, or is or holds
  `~/.zkminer`, entry by entry in the same way), and what the
  backend proves with (`~/.risc0` or `RISC0_HOME`, `~/.sp1`); for witness proofs, the retention
  store (read), which only a worker that proves jobs is told of: a measure worker, which runs
  every requester's guest before any claim, and the Keccak unit get neither it nor a segment
  directory under `[retention]`. Write only a private temporary directory
  (`TMPDIR`, made per worker, mode 0700), a risc0 worker's own segment directory
  (`~/.zkminer/risc0-segments/<pid>-<start>`, or `<segment_dir>/inline/<pid>-<start>` with
  `[retention]`; mode 0700, made before it confines itself; a witness proof's segments go inside
  it too, so no worker can read or spoil another worker's proof), the GPU caches
  the build needs (risc0's CUDA Groth16 cache; the Intel SYCL and compute-runtime kernel caches)
  and, for an SP1 server, its host-wide Groth16 queue (below). Nothing in `/dev/shm`: SP1's
  executor shares the guest's memory and trace
  ring with its runner process through file descriptors (memfds, handed over a Unix socket), which
  no path reaches, and whatever SP1's final-wrap provers would put in `/dev/shm` goes to the
  private temporary directory (`SP1_SHM_DIR`). Execute only
  the dynamic loader and what the worker must start (SP1's executor runner in its temporary
  directory, the server's own Groth16 helper). Open only the GPU device nodes. Nothing else in the
  home directory is readable or writable: not the dotfiles, `~/.config` (autostart, `systemd
  --user` units, `environment.d`), `~/.ssh`, nor `~/.zkminer`: the key file, the config, `.env`,
  the lock journal and the logs are out of reach wherever the worker's binary is, and of the
  provers a worker reads only what is shipped beside itself (only a risc0
  worker's own segment directory there is writable, to that worker); `~/.risc0`
  and `~/.sp1` (the server binaries included) are read-only. TCP bind and connect are denied by
  Landlock as well.
- **Secrets and the paths a worker reads.** Those rules go by path, so a secret kept inside one
  of them would be readable whatever its mode (a worker runs as the miner's user): `/usr` and
  `/opt` are granted whole, and so are an operator's library directories. When it starts, the
  miner therefore checks that the key file (with an `env` key, the unit's environment files),
  `~/.zkminer/.env`, the config when one of its URLs carries a provider's key, and the witness
  broker's key files lie outside every path a worker reads: the system's paths (`/etc` counts but
  for the miner's own files there, which no worker is granted), the directories of
  `LD_LIBRARY_PATH` (one that is or holds a worker's directory or `~/.zkminer`, wherever that
  leads, is read entry by entry, like a worker's own), the SDKs' directories, and of the
  directory of every worker binary it may start what that worker's rules name there: the worker
  and server binaries, libraries and licence files by name, and the runtime directories whole.
  Not that directory itself: a key file beside a worker is out of its reach, and an install with
  the workers beside the miner in `~/.zkminer` is not refused. The check and the workers go by
  the same rules, and a worker built before them never runs a guest here: the rules came with
  worker protocol 23, and the handshake refuses any other version. A secret that does lie within
  reach is `PAGE: SECRETS-IN-WORKER-REACH`, naming the file, the path and what to move, and the
  miner then starts no worker that runs guests until it is restarted without it (it proves
  nothing meanwhile, held locks included); `zkminer doctor` fails on the same. The documented
  layout keeps them apart: workers in `~/.zkminer/provers/`, `zkminer` and the witness binaries
  in a directory of their own (`~/.zkminer/bin/`), the miner's own files in `~/.zkminer`. Where
  the account's home directory is itself below `/opt` or `/usr`, all of `~/.zkminer` is within
  reach, and the page names a place that is not (`/etc/zkminer`, a directory outside, or another
  home). Commands other than `zkminer run` (`benchmark`, `simulate`) start workers without this
  check.
- **Directories a worker writes.** A write rule is for everything below its path, so a directory
  the operator names for workers to write in must hold nothing else: `[retention] segment_dir`
  (each risc0 worker's own directory is made below it), `SP1_GROTH16_QUEUE_DIR`,
  `RISC0_G16_CACHE_DIR`, `SYCL_CACHE_DIR`, `NEO_CACHE_DIR` and the caches below `XDG_CACHE_HOME`.
  A worker refuses one (it answers with the reason and runs no guest; an SP1 worker declines SP1)
  that is, or holds, the home directory, `~/.zkminer`, the worker's own directory, a directory on
  `PATH`, `/opt` or a shared temporary directory (`/tmp`, `/var/tmp`, `/run/lock`, `/dev/shm`),
  or that is, holds or lies inside what the miner keeps in `~/.zkminer` (`provers`, `bin`, the
  logs and its other files; `risc0-segments` and `locks` are the workers' own, and a new
  directory of its own there is fine), `~/.sp1`, `~/.risc0`, a runtime shipped beside the worker
  (`zkminer-rocm/`, `zkminer-intel/`), a directory on `LD_LIBRARY_PATH` or a system directory
  (`/usr`, `/etc`, `/lib*`, `/bin`, `/sbin`). `zkminer run` checks the same at start, and also
  against every worker's directory, the retention store, and the directory that holds the config
  or the key file: `PAGE: WORKER-WRITABLE-DIR` names the setting, the directory and why, and no
  worker that runs guests is started until it is changed and the miner restarted (`zkminer
  doctor` fails on it too). The cache directories nobody named (below `~/.cache`) are checked as
  the worker that keeps them judges them: one it refuses (a home directory below `/usr`, or on
  `LD_LIBRARY_PATH`) is paged under the same name with the variable to set, and only that
  worker runs no guest. On Windows the Low-writable directories have the corresponding rule
  (below).
- **Filesystems within reach.** Landlock decides what may be opened, read, written or executed,
  but not the path walk: `stat`, `access`, `readlink`, `getxattr`, `statfs`, and the lookups of
  an `open` that Landlock then refuses, go through every directory on the way. On a network
  filesystem each lookup is a request to its server carrying a name the process chose; on a FUSE
  filesystem, to a user-space daemon (sshfs, rclone, gvfs) that may go anywhere; on an automount
  map, a mount of whatever the name says (autofs `/net/<host>`). So a worker (and the server's
  supervisor, before it starts the server) refuses to confine itself, and runs no guest, while any
  filesystem it can reach is not local: every mount of its mount table that a path reaches (not
  only below the paths it is granted; a mount hidden under another is left out) must be of a type
  known to be local — disk, memory and kernel filesystems (`ext4`, `xfs`, `btrfs`, `zfs`, `tmpfs`,
  `overlay`, `squashfs`, `proc`, `sysfs`, ...); anything else is refused, unknown types included.
  Every path it is granted must be on a local filesystem by `statfs`, and so must its working
  directory and every file or directory it holds open. The error names each mount, its type and
  its source; the mount table is read as bytes, so a mount whose name is not text (any local user
  can make one with FUSE) is judged like any other and named with those bytes escaped, instead of
  making the whole table unreadable. The exceptions:
  - another user's FUSE mount without `allow_other`: the kernel refuses this user's lookups before
    the daemon sees them (the kernel is asked too: a `statx` of its root that the mount itself
    answers means this user can get in after all, and refuses it; an error, or an answer from
    another mount because this one is already gone, does not, or the mount's owner could end every
    worker with a mount point the lookup fails on);
  - two FUSE filesystems that only root can mount and that serve only what is on this host: lxcfs
    (`fuse.lxcfs`, root's, source `lxcfs`: containers' views of `/proc` and `/sys` computed from
    this kernel's data) and a FUSE driver of a block device (`fuseblk`, root's, whose source must
    be a block device: ntfs-3g, exfat-fuse; the kernel opens the device and `fusermount3` refuses
    `blkdev` to users). Every FUSE mount of an unprivileged user is refused whatever its subtype
    and source, since its program chooses both (`fusermount3 -o subtype=,fsname=`): an rclone
    mount named like an AppImage is still an rclone mount. So the document portal (`fuse.portal`),
    squashfuse and AppImage mounts of the user refuse guests too — gvfs, sshfs, rclone, s3fs,
    davfs, smbnetfs, curlftpfs, gocryptfs and encfs as before;
  - a direct automount point whose target is local (systemd's for `binfmt_misc` or the EFI
    partition; an idle one is triggered once to see what it mounts).

  9p and virtiofs (a VM host's shares, WSL's drives) are refused: they carry lookups to another
  machine. On such a host, unmount the shares (WSL: `[automount] enabled = false` in
  `/etc/wsl.conf`) or run the miner in a mount namespace or container without them. A desktop
  session's FUSE mounts (gvfs, the document portal, AppImages) are refused too: run the miner as a
  dedicated user (another user's FUSE mount without `allow_other` is closed to it). The check runs again
  once the confinement is on and before every command that runs a guest, and a thread of each
  confined worker watches its mount table (`/proc/self/mountinfo`, which signals every change) and
  checks again on each change: the worker exits (status 78) as soon as a filesystem that is not
  local comes within reach, whatever it is doing; `sp1-gpu-server`'s supervisor does the same for
  the server and kills it. A change that leaves everything local (a container started, a disk
  mounted) changes nothing. The builder runner, the execute worker and the broker make the check
  before their sandbox is applied (the broker's paths by `statfs` as well).
- **Other processes.** Landlock's signal and abstract-socket scoping, and its `ptrace` rules: a
  confined process cannot signal, trace or open `/proc/<pid>/mem`, `environ`, `maps` or `fd` of a
  process outside its domain (the miner, other workers, their servers): `kill`, `tgkill`,
  `rt_sigqueueinfo`, `rt_tgsigqueueinfo` and `pidfd_send_signal` alike. The miner can still signal
  its workers, and ends one by what it holds itself, recorded when the worker started: the
  worker's cgroup and process group (on Windows its job object, else the handle it was created
  with), never by what the system says of the worker's pid afterwards, which a worker that a
  guest took over could spoil (a thread name that is not text in `/proc/<pid>/stat`, an access
  list of its own on its process). Each request to a worker is sent and awaited under a watchdog,
  and once a worker is to end the miner's own read or write on its pipes ends at once, even if
  another process still holds their other end: a worker can fail the one job it holds, at its
  bound, and cannot keep the miner waiting on it past that. seccomp also denies `ptrace`, `process_vm_*`, `pidfd_getfd`, `io_uring`, `bpf`, the
  kernel keyrings, `mknod`, `TIOCSTI`, and a seccomp listener of the process's own.
- **File metadata.** Landlock has no right for a file's mode, owner, extended attributes or
  times, and a confined process runs as the miner's uid, which owns most of what it can name by
  path (keys, the miner's configuration, the provers, git hooks). So seccomp refuses every such
  write, by path and through an fd: `chmod`, `fchmodat`, `fchmodat2`, `fchmod`, `chown`, `lchown`,
  `fchownat`, `fchown`, `setxattr`, `lsetxattr`, `fsetxattr`, `setxattrat`, `removexattr`,
  `lremovexattr`, `fremovexattr`, `removexattrat`, `utime`, `utimes`, `futimesat`, `utimensat`
  (with a path or without) and `file_setattr`. Traced, the CUDA, ROCm and Intel workers make none
  of these calls, kernel caches cold or warm included. SP1's executor unpacks a runner into the
  private temporary directory and makes it executable with `chmod`: the worker puts its runner
  there itself before it confines itself, without running anything — it finds the runner in its own
  executable (the one ELF image of the machine whose SHA-256, the name the SDK gives the file, the
  executable also holds), writes it (mode `0755`), and the executor then finds exactly its bytes in
  place and changes nothing; nothing executes before the confinement. The server's mode changes
  go to its supervisor, which makes the runner files in that directory executable itself — a
  regular file named as SP1 names it, opened without following a link, owned by the user, with a
  single link, in a directory closed to others — and refuses every other mode change. It decides
  on the call's registers (the syscall and the mode `0755`), never on the server's memory, and the
  kernel never runs the server's own call. Links, renames, removals, new directories and symlinks,
  and truncation outside the writable paths are Landlock's to refuse.
- **Process control.** A confined process cannot leave its session or process group (`setsid`,
  `setpgid`: where a worker has no cgroup of its own, the miner ends it and everything it started
  by killing its process group), nor change another process's limits, priority, I/O priority or scheduling
  (`prlimit64` with a new limit, `setpriority`, `ioprio_set`, `sched_setaffinity`,
  `sched_setscheduler`, `sched_setparam`, `sched_setattr`; `PRIO_PGRP`, `PRIO_USER` and their I/O
  twins too), which Landlock does not scope: a CPU-time limit set on the miner would kill it. Its
  own stay open (pid 0), but a worker and a witness sandbox start with `RLIMIT_RTPRIO` and
  `RLIMIT_NICE` at 0, hard limits included: whatever the miner was started with (a desktop
  session's real-time limit), it can take no real-time scheduling and no priority above the
  miner's. One exception: the ROCm worker and SP1's HIP server may set the CPU
  affinity of any thread (`sched_setaffinity`), because ROCm starts its threads with a CPU set,
  which glibc applies by the new thread's id (refused, `pthread_create` fails and the runtime
  aborts, or the HIP server finds no device), and the filter cannot tell its own threads from
  another process of the user; an escaped guest there could pin another process of the user to
  some CPUs. The ioctl forms of metadata writes (`FS_IOC_SETFLAGS`,
  `FS_IOC_FSSETXATTR`, `FS_IOC_SETVERSION`, their 32-bit twins, `FS_IOC_ENABLE_VERITY`) are
  refused like the rest.
- **Ending.** No process a worker started outlives it. (What is not a process can: a System V
  shared-memory segment, message queue or semaphore set a worker made stays when the worker and
  its cgroup are gone; see "System V IPC of an inline worker" under Known limits.) Where the
  miner runs in a cgroup delegated to
  it (as witness jobs need: a systemd service with `Delegate=yes`, such as
  `contrib/zkminer.service` with `Delegate=cpu memory pids`, or
  `systemd-run --user --scope -p Delegate=yes`), each worker starts in a cgroup of its own below
  it (`zkminer-worker-<miner pid>-<n>`), joined before `exec`, with the worker's memory ceiling as
  its `memory.max`. Elsewhere the user's systemd manager adopts the worker into a transient scope,
  and the miner sends it nothing (so no guest runs in it) until the scope holds it. Where neither
  is possible (a system unit without `Delegate=` has no user manager), workers run with no memory
  ceiling and no cgroup of their own: the miner says so at start-up (`PAGE: WORKERS-UNCAPPED`) and
  `zkminer doctor` warns. A unit also needs `OOMPolicy=continue` (the contrib unit has it): a
  worker's OOM kill counts in the unit's `memory.events`, and systemd's default `OOMPolicy=stop`
  would stop the whole miner over it. Every end of a
  worker (a recycle, a timeout, a kill, its death, shutdown) writes that cgroup's `cgroup.kill`,
  which reaches every process in it whatever its process group or session. If the miner dies,
  however abruptly (SIGKILL, the OOM killer), a reaper it started with its first worker
  (`/bin/sh` in a session of its own, reading a pipe only the miner writes) sees the pipe end and
  kills every worker's cgroup and process group; no worker starts without it. A thread of the
  miner, outside every confinement, watches the mount table and kills every worker when a mount
  they could reach is not local, within microseconds of seeing the change, and pages it (`PAGE:
  MOUNT-NOT-LOCAL`, naming the mount by its mount point, type and source); the workers that
  replace them refuse guests until it is gone.
- **Kernel surface.** No namespaces and no mounts: seccomp denies `unshare`, `setns`, `clone` with
  any `CLONE_NEW*` flag, `mount`, `umount2`, `pivot_root`, `chroot` and the new mount API
  (`fsopen`, `fsconfig`, `fsmount`, `fspick`, `move_mount`, `open_tree`, `open_tree_attr`,
  `mount_setattr`), so even where unprivileged user namespaces are allowed a confined process
  cannot make one (and reach the kernel code a namespace's capabilities open up). Also denied:
  `userfaultfd`, `perf_event_open` and file handles (`name_to_handle_at`, `open_by_handle_at`).
  `clone3` fails as unimplemented (`ENOSYS`), since a filter cannot see its flags; libc then falls
  back to `clone`, so threads, `fork` and `posix_spawn` keep working. The worker and the
  supervised server check that `unshare` and `clone3` are refused before they run anything.
  Nothing that controls the host either, as in the sandbox profiles: kernel modules
  (`init_module`, `finit_module`, `delete_module`), `kexec_load`, `kexec_file_load`, `reboot`,
  the clock (`clock_settime`, `clock_adjtime`, `settimeofday`, `adjtimex`), `swapon`, `swapoff`,
  `acct`, `quotactl`, `quotactl_fd`, `syslog`, `sethostname`, `setdomainname` and, on x86_64,
  `iopl`, `ioperm` and `uselib`; `personality` may only be queried or reset to `PER_LINUX`. No GPU
  runtime makes these calls. A unit test holds the inline list against the profiles', so a call
  the profiles start refusing has to be decided on for the workers too.
- **Capabilities.** None, on any thread. Every worker drops them all first thing in `main`, while
  it has one thread (the bounding set too, where it may, then the ambient, inheritable, permitted
  and effective sets; a worker that held any, or runs as uid 0, also sets `NO_NEW_PRIVS`, so no
  `exec` gives one back), so every thread and process it ever has, `sp1-gpu-server` included,
  starts with none; the confinement checks every thread (`/proc/self/task/*/status`) and refuses
  otherwise, and so does the supervised server. For a worker of an unprivileged uid this changes
  nothing. A miner run as root still runs its workers as uid 0, without capabilities: Landlock's
  grants do not look at the uid, so a guest that escaped its executor could read root's files
  among those a worker may read (`/etc` is one: `/etc/shadow`, SSH host keys, a service's
  `EnvironmentFile`). So `zkminer run` as root on a bare host logs `PAGE: RUNNING-AS-ROOT`, and
  `zkminer doctor` warns of it; in a container it is a warning (Docker's default capability set
  and seccomp profile already refuse what root would add, and the container's `/etc` is its own).
  The miner is not refused as root: the dashboard's GPU tuning needs it. A worker that dropped
  to another uid as well would need its GPU device nodes, its provers (under `/root`, mode 0700),
  `~/.sp1`, its GPU caches and its temporary directories to be that uid's; run the miner as an
  unprivileged user instead.
- **`sp1-gpu-server`** runs every SP1 proof's guest, so it is confined from its first
  instruction. The SDK starts it as `~/.sp1/bin/zkminer-confined-<name>`, a link to the worker,
  which starts the real server under a supervisor: the server's `socket`, `bind`, `listen` and
  `accept` go to the supervisor (a seccomp user notification), which lets them through until the
  server accepts its first connection (the first moment a requester's bytes can reach it) and
  refuses `socket`, `bind` and `listen` from then on; `connect` and every socket but a Unix stream
  or seqpacket one are refused outright. The decision rests on the syscall and that moment, never
  on an argument in the server's memory. Landlock as for the worker, plus creating its socket in
  its worker's private temporary directory (and nowhere else) and executing itself (its Groth16
  CPU helper), and writing the servers' host-wide Groth16
  queue (lock files in `~/.zkminer/locks`, which the worker makes private to the user, mode 0700,
  or in `SP1_GROTH16_QUEUE_DIR`, rather than SP1's own `/run/lock` or `/dev/shm`; a queue
  directory that is, is in, or holds `/dev/shm` is refused, and SP1 is not offered; on Windows
  `zkminer run` refuses to start with an `SP1_GROTH16_QUEUE_DIR` another account can write, or
  one that is a link, as another account holding a slot file stops every SP1 final wrap, and
  makes a missing one this account's alone first; with locks on record it starts to drive them
  instead, with no new claim and no SP1 worker, `PAGE: CONFIG-REFUSED`); stdin is
  `/dev/null`. The supervisor kills the server when the
  worker exits, and the server dies with the supervisor. Its socket is
  `zkminer-confined-<name>-<device>.sock` in its worker's private temporary directory
  (`<TMPDIR>/zkminer-sp1-<pid>-XXXXXX`, made with mode 0700 for each worker and removed after it),
  not in `/tmp`. `/tmp` is every local user's to write to, and the socket's path there was the same
  on every host: another user who created that path first kept the server from starting, so SP1
  proved nothing, on jobs already claimed. No other user can reach the worker's directory, the
  socket itself is created closed to group and others, and the worker and the server each refuse
  a peer that runs as another user. Where `TMPDIR` is so long that the socket's path would not fit
  a Unix socket's address (107 bytes), the worker declines SP1 at its handshake and says so: start
  the miner with a shorter `TMPDIR`. The server learns the directory from its worker, so a worker
  offers SP1 only with a server that takes it (`sp1-gpu-server --capabilities` lists
  `socket-from-env`). One built before that, which only `ZKMINER_SP1_SERVER_INSTALL=0` keeps in
  place, would try `/tmp`, where its confinement lets it create nothing: it is declined at the
  handshake, before any job is claimed, with a message that says to install the server this
  release ships.
- **Docker.** The CPU risc0 worker (and an Intel worker with `RISC0_GROTH16_INTEL_PROVER=docker`)
  wraps Groth16 in RISC Zero's prover image. A confined worker cannot reach the Docker daemon (its
  socket is root-equivalent, with the host's network), so a helper process started before the
  confinement does the wrap. It never runs a guest, and since it is not confined it trusts nothing
  the worker sends (a guest that escaped into the worker may send it anything): the worker turns
  its `identity_p254` seal into the prover's input itself, and the helper accepts only that
  input's exact shape — the fixed JSON form RISC Zero's converter writes, one canonical decimal per
  element of an `identity_p254` seal, each below its field's modulus (BabyBear for a field element,
  BN254's scalar field for a digest) — and writes the prover's input from the numbers it checked.
  Anything else, or anything larger than such an input, is refused before Docker runs; a request
  that makes the helper fail is answered as an error and the helper serves the next one. The
  helper works below the temporary directory the worker was started with (its own private
  directory there, mode 0700), never below the worker's own `TMPDIR`, which the confined worker may
  write, so nothing the worker runs can change an input after the helper checked it. The container
  sees its input read-only (`/mnt`), may write only the proof file bound over `/mnt/proof.json`,
  and the helper reads that back as a regular file without following a link. The
  prover image is pinned by digest
  (`risczero/risc0-groth16-prover@sha256:400f9671d1d89daeb1f6e9c4f5694cb7ac4b89e8d0e13945375dca0083815ac7`,
  the tag the pinned `risc0-groth16` runs) and runs with `--network none`. The supported GPU paths
  (CUDA, ROCm, Intel with the `risc0-groth16` component) wrap in-process and use no Docker.
- **The miner** holds the signing key and is not dumpable (`PR_SET_DUMPABLE 0`): its `/proc`
  entries belong to root, so no process of the same uid can read its memory or environment,
  whatever the host's `ptrace_scope`, and it leaves no core dump.

Linux with Landlock ABI 6 or later is required; a worker with more than one thread at the moment
it confines itself (the SP1 worker, a GPU runtime's threads) needs ABI 8
(`LANDLOCK_RESTRICT_SELF_TSYNC`), or it refuses to run guests.

**macOS: the workers are not confined.** Nothing in this section exists on a Mac. `confine()` does
nothing there: the RISC Zero Metal worker, the SP1 worker and its `sp1-gpu-server-metal` run every
requester's guest as ordinary processes of the miner's user, with no Landlock, seccomp, cgroup or
reaper, and macOS's own sandbox is not used. Between a guest and the key there is the zkVM's
executor and nothing else. A guest that escapes it can read and write whatever that user can: the
home directory, `~/.zkminer` and a key file in it, and the network. It can read a key given as
`ZKMINER_PRIVATE_KEY` too: on macOS any process of a user can read the environment another of that
user's processes was started with (`sysctl` `KERN_PROCARGS2`, what `ps -E` shows), which the miner
cannot erase. So on a Mac, run the miner as a macOS user account of its own that holds nothing but
the miner, with a key that holds only the stake and ETH mining needs. `ZKMINER_SP1_METAL=0` (or
`[prover] sp1_metal = false`) keeps SP1 guests off a Mac; RISC Zero guests run unconfined there all
the same. Witness jobs, whose builder and execute sandboxes are Linux's and Windows's, are not
served on a Mac. See [docs/macos-beta.md](docs/macos-beta.md), "No confinement on a Mac".

## What the miner believes of a worker

Confinement bounds what a worker can reach once a guest has taken it over. These rules bound what
such a worker can make the miner believe, on every platform:

- **A measure worker answers for one request.** A measurement costs its submitter nothing, so the
  worker that ran it is ended as soon as it has answered (an `Execute`, or a `ProgramId`
  derivation), and the next measurement, whoever's job it is, runs in a process that has seen no
  requester's bytes. A guest that takes its measure worker over decides what the miner believes of
  its own job and of no other. The miner starts the replacement at once, in the background, so a
  worker is usually ready when the next job arrives. An SP1 measure worker builds its CPU prover
  again each time (about 170 CPU-seconds, 7.4 GB at its peak; charged to the host-memory ledger,
  and given up to a claimed proof that needs the memory), so SP1 jobs are measured no faster than
  its measure workers are set up: with the default two, at most about three SP1 measurements a
  minute on an idle host with five or more free cores (a set-up then takes about 40 s), and fewer
  than one a minute while proofs leave a single core free (about three minutes each). A new SP1
  program's set-up (its ELF's verifying key derived before any of its jobs is measured or
  claimed, as README's SP1 section describes) uses up a worker the same way. The submitter whose
  request used a worker up is charged its replacement, at what this host last took for one, in
  the share of the measure workers between submitters, so jobs whose guests end at once no
  longer go ahead of others while they keep the workers being rebuilt; a request that finds a
  replacement still starting does not start a second (it asks again on a later pass), and an ELF
  the SP1 worker
  would refuse from its program headers alone is refused without a worker.
  `ZKMINER_SP1_MEASURE_WORKERS` (default 2, 1 on macOS, at most 8) raises the rate on a host with
  cores and memory to spare.
- **No prove worker, no claim.** A job is claimed only for a zkVM with a prove worker here that
  is up or may start again. One whose cards were all refused at start, whose worker declined, or
  whose prove workers have each failed 3 times in a row (a guest can make its worker do that;
  each is then set aside for 5 minutes) gets none of its jobs claimed meanwhile, whatever its
  measure workers can still measure; with no zkVM left, the miner pages that nothing on this
  host can prove a job it claims. Before, a miner with no prove worker at all read itself as a
  demo and claimed the SP1 jobs its measure workers had sized, each then released at the
  penalty. Only `zkminer run --mock`, which signs and sends nothing, shows a zkVM with no worker
  as simulated.
- **A prove worker that answers without a proof is replaced.** A worker that answers a proof
  request with anything but a proof (an error of any kind: the guest failed, its input or its
  program was refused; or a witness run that did not reproduce its bundle) is ended, and the next
  proof on that card starts a fresh one. Before, only an out-of-memory ended it, and a worker that
  a guest had taken over could fail each of the next jobs it was handed, and have each blamed,
  with one frame. It is not held against the card. The cost is a worker start per failed job
  (for SP1 its GPU server too), and honest proofs rarely fail. So is a proof the miner's own
  check refuses, and the job is proven again on a fresh worker: a RISC Zero Groth16 seal that does
  not verify for the job's program and journal, a Keccak STARK job's succinct receipt that is
  missing, does not verify or proves another claim (checked before the CPU unit is given it), or
  a witness job's journal that is not its bundle's. Such a refusal is not held against the
  witness job's caller (it is counted apart, every second one a strike) nor its card.
- **A prove worker that answers with proofs serves up to 20 jobs, of any requesters.** It is
  replaced after 20 proofs on a discrete card (`ZKMINER_RECYCLE_AFTER_PROOFS`; 200 on a Mac's GPU,
  `ZKMINER_METAL_RECYCLE_AFTER_PROOFS`), not after each: a start costs a GPU context and, for SP1,
  its GPU server. So a guest that took over the prove worker of one requester's job sits in the
  process that proves the next jobs on that card, up to that recycle, whoever submitted them. It
  can fail them (each failure ends it, as above), and what it can make the miner publish for them
  is bounded by what the miner checks of every proof: its journal is held to the job's binding,
  a witness job's journal must be the one its bundle recorded, and a risc0 Groth16 seal must
  verify for the job's program and that journal before it is sent (an SP1 seal is checked by the
  chain only: see "Known limits").
- **What a worker sends while the miner waits is bounded.** A frame that answers nothing the miner
  asked for is logged by its kind and size, never its contents (one frame may be 256 MiB), and the
  sixteenth such frame of a request, stale answers included, fails the request and ends the
  worker. A proof's progress reports are passed on only as fast as they are of use (every start
  and change of stage; counts within a stage at most twenty a second), and a request that carries
  more than 4,096 starts and changes of stage, or about a million reports in all, fails the same
  way. No worker the miner ships comes near these. An error message is kept to 4 KiB, its start
  and its end, however long a worker sends it (a guest can put text of its own in one: risc0
  quotes a syscall name the guest chose); the workers send no more, and a risc0 worker counts a
  message too long to send whole as the guest's failure, never as the card running out of memory.
- **A benchmark is asked of a worker that has run no guest, and its figures are checked.** A
  benchmark's rows are saved (`benchmarks.json`) and price every later job on the card. Before a
  benchmark or a calibration, a worker that has proven or measured a job is replaced by a fresh
  one; a worker that has only answered the miner's own commands is kept, so a benchmark right
  after a start costs nothing extra. Of the answer, only the cycles and the seconds are the
  worker's word: the rate is divided by the miner, the name, weight and backend are the request's,
  each program is taken once, and each program's progress re-arms the benchmark's watchdog once.
  An answer with a figure no proof measures (a time that is not a number, negative or over a day,
  a rate over 1e9 cycles a second), a program twice or a program nobody asked for fails the
  benchmark. The saved file is read with the same eye every time it is loaded: one figure outside
  those bounds and the whole file is ignored, with a warning that says which, and the miner
  benchmarks again. While a card has no benchmark row, the rate the miner learns from its own
  proofs is held between 1,000 and 50 million cycles a second.

## A requester's ELF before it is decoded

A program id covers what a zkVM's decoder makes of an ELF, not every byte of the file, and the
time a decoder spends on the rest is the requester's to choose. So every ELF the miner fetches is
checked before any worker is used for it (`zkminer_prover_protocol::elf_intake`), and each worker
checks it again before its decoder runs. An ELF that fails is refused: its jobs are struck like
those of any ELF that cannot be fetched, and are neither measured nor claimed.

- **SP1's symbol lookup is bounded.** Before it decodes anything, SP1's decoder looks one symbol
  up by name, reading the string table from each symbol's name to the next NUL. A small guest
  padded with symbols that all name one long string keeps its verifying key and costs minutes on
  every decode (60,000 symbols on a 2 MB string table, a 3.4 MB file: 36 s on a fast core; a
  17 MB file: about 15 minutes), and a proof decodes it at least twice. An ELF whose lookup would
  read more than 256 MiB (about a tenth of a second) is refused. That is more than an ELF the
  miner downloads holds (248 MiB at most), so a linker's ELF, whose names are read once each,
  never reaches it; the guests this repository builds read 30-60 KB.
- **Loadable segments may not overlap.** risc0 maps every word of every loadable segment, so 256
  segments over one range cost 256 times one segment, for the same image and image id. An ELF
  (SP1's, or either ELF of a risc0 program) with two loadable segments that overlap is refused. A
  linker's never do; SP1's decoder refuses them too.
- **An SP1 proof is given three times its measured execute**, in its watchdog and in the window it
  is claimed into, as a risc0 proof and a witness proof are: the measurement decodes the ELF once,
  a proof at least twice, so whatever else makes a decode slow shows in the measurement and is
  allowed for. Before, a small SP1 job whose ELF decoded in about 100 s could measure clean, be
  claimed, and have every proof attempt killed by its 210 s watchdog.

## Windows workers: Low integrity

Windows has no Landlock or seccomp, and `confine()` does nothing there. The workers are kept
from the operator's key by the Windows integrity levels instead
(`crates/zkminer-prover/src/windows_sandbox.rs`), on the same assumption that a guest can
escape its executor:

- **Low integrity, by default.** Each worker is created suspended in a job of its own (no
  switching or making desktops, no clipboard, no breakaway, and where the build of Windows takes
  them, no input method and no injected input; it still shares the operator's desktop, see the
  last point), with Windows' legacy extension points off (no global hook, AppInit DLL, Winsock
  layered provider or legacy IME of another program is loaded into it; its own children, such as
  SP1's server, are not created so), lowered to Low and resumed. A worker Windows cannot create in its
  job is not started (`PAGE: WORKER-JOB-REFUSED`). Where Windows will not nest the worker's
  job with its user-interface limits (the miner runs inside a job that limits the user interface,
  made by whatever started it; or a Windows that nests no such job under any job, as Microsoft
  documents: not seen on Windows 11, not tested on Windows 10), the worker is created in a job with
  every other limit and without those (`PAGE: WORKER-UI-LIMITS-OFF`): it still ends with the miner
  and is capped and watched, but the desktop, clipboard, global-atom and system-settings limits are
  off; at Low integrity Windows still keeps it from the miner's windows.
  `ZKMINER_WINDOWS_LOW_IL_WORKERS=0`
  runs them at Medium instead, as the operator's own processes; that is paged at every start
  (`PAGE: MEDIUM-WORKERS`) and `zkminer doctor` warns. A Low worker's token is the operator's
  with one rarely granted group deny-only (the *marker*, `zkminer_prover_protocol::logon`): the
  witness sandboxes' processes are created granted to it, not to the user, so a worker gets
  nothing of them before they are locked down (`ZKMINER_WORKER_KEEP_MARKER=1` opts out). Every
  local logon holds the marker groups, other accounts' included, so the grant is conditional on
  this user's SID as well (`Member_of`): another account of the PC holds the marker but not the
  user, and gets nothing either. Every group UAC takes from an administrator's console that is
  not elevated (Administrators, the operators' groups, a domain's administrators) is deny-only in
  a worker's token too, whatever the marker setting, so a worker of a miner started elevated
  (`PAGE: ELEVATED`), or of an administrator's service logon, is no administrator: its token's
  default owner and DACL are then made the user's, and a worker token that still holds one of
  those groups enabled is not used (not run elevated here; the API's documented effect). The
  miner itself, and every other program it starts, keeps the administrator's rights: do not run
  it elevated.
- **A worker's pipes.** A worker's stdin, stdout and stderr are named pipes the miner creates
  and connects itself, one instance each. They get names no other process can guess and a
  descriptor that grants them to SYSTEM and their owner only, under a Medium label that refuses
  read, write and execute up: neither a Low worker nor another account can connect to one in the
  moment before the miner does, which would keep the worker from starting. The worker inherits
  its ends as handles and never opens them by name. They are inheritable only for the moment the
  worker is created, while the miner starts no other process, and the worker makes them not
  inheritable before it starts anything (SP1's `sp1-gpu-server`, a probe), so no other process
  holds a copy that another Low worker could take from it: a process a worker starts gets only
  what it is given as its own standard input and output (the SP1 server gets the worker's stderr
  for its log).
- **The key.** The key file, `~/.zkminer/.env`, the job journal and the config file (its
  `[chain]` and `[artifacts]` RPC URLs may carry a provider's key; `zkminer init` writes it
  labelled) carry a Medium label with no-write-up, no-read-up and no-execute-up, read back after
  it is set: a Low worker gets no access to them at all, so it can neither read them nor hold one
  open with no sharing, which would keep the miner from replacing it (a journal that cannot be
  saved stops every claim). The label does not keep an AppContainer out of a file whose DACL
  grants it (`ALL APPLICATION PACKAGES`, which `C:\Program Files` gives what is made below it, a
  package or a capability: measured), nor another account: so the config file is also held to
  the key file's rule by its DACL, whatever the workers' integrity: made this account's and
  SYSTEM's alone at every start when the account owns it, otherwise paged (`CONFIG-READABLE`,
  with the `icacls` commands) and failed by `zkminer doctor`, and no witness sandbox (broker,
  builder runner, execute worker) starts while it, a broker file or a registry copy of the key's
  variable is open to them, looked at again before each one. `~/.zkminer` carries it too, on the directory itself and inherited by
  every file made directly in it later, not by its subdirectories: a Low worker can neither list
  it nor hold it open (a handle on the directory with no sharing made every save into it fail),
  and a file an editor, a restore or an unpack writes there is born closed. Its `provers` and
  `bin` carry a no-write-up label of their own (their workers load their libraries from there at
  Low), `risc0-segments` and `locks` are Low-writable, and `logs`, `elfs`, `pq-seals`, `pq` and
  `crashes` hand the closing label to every file made in them. The slash latch, a waiting
  `zkminer stop` or `zkminer stake` request, the instance lock and the files the miner rewrites
  there are labelled the same way (best effort: they hold no secret, and no worker is kept from
  starting for them). The labels are looked at again before every Low worker and every 2 minutes:
  one lost since (a save that writes a new file and renames it, as some editors do, a restore, an
  unpack, a command history PowerShell started since) is put back and paged (`PAGE:
  SECRET-WAS-OPEN`), as a worker that ran meanwhile could have read the file; `zkminer doctor`
  fails while one is unlabelled and a miner runs, and says it is labelled at the next start when
  none does (`zkminer init` labels what it writes). The default key file, `.env` and the default
  config in `~/.zkminer` are named secrets whatever the config says: one that cannot be labelled
  refuses Low workers, as the configured key file does. A copy elsewhere (an editor's backup beside it, a copy made for a
  backup) carries no label. No-execute-up is what makes the label keep a reader out: with
  no-read-up alone a Low process still opens the file for execute and reads it through an
  execute-only mapping (measured). Builds before this release labelled the key file, `.env`, the
  journal and the config that way, so a key used with Low workers on one of them may have been
  read by a guest that escaped a worker: move the stake to a new key (README, "Upgrading").
  Every judgement of a label that is to stop a read (the read-back here, the restore-point check)
  requires both. A file the account can
  neither label nor, as its owner, open to labelling (one another account owns and made private to
  it without `WO`) is paged (`PAGE: SECRETS-UNLABELLED`), and no Low worker starts until it is
  fixed. So does a copy, in this user's registry environment (`setx`), the machine's (`setx /M`)
  or a service's (`AppEnvironmentExtra`), of a variable the key is or was given as (`key_env_var`,
  the one `zkminer init --import-env-key` copied it from, and `ZKMINER_PRIVATE_KEY`), whatever the
  key source: importing the key into a key file deletes no copy, every process of the user reads
  the first, and every user's, Low ones included, the others. Every command that starts a process takes
  those variables out of its own environment first, so none it starts inherits one. Against
  other accounts, `~/.zkminer` itself (or the directory it is a link to, which may be on another
  disk, where a folder made below the root lets every account change it) is made this account's
  alone at every start: owner and protected DACL of the account, SYSTEM and Administrators,
  inherited by what is in it; a start where that cannot be done (another account owns it, the
  disk keeps no ACL) refuses, saying why. A stop request, like a stake request, is obeyed only
  when written so that no other account can change it. The label
  keeps out this user's Low-integrity processes only: what another account of
  the PC may do with the key file is its DACL's. A key file whose DACL lets another account in (a
  folder made below `C:\` lets Users and Authenticated Users read what is made in it; a file
  copied in may keep what it had) is paged at every start (`PAGE: KEY-FILE-READABLE`, with the
  `icacls` lines that leave it to the account and SYSTEM, which work as typed in cmd and in
  PowerShell) and fails `zkminer doctor`, as on Linux. The witness broker's config and the key
  files it names are kept by their DACL, not a label: the broker reads them in its AppContainer,
  at Low like the workers, and what tells the two apart is the DACL's grant to the broker's
  capability (an AppContainer the DACL grants reads a file even through a Medium no-read-up
  label; a plain Low process does not: measured). They get a protected DACL,
  read back after it is set: every right to SYSTEM and to the marker (conditional on the user,
  as above: the miner, the user's own programs and the broker's process), reading to the
  broker's role, and nothing to the owner beyond waiting (`OWNER RIGHTS`, so the owner's implicit
  rights give a Low worker nothing). One that cannot be given it refuses Low workers the same
  way. With `ZKMINER_WORKER_KEEP_MARKER=1` the workers hold the marker and can read them.
- **The miner.** Its process and threads grant the user only seeing, waiting for and ending them,
  and carry a Medium no-write, no-read, no-execute-up label: a Low worker can neither read the
  miner's memory nor end its process, nor even wait for it. That label covers the miner's own
  process only. Its console host (the `conhost.exe`, or the host process a terminal started, that
  the miner's console lives in) is another process of the user's: `zkminer run` with Low workers
  gives it the same label when it starts, read back, so a Low worker cannot end it either; where
  this account may not label it (another account's terminal, an elevated one) the miner warns
  and starts all the same, and `zkminer doctor` checks the terminal it runs in. Should the
  dashboard lose its console anyway (no console event comes when a host is ended, and every
  console write then fails), the miner carries on without the dashboard, as a headless miner,
  and pages `DASHBOARD-GONE`, rather than draining, which would release every lock no proof runs
  for at its penalty and exit; `zkminer stop` stops it. A job whose proof the miner died in the
  middle of in three runs in a row (counted
  from when a worker accepts the proof) is released (`PAGE: JOB-CRASH-LOOP`) and marked in the
  journal so it is not claimed again, so a guest that ends the miner each time cannot hold every
  lock past its deadline. A proof is not started while its start cannot be recorded (a full disk:
  `PAGE: DISK-LOW`, `PAGE: JOURNAL-UNWRITABLE`), which would keep that count from ever rising.
  The count itself is saved when a worker accepts the proof; if that save fails, the proof goes on
  (stopping it would only cost the lock) and the save is tried again every 30 s while it runs, so
  a crash in that window is not counted.
  The miner cannot tell which proof ended it: every proof running at that moment counts, so on a
  host proving several jobs at once the jobs proving beside such a guest are counted too and,
  driven again together at each start, can be released with it (at the release penalty, their
  submitters' jobs of those programs held for a day). Known limit: proving them one after another
  after a crash would make honest locks wait for one another's proofs, which costs more.
- **Other workers.** A Low worker cannot open another's process or first thread (the same
  label), nor its other threads but to see them: each worker narrows every thread it has first
  thing in its `main` (the loader's own workers among them, which run no start-up hook) and
  again every second, and a thread it starts itself narrows itself before it runs. A thread the
  loader starts before `main` (a few milliseconds) or for a later library load (up to a second)
  is open to the others until then, and a handle another worker took meanwhile it keeps.
- **The SP1 server's pipe.** An SP1 worker and the `sp1-gpu-server` it starts talk over a named
  pipe. Pipe names are shared by every process of the PC, any process may create one that does
  not exist yet, and the server must be the first to create its own. The name used to be the same
  at every start (`\\.\pipe\<server>-<user>-<card>`): a process of any account that created it
  first kept the server from starting, so SP1 proved nothing, on jobs already claimed. The worker
  now ends the name with 128 random bits, drawn anew before every server start and handed to the
  server in its environment, so nobody knows the name before the server listens on it. The server
  creates the pipe for this user and SYSTEM only (the default would let every account open it to
  read, which is enough to connect), so another account can neither open it nor add an instance
  of its own once the name can be seen. As before, the worker uses a pipe only if the server it
  started is the process serving it. A worker offers SP1 only with a server that takes the name
  from it (`sp1-gpu-server --capabilities` lists `socket-from-env`): one built before that, which
  only `ZKMINER_SP1_SERVER_INSTALL=0` keeps in place, is declined at the handshake, before any job
  is claimed, with a message that says to install the server this release ships. So is one that
  cannot start (Windows ends a server whose DLL is missing with STATUS_DLL_NOT_FOUND, 0xC0000135,
  and the message names the status and, where it can, the DLL) or that reports another version: on
  every OS, nothing replaces such a server, and every proof it was offered for would fail after its
  claim. Where Windows' application control (App Control for Business, Smart App Control,
  AppLocker, a software restriction policy) refused the server or a worker, the message names it
  and says to allow the file in the policy or turn Smart App Control off, not to reinstall. A server that breaks after the handshake fails the proof before it starts; the miner then
  asks a fresh worker, and when that one declines, the failure is the host's, not held against the
  job's program or submitter.
- **Files.** A Low worker writes only its temporary, cache and segment directories. They are made in
  folders that are not Low-writable (`%LOCALAPPDATA%\zkminer\worker` carries a Medium label of its
  own; builds before this one labelled it Low-writable), and each carries a protected access list
  that gives this user, on the directory itself, only what using it takes: no process of the user's,
  a Low worker included, can change its access list, delete or move it, or turn it into a link (one
  call by a guest that got out once gave such a directory an access list that refused the account
  everything, and every later Low worker failed to start, across restarts, with no ordinary tool
  able to undo it). What is made inside is the user's in full. Before each Low worker the miner
  makes them again where they are missing; a file or a link in a directory's place, or a directory
  it cannot use (left so under an older build), is removed as itself or set aside beside itself
  (`<name>.broken-<time>-<random>`, renamed through a handle that asks for nothing but the right to
  delete it) and the directory made again, paged (`PAGE: LOW-DIR-REPAIRED`, with what was found).
  One of the six below `worker` that cannot be (something there held open by a process that outlived
  an older build's worker) is replaced for the rest of the run by one beside it (`PAGE:
  LOW-DIR-REPLACED`), so Low workers still start. The miner deletes nothing a Low process made there
  on the thread that starts workers: a Low process can hold an oplock on a file it made and make
  each delete of it wait about ten seconds, so the dead workers' leftovers are removed on a
  background thread, a bounded number at a time, and a risc0 worker sweeps dead workers' segment
  directories on a thread of its own after it starts, not before its handshake. `[retention]
  segment_dir` itself is not Low-writable (builds before this one labelled it so as a whole): only
  its `inline` folder is, where each risc0 worker's own directory is made, and the miner makes and
  keeps it like the directories above; a risc0 worker told the segment directory that cannot make
  its own directory there declines its handshake with the reason (it would refuse every witness
  proof after the claim), paged, and a free space the claim gate cannot read there is paged too
  (`PAGE: SEGMENT-DISK-UNREADABLE`). An SP1 worker's server writes its progress to a file in a
  directory of that worker's own, in a folder no Low process can list
  (`%LOCALAPPDATA%\zkminer\worker\progress`), named in that worker's environment only; it was in the
  shared temporary directory under the worker's pid, where any Low worker could feed another
  worker's proof false stages. What a warm-up downloads or builds in the profile (the SP1 server,
  the Groth16 artifacts) the worker binary installs first at Medium
  (`--install-artifacts`), so no Low process writes anything a worker later runs or reads from
  there. The Groth16 installs keep their lock, download and unpacked staging tree in a directory
  labelled so that no Low process can open anything in it, not even to hold it open
  (`~/.sp1/circuits/groth16/.zkminer-install`, `~/.risc0/tmp/zkminer-install`): a Low process
  can neither stall an install nor make its rename into place fail. Every SP1 worker's server is
  told to keep and read its stripped Groth16 circuit only
  beside the installed circuit (`SP1_GROTH16_R1CS_CACHE`), never in the temporary directory all
  Low workers share, so no Low process can plant the circuit the cards prove with; one that holds
  the installed copy's marker open only makes the wraps read the full circuit.
- **Memory.** A worker that only measures (it runs a requester's guest before any claim, for free)
  has its job's commit limited (`memory::measure_job_commit_limit`: for SP1 the worker, its CPU
  prover, the guest's 24 GiB cap and 8 GiB more, 39.5 GiB on a host of 36 GiB or more; for RISC Zero
  its 8 GiB measure charge and 8 GiB more). SP1's executor builds a host buffer of whatever size a
  guest's `write` names, outside the executor's own cap, and nothing else bounds it here (Linux ends
  such a worker at its cgroup's ceiling, a Mac's worker at its footprint guard). The job refuses an
  allocation past the limit and the worker dies of it: the job's measurement counts as failed (after
  three it is not measured again), as on Linux. The miner learns of it from the job itself, logs it,
  and pages at most once an hour (`PAGE: MEASURE-MEMORY-LIMIT`). A measure worker whose job cannot
  be given the limit is not started. Pagefile-backed sections are outside a job's limit. Proving
  workers have none: under WDDM a process's VRAM is charged to its commit, and no Windows run has
  measured the peaks such a limit would have to stay above on every card. Each measurement is charged
  the commit its limit lets it take (for SP1 its trace chunks' sections as well, 44 GiB in all
  beside its 24 GiB of RAM), so a proof is admitted only on commit no measurement can take; a
  claimed proof waiting for commit goes before new measurements and may end a running one, and
  idle workers are recycled for a measurement only while no proof runs. An SP1 measurement reports
  how far its worker's private commit rose (the system's own peak, never 0), and an SP1 job whose
  rise does not fit in RAM beside an SP1 proof, as admission charges one, is not claimed, as on
  Linux; a measurement that reports 0 is weighed as the most one may take.
- **Whose failure it is.** A proof that dies (or reports itself out of memory) while the host is
  out of commit counts as one of its job's attempts, and if its last attempt ends so the program
  and submitter are marked, as for any failure after a clean measurement. The miner cannot tell
  soundly whether the worker's own processes took the commit: a worker can hold commit outside
  every figure the miner reads (a handle passed to another program's process, kernel memory
  charged to no process), so no such failure is excused. What the miner does read, by each
  worker's job (every process it started, private commit by the job's own accounting, and the
  pagefile-backed sections its processes hold), decides only two things: whether the slot is
  counted as failing (not when the host was short, measured by the miner at its low-water mark,
  never on the worker's exit code alone) and whether the card's figure is raised (not when the
  commit was taken by something other than the miner's processes and the proof stayed within
  its charge). When it puts the shortage outside the miner it pages (`PAGE: HOST-COMMIT-SHORT`, at
  most hourly): another program, or a page file that cannot grow. A card that reports itself out
  of memory is the card's, and SP1 tries it one shard size smaller, unless that reading puts the
  shortage outside the miner: under WDDM a card's memory is commit, so its own proof's growth
  lowers free commit on a busy host. A proof stopped because Windows was moving its memory off the
  card is the card being short for another program's memory only when other programs' memory on
  that card grew while the proof ran, or they held 1 GiB or more of it when it started; otherwise
  the proof's own memory did not fit, and the attempt counts as failed. A worker chooses its exit
  code and how much memory it asks for, so neither is taken as its word that the fault lies
  elsewhere. A proof that dies in a shortage the miner reads as another program's, its own job
  within what it was charged, still costs the attempt, but marks neither its submitter nor its
  program, at its last attempt or at its budget's end: another account's program, or the
  operator's own, can cost a job its attempts and a penalised release, never the requester's
  standing. A shortage raises a card's figure only for the memory that ran short, and never past
  what the host can admit, so a shortage alone never takes a zkVM off the PC. A measurement whose
  worker dies while the host is out of commit, its job (the pagefile-backed sections its processes
  hold counted, which no job limit is) never holding more than at the start plus what the
  measurement was charged, no limit refusing it, and the shortage not explained by the miner's own
  processes, is struck as any death is, but three such set its input aside for half an hour, as timeouts do,
  not for good: a guest that runs the host short beside it (with commit its job's limit does not
  cover) can delay another job's measurement that long, and no more. One that took more than its
  charge failed by its own doing.
- **What an escaped guest in a Low worker can still do.** Use the network: a Low process has it,
  and no firewall rule is installed. Read what the user's files grant Everyone or Users and the
  user's files without a label or the DACL above (the operator's documents, any other file in the
  profile that holds a keyed URL, unless they are kept elsewhere or labelled). See and end the processes another Low
  worker starts (SP1's `sp1-gpu-server`): the miner narrows each as it joins the workers' job to
  seeing, waiting for and ending it, so their memory, their handles and naming them as the parent
  of a process are closed to the others but in the moment before that, and their threads keep the
  token's default DACL, through which code can be run in them (and that server's pipe once it
  listens: the pipe is open to this user, whom the guest runs as). Run code in any other Low
  process of this user that keeps the default DACL (another Low program), by opening it or by
  naming it as the parent of a new process: such a process is in that program's jobs, none of
  the miner's, so it is not counted, nor ended with the worker or the miner, and outlives both;
  nothing at Low integrity with one user SID can stop that (a worker's own child-process policy
  does not: measured, it refuses a plain child but not one that names another parent).
  Through that server it can also report false progress for that worker's proof. Tamper with
  what is in the temporary and cache directories every Low worker shares (a poisoned kernel cache,
  or a full disk), which can fail other jobs' proofs (a full disk also holds new claims,
  and a proof that fails on it waits up to 5 minutes for room before its attempts count; a lock
  released for it pays the release penalty, paged as the host's). A job's failure on a disk that had
  room when its attempt began (risc0: beside every proof's reservation and a 1 GiB floor; SP1 on
  Windows: 1 GiB free on the workers' temporary directory's volume) and ran short during it reads as
  the job's, wherever the space went (any Low-writable directory, a file's alternate stream): the
  miner's own writers keep to their reservations, and the page file's growth during the attempt is
  counted as the host's. A disk already short as an attempt began is the host's; once one of the
  job's attempts ran it short, it stays the job's for that job's later attempts. The cost of this
  rule: something else on the host (another program) filling the disk during an attempt is read as
  the job's too. And it can tamper with what is in the `inline` folder of the
  witness proofs' segment directory (`[retention] segment_dir`), where every risc0 worker's own
  directory is: it can read another proof's segments (the guest's memory) or spoil them, failing
  that proof. No DACL tells one Low worker from another (they are all the user at Low), so a
  directory per job cannot be kept from the others. A link planted there is removed as itself when
  the directory is emptied. In those directories it can also make files and folders whose access
  list refuses the account (they then stay, costing disk, until an administrator removes them), hold
  a file it made open so that it cannot be deleted, or hold an oplock on it so that each delete
  waits about ten seconds (the miner deletes such files only on a background thread). It cannot
  change those directories themselves (above), nor put anything in their place. Take the host's
  commit (a proving worker's job has no commit limit; sections are outside any job's): other
  proofs on the PC then fail, each as an attempt of its own job. Reach the GPU
  driver's kernel interface. Use what another program's hook brings into it: a hook aimed at
  one of a worker's threads is still loaded there (the job's user-interface limits keep a worker
  from hooking other processes, not others from hooking it: measured), so a hook-based tool of
  the desktop (an overlay, an FPS counter, a macro tool) can put its DLL in a worker, and a guest
  can use whatever such a tool opens to Low processes. Take CPU time: a Low process may raise its own threads'
  priority above the miner's (to 15 with no privilege). Every worker is in one job all workers
  share, which keeps their priority class Normal and holds them together, whatever their
  threads' priorities, to all of the machine's logical CPUs but one, so the miner keeps at least
  one (an honest worker's CPU phases, SP1's execution and risc0's witness generation, lose that
  share). Where Windows refuses the cap (Dynamic Fair Share Scheduling, the default on a Remote
  Desktop session host) the workers run without it, paged (`PAGE: CPU-CAP-UNAVAILABLE`), and a
  guest can starve the miner there. A thread registered with Windows' multimedia scheduler (MMCSS, priority 26) is not held
  to that cap (measured), but that scheduler itself leaves other threads about a fifth of each
  CPU it runs on: the miner then runs slower, not never. End and wait for any process of the user's that carries no label of its
  own: the user's other programs. The program that started the miner's console host (the terminal
  program: Windows Terminal, an editor's terminal, an SSH session's host; for a classic console
  window, the program that opened it) and, under a service, the service host that started the miner
  (NSSM) get the console host's label at start too, where this account may: no Low process can open
  them then, for as long as they run, the miner's run or not; nothing else about them changes. One
  this account may end but not label is warned of (under a service, paged:
  `SERVICE-HOST-UNPROTECTED`); one it may not even end (another account's, such as an SSH server's,
  or an elevated one) no Low worker may end either. A terminal ended anyway closes the console: the
  miner then gets the close event of a closed window and stops as then (keep-locks, releasing first
  the locks too close to keep: start it again soon), or gets none and carries on without its
  dashboard, as above. Read those processes' command lines: nothing the miner starts (workers, the
  SP1 install step, the broker) is given a secret on its command line, only through its environment
  or a file, and no option may ever pass one that way; give none to another program so either. It
  shares the operator's desktop: its job keeps it from switching desktops, the clipboard and other
  processes' windows, not from opening windows of its own there, which Windows marks with nothing
  that tells them from the miner's or any other program's; and per Windows' documentation an
  integrity level does not keep it from reading the keyboard's state, so the keys typed on that
  desktop while it runs may be seen. Never type a key, a password or a recovery phrase into a window
  that appears while the miner runs requesters' jobs (the miner and its commands ask for secrets
  only in the terminal they run in, never in a window of their own), and keep typing secrets on that
  desktop to a minimum while it mines. A miner run as a service (README: Windows service) runs in
  the services' session with its workers, not on the operator's desktop. It cannot read the key, the
  miner's memory or the journal, nor write a file a Medium worker or the miner later runs: that
  holds where NTFS gives those files and directories their implicit Medium label, so before the
  miner first starts a program it reads the label of the program, the libraries beside it and every
  directory above it, and starts none that a Low label (one an earlier build put on a directory
  named for workers to write in survives a changed setting), a link others could re-point or a
  network drive leaves open (README: Install the workers). It can listen on a loopback port, and end
  a chain node the user runs as an ordinary program to take its port: for an `rpc_url` on this
  machine the miner sends nothing to a listener that is a worker or below Medium integrity ("Known
  limits", "A node on this host"). With the network it can also cut the miner off its RPC
  without ending it (the host's ephemeral ports held open, or the uplink flooded), so nothing
  crashes and every held lock runs to a slash. The miner pages that (`PAGE: CHAIN-UNREACHABLE`;
  with no lock held after 10 minutes, then hourly: the miner then claims nothing), and once no
  chain read has succeeded for 10 minutes with workers running, locks held or not (with none
  held, 10 minutes awake: an idle miner lets the PC sleep, and a sleep is no outage), it counts
  the sockets each worker's processes hold (TCP sockets that are only bound included, which the
  connection tables do not list: from the table `Get-NetTCPConnection` shows as `Bound`, read
  through an undocumented iphlpapi export, not counted where Windows has none), after one bind
  of its own: if no ephemeral port is free, the host's ports are gone, which no link outage does,
  and the workers holding sockets past the limits are stopped, busy or not; with none of them
  holding any, no proof is stopped (another program holds the ports, which nothing here stops),
  unless the only-bound sockets could not be counted, when every worker is
  (`PAGE: PORTS-EXHAUSTED` says which). A worker's sockets are its job's: a child it
  starts as its own is counted, one it starts naming another process as the parent is not. A worker past
  the limits (more than 8 TCP or 4 UDP after its first 2 minutes; an honest one holds none while it
  proves) is stopped, busy or not (`PAGE: WORKERS-RECYCLED`, with its slot, pids and sockets), and
  its proof is retried without counting an attempt, twice per job at most. With no worker past
  them, no proof is stopped. If the system's socket tables cannot
  be read, nothing is known: no worker is stopped and no recycle is recorded (so the next look
  that does find a worker holding sockets stops it at once); it is paged and looked at again. A stop of a suspect waits 30 minutes after the last stop of a suspect (a recycle
  that found nobody does not hold it back); otherwise the gap
  doubles with each recycle in the last 24 hours, up to 4 hours. Rate limits do not hold it back.
  That ends a worker's hold on the network; it does not stop the same job's guest escaping again
  when it is proven again, and a guest that floods the link through a socket or two stays under
  the limits.

Each GPU runtime must work at Low: a worker that fails there is paged with its binary's name and
its last output (`PAGE: LOW-IL-WORKER-FAILED`, `PAGE: LOW-IL-WARMUP-FAILED`) and never falls back
to Medium on its own. A worker not started because a directory it writes could not be prepared
is paged with the directory and what to do, and that page does not suggest Medium workers: they
would not fix it, and a guest that broke out of one could read the key.

zk-miner's own code reads no Linux system file on Windows (`/proc`, `/sys`, `/etc/resolv.conf`,
`/dev/tty`): there a path that starts with `/` is relative to the root of the current drive, where
any local account may create folders, so such a file would be another account's, taken for the
system's (a memory brake held shut, phantom or mis-targeted GPUs, a discarded benchmark, DNS
servers asked first). Each such read is built for Unix only, and Windows gets the answer it gets
with no such file; the SP1 worker, which on Linux checks an NVIDIA card nvidia-smi did not report
against the driver's `/proc` entry, takes the miner's discovery for that on Windows (a worker
started for a card the miner listed is not declined because one nvidia-smi run did not answer). A
source scan (`crates/zkminer-prover/src/unix_path_scan.rs`) fails the tests if a path under a Unix
root is built for Windows again, outside a short list of literals that are no read there. The
exception is the pinned SP1 fork's final-wrap (Groth16) code, which the SP1 worker and its server
run: on Windows it still reads `/proc/meminfo` and the cgroup files (`/proc/self/cgroup`,
`/sys/fs/cgroup`) for its memory figures, until a change to the fork, not yet made, builds those
reads for Unix only. A file planted there can lower those figures, which sends a wrap down its
slower path, or raise them: the server then turns on the settings of a large host (8 core workers
instead of 4, a larger program cache), which need several GB more host memory. The fork's
`\dev\shm` at the drive root, where its wrap would otherwise put a proof's files and its GPU cache,
is not used: the SP1 worker names its server a directory of its own for each proof's files
(`SP1_SHM_DIR`: `zkminer-sp1-shm-<pid>-<start time>-<random>` in the worker's temporary
directory, made new and removed with the worker, or by the next one once no process of that pid
and start time runs; an `SP1_SHM_DIR` set without a drive is warned about), and that temporary
directory for the caches, where they were. No other worker uses that directory, but, like every
directory a Low worker writes, it is not private from another Low worker.

The pinned risc0 fork's HIP code is the other exception: the RISC Zero ROCm worker walks
`/sys/class/kfd/kfd/topology/nodes`, which Windows reads as `<drive>:\sys\...` on the drive of the
worker's own directory, the first time it uses the GPU (inside a claimed proof). Another account
that puts files there, and holds them open, can stall that worker past the proof's time limit, and
the numbers it reads set a few of its tuning variables. Until the fork builds that walk for Linux
only, the miner checks before every ROCm risc0 worker it starts: where `<drive>:\sys` exists and
anyone but SYSTEM, the Administrators or TrustedInstaller owns it, or it or what of that tree is
below it can be added to or changed by anyone else (this account included), the worker is
declined (`PAGE: KFD-TREE-PLANTED`, with the remedy) and a lock held for it waits; it is tried
again after the decline back-off. A `sys` folder made after a worker started is not seen by that
worker's check: an administrator closes that for good with an empty `C:\sys` only SYSTEM and the
Administrators may write (the page gives the two commands).

The AMD HIP runtime shipped with the AMD workers connects, at its start, to the fixed pipe names
`\\.\pipe\AMD-Developer-Service` (with its port form) and `\\.\pipe\AmdUmUtilityDriver` and does
not check who serves them; pipe names are one namespace for the whole machine, so another account,
or a guest that escaped into a Low worker, could serve them first and halt, pause or slow every AMD
process the miner starts (its GPU listing at the start included). Before each such process the
miner opens a pipe of those names that exists (at identification level: its server cannot act as
the miner), reads its owner (the account that made it) and refuses unless that is SYSTEM, the
Administrators, LocalService, NetworkService or a service's own account: it pages
`AMD-DEVDRIVER-PIPE` with the server's process id and declines the AMD workers while it is there
(a miner that found no AMD GPU at its start for this reason needs a restart once it is gone). The
operator's own Radeon Developer Service, a process of this account, is refused the same way, as the
miner cannot tell it from a Low worker's: close it while the miner runs. The miner does not take the
names itself, which would keep AMD's own developer tools from starting.

A program of the release that Windows refuses for good (Smart App Control, App Control for
Business or AppLocker, an image hash code integrity rejects, or Microsoft Defender blocking or
quarantining it: `CreateProcess` errors 577, 1260, 4551, 4556-4559, 4580-4582 for application
control, 225 and 226 for Defender, the file gone since it was found, or a worker whose loader exits
with 0xC0E90002, 0xC0E90007-0D, 0xC0000361-64 or Defender's 0xC0000906-07) is paged once a run
(`PAGE: APP-CONTROL-BLOCKED`, with the file and what allows it) and its backend declines: it is
not offered and nothing is claimed for it until a later try starts it. Running the workers at
Medium does not help and is not offered. The releases are not signed, so such a PC refuses them
until someone allows them by hash; `zkminer.exe` itself refused is beyond the miner's reach.

## Witness jobs: the broker

A witness job's builder asks the miner's broker (`zkminer-witness-broker`, sandboxed) for data.
The broker parses untrusted bytes (builder requests, endpoint answers), so it is treated as the
process an attacker may get code execution in, and **it has no network of its own**: its seccomp
filter denies `socket`, `connect`, `bind`, `listen` and `accept*`, Landlock grants it no TCP port,
and once its runtime is up even `socketpair` is denied. Without `connect` it cannot disconnect a
socket it holds (`connect(AF_UNSPEC)`) and aim it elsewhere, and TCP Fast Open to another address
fails on a connected socket. Nor can it re-route one at the IP layer: its only socket option is
`setsockopt(IPPROTO_TCP, TCP_NODELAY)`, and any other level or option fails with `EPERM` (an IPv6
routing header, which unprivileged would send later segments to the address it names; IPv4 source
routing; `SO_BINDTODEVICE`/`SO_BINDTOIFINDEX`, `IP_UNICAST_IF`/`IPV6_UNICAST_IF`, `IPV6_NEXTHOP`,
`IP_TRANSPARENT`, `SO_MARK`, the TTLs, `TCP_ULP`, …). Ancillary data on `sendmsg` is no way
around it: TCP ignores `IPPROTO_IP` and `IPPROTO_IPV6` control messages (routing headers,
`PKTINFO` interfaces, next hops, IP options), and the one `SOL_SOCKET` message that selects a
route, a per-packet `SO_MARK`, needs `CAP_NET_ADMIN`; every sandbox drops all capabilities when it
starts, whoever runs the miner. The builder runner and the execute worker may set only the socket
timeouts (`SO_RCVTIMEO`/`SO_SNDTIMEO`, which the runner uses on its job socket), so a socket that
reached one of them (passed over the runner's job socket) cannot be re-routed there either.

**On Windows** there is no seccomp or Landlock. The broker, the builder runner and the execute
worker each run in an AppContainer of their own (one per process) holding only its role's own
capability (which grants no network: files only), in a job object (memory cap, one process, a low
CPU weight it keeps to whatever its threads do, its priority class fixed, kill-on-close; the miner
also bounds its threads and handles, §10.5) and under process mitigations (no child processes,
win32k off). The
job object's cap refuses private memory only; memory in pagefile-backed sections, which Windows
charges to no job, is measured by the miner every 20 ms, and a process whose two together are past
its cap is ended (a moment after the fact, where a cgroup's `memory.max` refuses it: §10.5). An
AppContainer without a network capability has no outbound connection and no loopback: the broker may
create a socket, but its `connect` fails (`WSAEACCES`). That block covers the sockets the broker
creates, not one the miner made: a socket handed to it could be disconnected and connected again to
any address (`DisconnectEx(TF_REUSE_SOCKET)`, then `ConnectEx`; measured), and Windows has no filter
like seccomp to refuse that. So on Windows the broker is handed **no socket**. The connector keeps
every connection it makes and relays its bytes over a pipe pair of its own, made for that
connection like the miner's other channels to the broker (first instance only, one instance,
connected by the miner before the broker gets its end), and puts only the pipe's client end into
the broker's process. A pipe end cannot be pointed anywhere. TLS stays in the broker (the miner
copies ciphertext), and the miner sets the socket's options: the broker can set none. Each side's
end reaches the other after everything it sent (an endpoint that ends only its sending side still
gets what the broker sends, until the broker ends), and every relayed connection ends with the
broker's session. A broker may have at most twice an endpoint's `max_concurrency` plus eight
connections to it relayed at once, and 1024 in all (so a `max_concurrency` above 508, or endpoints
whose bounds add up past 1024, meet the total first); further requests are answered `RateLimited`
until one ends. Each relay holds two 8 KiB buffers and a few KiB in the pipe driver in the miner,
and up to 64 KiB queued in its pipe in kernel memory charged to the miner: about 110 MiB at the
very most for 1024 relays (each socket's own buffers come on top, as they always did). The relays
of one broker copy at most 64 MiB a second, both ways together (16 MiB may go at once): far more
than witness traffic needs, and it keeps a broker that is taken over from tying up the miner's
runtime with copying. See
[docs/witness-construction-jobs.md](docs/witness-construction-jobs.md) §10.5 for the whole mapping
and what is weaker.

Every connection the broker uses is made by the **connector**, in the miner
(`crates/zkminer-witness-broker/src/connector`, run by `zkminer-witness-host`): the broker sends a
fixed 32-byte request naming an operator endpoint **by index** (with the role and port it expects,
which must match) over a Unix socket pair the miner created before starting it, and gets back the
connected TCP socket (`SCM_RIGHTS`) or a refusal (on Windows, over a pipe pair, the end of the pipe
the connection is relayed over: above). The connector:

- uses the broker's config file **as the miner loaded it** (in the miner's network mode, without
  reading the provider keys), never anything the broker says; the broker can name an endpoint,
  never a host, an address or a port of its own;
- resolves the endpoint's host name itself (the broker resolves nothing), with the operator's DNS
  servers (operator endpoint names only; requester names never go there), and keeps only the
  answers its role entry admits;
- admits each address with netguard's floor over **the miner's** host facts (gathered with the
  stricter of the miner's and the broker file's `[egress]` options), the miner's `[egress]
  deny_cidrs` and `internal_ranges`, the broker file's deny CIDRs and the DNS servers; developer
  mode only from the miner's own `[dev] private_network`;
- right before each connection the floor applies to (public mode, or a DNS-named endpoint),
  checks the exact address and port again: the kernel's route with the port, and the near-hop
  probes; an address that answers within `near_hop_limit` hops (an operator node in the same VPC
  by its public address) is refused and never connected to, and so is one no router past the
  limit sent a "time exceeded" for (no evidence: refused, so an endpoint on a path whose routers
  send no ICMP is lost); the connection is made from the probes' source address and
  interface, from a new port;
- connects with the configured connect timeout, and paces attempts (64 at once, 16 a second: a
  hard budget of `64 + 16·t` connections in any `t` seconds; at most each endpoint's
  `max_concurrency` in flight);
- treats the broker as hostile: strict fixed-size decoding, and a malformed frame, a file
  descriptor sent to it, more than 64 requests in flight, a request id reused while in flight,
  more than 8 requests in a minute for an endpoint that does not exist (counted before the refusal
  is answered), an answer left unread for longer than a request's budget (the connect timeout plus
  12 seconds), or an answer that cannot be written while the broker keeps sending (it shut the
  reading side of its socket) **cut the broker off** — the socket is closed, the requests still
  being served are aborted (nothing more is connected for it), the miner pages
  `WITNESS-BROKER-CUT-OFF`, kills the broker's cgroup and stops witness serving. So does a broker
  that closes its connector socket and is still running 5 seconds later (an honest broker closes
  it only by exiting), and one that breaks the rules of its control channel. Among those: a
  frame carries at most one file descriptor, with its header, and must be whole within 30 seconds
  of its first byte (on Windows too, where a frame carries a handle's value, not the handle). A
  descriptor is in the miner's process as soon as the byte it came with is
  read, so the read that brings one where none may be ends the channel, with everything the
  frame brought closed; a frame the broker begins and never finishes leaves the miner one
  descriptor at most, for those 30 seconds (it could leave a thousand, without end). A cut-off is final until the miner is restarted: nothing replaces a broker
  killed as compromised. A broker that exits on its own (a crash, an out-of-memory kill) is this
  host's failure, not a protocol breach: serving goes off (`PAGE: WITNESS-DISABLED`), and a new
  broker is started, at once the first time and after a wait that doubles from one minute to an
  hour while brokers keep exiting early. However the session ends, every builder runner registered with the broker
  is killed with it, and one registered afterwards at once: the broker can pass a runner any
  descriptor it holds over the runner's job socket, a TCP socket from the connector included, and
  such a socket must not outlive the broker in the runner;
- holds at most 64 sockets for a broker that stops reading: a request counts as in flight until
  its answer is handed to the socket, and the socket's send buffer is the kernel's minimum (about
  six written answers the broker has not read; on Windows the connector's pipe is made to buffer
  five, so a broker that stops reading is cut off as soon).

So a broker an attacker controls can reach only the operator's configured endpoints, at addresses
the miner's floor admits — the same set an honest broker reaches. The broker still checks every
socket it is handed against its own floor (the endpoint's port and role entry; the public floor
for a DNS-named endpoint) as a second layer; on Windows it checks the peer the connector reports
for a relayed connection.

The configured endpoints themselves are held to the same rule, with netguard's predicate (there is
no second one):

- **Public mode** (the default, and the only mode on mainnet): the broker's config is refused when
  it loads if any endpoint's explicit `cidrs` or IP-literal host is not **entirely** global
  (`0.0.0.0/0`, `::/0`, a `/8` holding private space and `::ffff:0:0/96` are refused), overlaps
  the deny CIDRs or a DNS server, or — once the host's facts are read (the same facts as above:
  own and public addresses, connected prefixes and on-link routes, the IPv6 site, routes off the
  default path, local routes, destination policy rules, NAT64 prefixes, the host's DNS servers;
  `[egress] ipv6_site_prefix_len` and `discover_public_addresses` in the broker's own config) —
  holds one of the host's addresses or overlaps one of its prefixes; or if a URL host name fails the host-name hygiene above. An
  IP-literal host must lie inside the endpoint's own `cidrs` when it has them, and is judged
  too. The miner applies these checks to its own copy of the file before it starts the broker,
  and the broker again to its copy. Every connection is admitted by the connector, and the
  self-test fails (`RoleEntriesPublic`, `ConnectorRefusesPrivate`) if any role entry in force is
  not public or the connector admits a private probe. The sandboxed broker cannot read the host
  itself, so the miner re-reads the host's facts every 5 seconds and sends them, with its
  `[egress] deny_cidrs`, whenever they change; the broker keeps the union of these and of what it
  read at startup (a refresh never removes an address or prefix its own options found). A list
  too long for one 64 KiB control frame is sent in several and applied as one, unchanged; the
  miner never writes a longer frame (the broker would end on it). A host that refuses more than
  16,000 prefixes and addresses (a routing table with thousands of routes off the default path,
  a flood of router advertisements) is not sent a shortened list, which could refuse less: the
  broker is told to refuse every address (`PAGE: WITNESS-BROKER-FACTS`), so builders fetch
  nothing until the list is shorter. The
  connector, in the miner, also asks the kernel per destination (netguard's `admit`); the broker
  cannot (its sandbox denies netlink), so its second-layer check judges by those prefixes alone,
  which refuse every route off the default path, every destination rule's prefix and every local
  route whole — at least what the miner's prefix model refuses.
- **Endpoints that do not answer the self-test.** The broker asks every endpoint for its chain id
  up to three times. An endpoint that gives another chain's id fails the self-test at once and
  serving stays off until the next hourly round. One that gives no answer (a 429, a timeout, a
  provider outage) also switches serving off (`PAGE: WITNESS-DISABLED`), but when that is the
  only failed check the self-tests run again after 5 minutes (then 10, 20, 40, and hourly), so a
  throttled provider does not cost an hour of witness serving. Every sandbox and network-floor
  check is as before: any failure keeps serving off until a round passes.
- **The self-test** (at startup and hourly) also checks, from inside the sandboxed broker, that
  `socket(AF_INET/AF_INET6)` fails and `connect`, `bind`, `listen` and `accept4` fail with the
  filter's `EPERM`, that every re-routing socket option fails with `EPERM` on fd -1 and on a
  socket the connector hands it for its first endpoint while `TCP_NODELAY` works, and that the
  connector refuses an index past the configuration; and, in the
  miner, that the connector refuses an address outside every role entry, a private address (public
  mode) and a malformed request. The miner and the broker ship together, and a broker of another
  build may take a request otherwise than the miner means it (one from before long refreshes were
  sent in parts would keep only the last part as the host's refused prefixes; on Windows, one from
  before connections were relayed reads the connector's answers out of frame). So the first thing
  the miner asks a broker is the version of the control channel it speaks, and until that is the
  miner's own it sends it nothing else and serves none of its connector requests (a broker too old
  to know the question answers it as a request it cannot read, which counts as version 0). The
  self-test of a broker of another version, or none, fails with that, and the miner serves no
  witness job with it: `PAGE: WITNESS-DISABLED` says to install the `zkminer-witness-broker` the
  miner came with.
- **Keys** (`key_file`) travel only over `https` in public mode. In developer mode they may also
  go over `http` to an IP literal that is **not global** and is loopback or inside the endpoint's
  own `cidrs` (a global literal is never "the operator's own wire", whatever its `cidrs`). A
  `key_file` may not be one of the miner's own secrets (its key file, `~/.zkminer/key`,
  `~/.zkminer/.env`, its configuration file, the job journal), compared as the same file whatever
  the spelling (a link, a hard link, `..`, case, `\\?\`): the broker would send it to its endpoint
  as the provider's key. The miner then starts no broker (witness serving off), never gives that
  file to the broker, and `zkminer doctor` fails.
- **TLS** is rustls with the compiled-in webpki roots, in the broker (over the sockets the
  connector hands it) and in every other HTTP client of the workspace; nothing links OpenSSL
  (inside the sandbox OpenSSL could not read a CA store). The chain RPC client therefore trusts
  the webpki roots, not the system's CA store.
- **Files.** The broker's one file grant is a directory of its own inside the broker file's
  `spool_dir` (`<spool_dir>/zkminer-witness-broker`), where `blob/v1` bodies are spooled: made
  mode 0700 by the broker on Linux and granted to Landlock through the descriptor it was checked
  on (a link there is refused, not followed); made anew by the miner on Windows with an ACL of
  its account alone and granted to the broker's AppContainer. On Windows the miner makes a missing
  `spool_dir` this account's alone, and refuses one another account can add files or folders to (a
  folder below `C:\ProgramData`, say): that account could keep the broker's own directory taken, and
  the broker would never start. The example the refusals name is
  `%LOCALAPPDATA%\zkminer-broker\spool`. (What an earlier broker left in it, spool files of one that
  ran when the PC stopped without shutting down or anything a compromised broker put there, is first
  moved aside whole, to `zkminer-witness-broker.left-<unix time>` beside it, and paged, `PAGE:
  WITNESS-BROKER-LEFTOVERS`, so that it never keeps the next broker from starting: look at it, then
  delete it.) Nothing else below `spool_dir` is the broker's. (Windows builds before this one
  granted the broker's sandbox all of `spool_dir`,
  and such a grant outlives the build that made it. Before a running miner starts the broker it
  takes such a grant back, with what the files below inherited from it, wherever it would still
  reach something, also when it then refuses the file: on `spool_dir`, on the directories of the
  broker file and its key files (a broker that can write there can rewrite the file that tells
  the miner what to grant it), on the directories the spool is kept apart from (below), and on
  every directory above them; where one cannot be taken back from the directory of the broker
  file or of a key file it names, or one above them, the broker is not started (`PAGE:
  WITNESS-DISABLED`, with the `icacls` line below). One left on any other directory stays until
  removed by hand:
  `icacls "<dir>" /remove:g
  *S-1-15-3-1024-1806167812-2728954249-1946923014-3681870653-508213648-1950848148-1586525179-4275339341`,
  the broker's capability, the same on every PC.) `spool_dir` is still to be a directory
  of the broker's own: the file is refused when `spool_dir` is, or contains, the directory of
  the broker file or of a key file it names,
  and a running miner switches witness serving off (`PAGE: WITNESS-DISABLED`, with the directory
  and what to do) when it is, contains or lies inside the miner's own directory (`~/.zkminer`),
  `[retention] dir`, `[retention] segment_dir` or a temporary directory (`/tmp`, `/var/tmp`,
  `/dev/shm`, `%TEMP%`), or is or contains the directory of the miner's configuration file or
  key file. Each directory is judged by its name and by what it resolves to (links followed as
  far as it exists; on Windows whatever its case, `\\?\` prefix or short name), so a spool that
  is still to be made gets the verdict it will have once it exists.
- **Cached RPC answers are per requester.** Answers to pinned queries are cached by the job's
  requester (its trust domain), so one requester's builder cannot tell, from how fast an answer
  comes back, whether another requester asked the same query.
- **The miner's chain RPC is kept apart by name.** The broker file's `chain_rpc_host` must be the
  host of the miner's `[chain] rpc_url`, and the broker refuses every endpoint on it. Both checks
  compare host **names** (normalized, with the port), not resolved addresses: an endpoint under
  another name that resolves to the same node, or a provider sharing the chain RPC's IP, is not
  caught. Keep builder endpoints on other providers, accounts and nodes. In public mode a file whose
  `chain_rpc_host` is not the miner's chain RPC host is refused when the miner starts the broker,
  which disables witness serving (`PAGE: WITNESS-DISABLED`; inline jobs are unaffected); developer
  mode only warns.
- **A builder cannot buy blameless retries from a healthy node.** An unknown block hash, missing
  state or a block above the head is final (the builder is judged on its own exit) when two
  independent endpoints (distinct host and port) for the chain answer so, when every one that did
  has a fresh head (its latest block stamped within `head_fresh_secs` of now, by default 36 s:
  a node at the chain's head that lacks a block shows it is not on the chain), or when the block is
  deeper than the source's pruning horizon. Only one node whose head is stale or unreadable leaves
  it unconfirmed, and then only a builder that gave up or trapped is retried unblamed (at most 6
  times per job), never one that ran out of fuel, memory or time. Failover skips another alias of a
  node that lagged, so aliases of one URL cannot use up the two lagging attempts before an
  independent endpoint is asked. With one endpoint per chain, a lag that endpoint confirms itself
  (a stale head) is retried; two independent endpoints make every such answer final.
- **Host names** resolve through the connector's resolver, and only global answers outside the
  deny CIDRs, connected prefixes and own addresses become an endpoint's addresses, in both modes.
- **DNS servers** are operator infrastructure the connector's resolver dials, so a stub such as
  `127.0.0.53` is fine; every DNS server's address is added to the deny CIDRs, so no fetch
  connects to one.
- **Developer mode** comes only from the miner: with `[dev] private_network = true` the miner
  starts the broker with `--dev-private-network`, and only then may explicitly configured
  endpoints be private (DNS answers still may not). The broker's config file has no key for it;
  the broker refuses it when an endpoint serves Hemi mainnet (43111) and logs the DEV MODE banner.

## Known limits

- **A targeted outage slashes every lock held.** A submitter can single out one miner (assign it a
  job, or post one only it measures), learn its IP address from the ELF download, and then flood
  its link, or drop its traffic from an on-path position, until the locks pass their deadline and
  grace: each is then slashed in full, and the miner reaches the chain through one RPC endpoint.
  The miner bounds the collateral of every lock it holds and has not settled, across programs and
  submitters, to `[prover] max_locked_stake_fraction` of the stake (default 0.5), counting each
  lock until it settles. That bounds the loss of one round, not of an incident: the cap is taken of
  the stake that is left, so a miner that went on claiming could be lured and cut off again, each
  round taking that share of what remains. So a slash (the on-chain `jobsSlashed` rising, a lock
  ending past its deadline) or a stake fall that a withdrawal and the miner's own release penalties
  do not explain trips a persisted slash latch (`~/.zkminer/slash_latch.json`, labelled against
  Low-integrity workers on Windows): `PAGE: SLASHED` / `PAGE: STAKE-DROP`, no new claims across
  restarts until the operator runs `zkminer resume-claims`, held locks still driven. Clearing it
  while the cause remains allows another round. The latch is the home's: a latch file the miner
  cannot read (or a newer build's) holds every chain and key of the home and is never written over,
  and a key with no record in the home whose chain count of slashed locks is above zero (a key moved
  from another account or PC) starts tripped; a `STAKE-DROP` trip of a key the chain counts no
  slash of is lost with the file. None of this prevents the slash. Size the stake to
  what you accept losing, and run on a DDoS-protected link where you can. These bounds hold against
  an honest chain endpoint only (next).
- **Requester-forced releases are bounded per day, not per job.** A requester can post jobs that
  measure clean and fail after the claim (a guest that needs more memory while proving than while
  measured, among others), each costing the release penalty (5% of a lock the requester may size to
  half the stake: 2.5% of the stake). The post-claim failure breaker holds the submitter and, after
  two submitters, the program, but submitters and programs cost little, and releases caused by too
  little GPU or host memory or a stage after the proof are not attributed to anyone. So every
  penalised release counts toward a persisted daily penalty budget
  (`~/.zkminer/slash_latch.json`): at `[prover] daily_penalty_budget_fraction` of the stake over
  any 24 hours, new claims stop (`PAGE: PENALTY-BUDGET`) until the penalties age out or the operator
  runs `zkminer resume-claims`; held locks are still driven, and the first penalised release of a
  day is paged. The default, 5% of the stake per day (never under three releases at the floor
  collateral, and up to 15% with a quarter of the average daily payout of the last 7 days), is a
  USER DECISION: it lets about two releases at the largest lock through per day and stops a day of
  forced releases (which, without it, could take most of the stake) at that; once a release is
  counted, what the locks still held would cost counts too, so they cannot overshoot it; an honest
  bad day (a failing card) stops claiming too. Over any 7 days the penalties (strangers' jobs left
  out: their pool bounds them) may come to 10% of the stake (up to 30% with the payout term,
  `[prover] weekly_penalty_budget_fraction`), then claiming stops until `zkminer resume-claims`.
  A lower share stops sooner, a share of 1 turns the bound off. The budget lifts as penalties age
  out, so on its own it would let a requester take that share of the stake every day; after the
  budget was reached on `[prover] penalty_budget_days_before_stop` days in a row (default 3) claiming
  stops until `zkminer resume-claims`. That default is a USER DECISION too: three days cost at most
  about three tenths of the stake before a human must look; 0 removes the stop. The record lives in
  the slash latch's file: a file that cannot be used holds every claim, but one deleted forgets the
  day's penalties and the kept failure holds.
- **SP1: a measurement that passed is evidence, not proof, that the job proves.** SP1 has no
  check as cheap as its proof that decides provability by construction, so before a claim the
  measurement runs SP1's provability check in the same execution: the executor's notes, the
  completeness of the run's commits, the shard plan at every shard size a card of the host may
  step down to after running out of memory, and the final memory state. A deep check follows for
  the jobs that need more, executing the job again: within a CPU band the full check (every shard
  the prover would prove traced on the CPU and checked against the whole circuit, its lookups and
  the chain across shards, with randomness the requester cannot see), else the precompile calls
  against their circuits. A refusal of any layer, or a layer asked for that did not run, refuses
  the job before the claim. The deep check's memory is reserved for that request alone, sized from
  the measurement's shard plan, and its Windows worker's commit limit is raised by as much for it
  only: a guest that makes the deep check grow past its prediction is stopped at that limit (or
  its precompile layer at the events the measurement saw), not at the host's. What the CPU check cannot see: trace generation that only
  a GPU runs (some vendors' device kernels), recursion, and the parts of a proof outside the
  shards; a guest that reaches a fault only there passes the check. That is bounded, not closed:
  the prover's own checks then fail the proof within a shard with a typed cause, a failure of the
  job's own releases after one attempt and blocks the (program, ELF, input) on that build, a
  device's failure that repeats exactly on the same card is the backend's and strikes no card, and
  one SP1 job of a stranger that gets past the checks (`PAGE: PRECLAIM-MISS`) stops strangers' SP1
  claims for 7 days, two of anyone's stop every SP1 claim until `zkminer resume-claims`. Jobs
  above the full check's band, past the precompile layer's CPU, or whose deep check does not fit
  the host, are claimed only for listed or paying submitters, at 1% of the stake. The check's CPU is bounded per submitter and for strangers
  together (`[prover.sp1_preclaim]`), runs below the proofs' priority, and is priced into the claim,
  but a requester can still make every miner that sees a job spend that check on it for the price
  of posting and cancelling it (no stake is at risk). Proving before the claim, which would close
  the rest, is not shipped: until it is, every SP1 job is claimed first.
- **Submitters with no paid history can cost at most their caps.** A job whose proof fails for a
  reason of its own is released after one attempt, in seconds, so proving time no longer slows how
  fast a requester's forced releases come. A submitter this miner has not been paid by in 90 days
  (`~/.zkminer/paid-history.json`, built from its own fulfils; a fresh or unreadable file trusts
  nobody) may lock at most 2% of the stake per job, 5% across all such submitters, and their
  release penalties are capped at 1% of the stake over 7 days, after which their jobs wait
  (`[prover.strangers]`). They are not served unbound jobs. A paying submitter's job may lock at
  most four times what they paid in 90 days, and their penalties over that time at most a quarter
  of it. Sybil addresses share the strangers' caps: these bound the total, not each address.
- **Two miners on one key are noticed late.** `miner.lock` stops a second miner of the same home
  only. One elsewhere (another PC, a cloned VM) is seen when this miner's recovery finds a lock of
  the key that it did not claim (within one recovery pass, about 5 minutes): `PAGE: SECOND-SENDER`,
  new claims stop, and such locks are left alone; until then both miners drive the locks each
  journal records. A journal stamped by another machine (a cloned VM or disk on Windows, whose
  firmware UUID differs; a Linux clone often keeps `/etc/machine-id`, and macOS has no stamp) holds
  its locks aside: neither proven nor released, nothing claimed, until recovery finds the journal
  records every lock of the key (a moved home) or the operator starts with `--adopt`. A home
  restored from an older backup onto new hardware has its locks claimed after the backup refused
  until `--adopt` (the page names their cutoffs): missed, they are slashed. Transactions sent from
  elsewhere that claim nothing (a wallet using the key) are not noticed this way.
- **The chain endpoint is trusted for everything it says.** The miner reads each job's terms (its
  price, collateral rate, deadline and program), its own stake and locks, every receipt, and what
  the slash latch watches (`jobsSlashed`, the stake, the staking contract's events) from the one
  `[chain] rpc_url`. A claim it signs names the job and two price floors, nothing else: not the
  collateral it locks, the deadline or the program. So the caps above are applied to the terms the
  endpoint shows. An endpoint that lies, or anyone on the network path of a plain `http://` one
  (who can answer in its place and read a provider key in the URL), can show a job with ordinary
  terms whose claim really locks the whole free stake, keep its fulfil from landing or report one
  that never happened, and hide the slash from the latch, so that the next round goes the same way.
  It can also have the miner pay gas for transactions that cannot succeed. What that can cost is the
  whole stake and the key's ETH, not the `max_locked_stake_fraction` share of one round. The key
  itself never leaves the host. Use an endpoint you run yourself, or a provider you trust, over
  `https://` (a node on this host may be plain `http://`, as far as the next limit allows), and
  keep on the key only what you accept losing to it.
- **A node on this host is whoever listens at its port.** An `rpc_url` on loopback is answered by
  the process listening at that address and port, and any process may listen at a loopback port
  the node does not hold: while it is stopped, restarting or not yet started, and at an address it
  does not listen on (a running node's own address and port are safe while the node holds them
  alone: Windows refuses a second bind of a held address, whatever the second binder sets, unless
  the node itself set `SO_REUSEADDR`, as WSL2's localhost relay does; the miner then refuses both,
  below). Such a process holds the position of the
  endpoint above. `localhost` is connected to as `127.0.0.1`, never resolved: the resolver names
  `::1` first, which a node bound to IPv4 leaves free for any account. On Windows a Low-integrity
  worker keeps the network and can end a node run as an ordinary program of the user's, so before
  each request to such an endpoint the miner reads who listens there (`GetExtendedTcpTable`) and
  sends nothing while two processes listen at the address and port a connection goes to (one took
  the port beside the other, whatever `rpc_listener_accounts` says), nor to one of its own workers,
  to a process below Medium integrity, or to one of an account other than its own, SYSTEM, LOCAL
  SERVICE, NETWORK SERVICE and those named in `[chain] rpc_listener_accounts` (`PAGE:
  RPC-LISTENER-UNTRUSTED`; the endpoint then counts as
  unreachable). Windows does not let a standard account read another account's processes, a
  service's included, so a listener that is a running service's process is judged as the account
  the service manager starts that service as (which only an administrator can change): a node run
  as a LocalSystem, LocalService or NetworkService service needs no entry. For any other listener
  the miner cannot read, naming any account there trusts it, and while the node is down it may be
  any account's. A look is made a moment before the connection, so a process that ended the node
  and took its port in that moment would get that one request: every request is made on a
  connection of its own, after a look of its own, so none is kept for it. On Linux and macOS nothing checks who listens (Linux workers have no sockets): there
  another account of the host can take the port while the node is not on it. The safest set-up is
  a node run as the miner's own account, started before the miner, on a PC no other account logs
  on to.
- **A fee spike above the ceiling can outlast a lock.** No transaction of the key bids a tip above
  `[chain] fee_ceiling_gwei`, and none bids a max fee above what the balance admits. While blocks
  are full at a higher tip (or the base fee is above what the balance lets a fulfil bid), a lock's
  fulfil and its release both wait; one that waits past its deadline and grace is slashed in full.
  Within the ceiling the miner orders what it has: a release due first takes the nonce of a fulfil
  held at its limit, and its own stuck self-transfers climb. The ceiling is read at start (README,
  "ETH for gas"): raising it takes a keep-locks restart, after which the pending fulfils and
  releases recorded in the journal are sent again and re-bid at their own nonces.
- **A Mac has no worker confinement.** On macOS the inline workers and the SP1 server are not
  confined at all ("Inline workers: confined", its macOS paragraph): a guest that escapes its
  executor there runs as the miner's user, reads the key file or the key in the miner's starting
  environment, and has the network. Every boundary this document draws between the miner and a
  worker is Linux's (Landlock, seccomp, cgroups) or Windows's (Low integrity). Run a Mac miner as a
  macOS user of its own, with a key that holds only what mining needs
  ([docs/macos-beta.md](docs/macos-beta.md), "No confinement on a Mac").
- **The jobs the miner sees are a bounded set that requesters can fill.** The miner keeps at most
  4,096 Open jobs, 512 per submitter address, and a job it drops is not seen
  again until a restart. When the set is full the jobs it cannot claim go first (those whose
  program's registry entry lists no ELF source, or, for SP1, no `elf_hash` yet), then the lowest
  priced, and between jobs of one price those of programs whose ELF it has not fetched in this run;
  a job that could not be measured for six hours is dropped. So a requester can still keep
  lower-priced jobs out with jobs priced above them that name a program it registered, for as long
  as it leaves them open (its deposits come back when it cancels them).
- **Measuring a job is free to its requester.** A requester with many addresses can keep the
  measure workers busy with jobs it never lets anyone claim. Submitters are served least-used
  first, so an address that measured nothing in the last hour goes before one that did; only a
  submitter this miner has been paid by in this run is protected from that: while it asks, the
  others hold at most a quarter of a backend's measure workers (at least one) between them. A
  measurement that runs out of time counts against its submitter and, from several submitters, its
  program; one that runs to the cycle cap or fails after half its time limit counts against its
  submitter only (a guest's run time can depend on its input). Each is then not measured for a
  while (30 minutes, doubling up to a day); a requester that posts each such job from a new address
  is not held. While it keeps that up, other new submitters' jobs
  are measured slowly or not at all. What was measured, and who paid, are not kept across a
  restart.

- **DNS lookups leak, to public resolvers.** Resolving a requester's name tells the
  DNS-over-HTTPS resolver the name, and the name's own DNS servers that the resolver asked, and
  when (not this host's subnet: Client Subnet is asked off). Where the compiled-in resolvers are
  blocked (a network that filters DNS-over-HTTPS), requester names do not resolve until
  `[egress] doh_resolvers` names one that is reachable.
- **The miner is a timing oracle for public hosts.** Whether and how fast a public address
  answers is observable to the requester; the guard bounds where connections go, not what can
  be inferred from public ones.
- **Global addresses inside your own network, farther than two hops.** The guard sees the
  host's interfaces, routes, sites and public addresses, refuses the IPv6 /32 and the IPv4 /16
  around them, makes a host with a public IPv4 interface address or an uplink that is not
  plainly physical list its `internal_ranges` (at startup and whenever that appears later), and
  refuses whatever is not shown to be past `near_hop_limit` hops. What remains is your organisation's own
  space beyond all of that: a VPC neighbour or campus subnet more than two hops away and outside
  the sites and the ranges you listed, an IPv6 organisation wider than `ipv6_site_prefix_len`
  on a host without a public IPv4 address, a policy-based IPsec tunnel that installs no routing
  table of its own (its policies are not readable without privileges), or a service that
  trusts this host's public address by allowlist. List such ranges in `[egress]
  internal_ranges` or `deny_cidrs` (and raise `near_hop_limit` where your network is deeper).
  On a cloud host, also block the metadata service inside the instance (IMDSv2 required, hop
  limit 1, or the endpoint off) as defense in depth.
- **The near-hop probe's own limits.** The guard admits a destination as far only on positive
  evidence (a router past the limit said the probe ran out of hops), never on silence; it is
  not a proof that the destination is far, only that the probe's own path crossed
  `near_hop_limit` decrementing routers, under the four assumptions under "Nothing within two
  hops" above. What that leaves:
  - **A forger that sees the probe's SYN** (root on a near host, an on-path or on-link
    attacker) can send the "time exceeded" itself and have a near destination admitted: a
    hostile LAN gets no protection from this check, as from any distance test. (macOS and Linux
    abort a connecting socket on the first ICMP error they accept, so a forged one that arrives
    before the destination's answer is enough; no drop is needed.) Unprivileged processes on
    Linux and macOS cannot send one (tested), nor can an off-path party without the probe's
    sequence number.
  - **Definitional cases read far**, as they did before the S3 review: a router reached on its
    own addresses through policy routing or a VRF leak (it sends "time exceeded" for its own
    address), a userspace NAT64 (tayga) that uses several hop-limit units in one box, a second
    NAT router or a VM's NAT that routes, hiding a hop (at the default limit the ISP's first box
    is then far; a VM's NAT that re-creates each connection from the host makes every
    destination near instead, above), a carrier-grade NAT hairpinning to the operator's own port
    mapping (PCP), a
    transient routing loop, a stateless per-packet balancer that sends the connection another
    way than the probe.
  - **Silent paths refuse.** A path whose routers at hops `N` to `N+2` send no "time exceeded"
    (many cloud providers' networks, EC2 included, and corporate edges that filter ICMP)
    refuses every destination, every time; a router rate-limiting its ICMP refuses some. Cloud
    servers are out of scope for now. Windows refuses every decision (its TCP does not report a
    Time Exceeded; public mode is not supported there, above).
  - **Per-connection balancers.** The connection is made from a new local port, not the far
    probe's (the owner's decision: stateful home or carrier-grade NATs keep the probe's session and drop a second SYN on the
    probe's 4-tuple (measured on this project's own IPv4 home path: every connection that reused the
    probe's port timed out, a new port connected at once). A per-connection multi-WAN balancer
    (mwan3 style) that routes connections over unequal paths can therefore send the connection another way than its probe:
    in the lab, with paths of 2 and 4 hops to the same near host, 4 of 13 and 8 of 17 connections
    after a far verdict (two runs) reached it over the 2-hop path (with the probe's port reused, 0 of 18). The same
    residual as before the S3 review.
  - **What the probes cost.** A near host does receive the probes' SYNs (and answers them: a
    handshake or a reset, never data) before the connection is refused. A transparent proxy
    within the limit answers for every destination, so every connection through it is refused.
    A router that does not decrement the hop count is invisible to the probes. A destination
    whose evidence comes late costs up to 1.5 s a round (two rounds and a 1 s pause at most),
    and every connection is decided afresh (three decisions a second per family after a burst
    of six).
- **What the routing checks cannot see.** The kernel is asked as a connection's route
  lookups are made: with the destination port and (IPv4) the source address the kernel picks,
  firewall mark 0, and no source port (one is chosen after these lookups; a rule that selects by
  source port is followed by the kernel's third lookup only). So a source-port rule (`sport`), a
  mark that a firewall (nftables/iptables `OUTPUT` mangle) sets on the miner's packets, a VRF
  the miner is run inside (`ip vrf exec`), and eBPF or netfilter rerouting are not followed for
  that connection; the prefix model still refuses every specific route of every table that is
  not the default path, and every destination rule's prefix. If you route the miner's own
  traffic by source port, mark or cgroup, list what those paths reach in `[egress] deny_cidrs`.
  A destination rule into a table that routes it out the same uplink is refused all the same
  (refusing too much). Routes and rules are read on Linux; macOS reads its routes (it has no
  rules; see "The network guard on macOS"); on Windows the one routing table is
  read, and a WFP callout or a VPN client's per-application redirect is not followed. Windows
  does not tell a PPPoE dial-up from a VPN, so a PPPoE uplink there needs `[egress]
  internal_ranges` (`[]` if there are none).
- **Public-address discovery depends on outside services.** If the reflectors cannot confirm
  a family's address (a firewall blocking outbound DNS and HTTPS to them, an outage), no
  requester connection goes out over that family until they can or `[egress]
  public_addresses` names it: the miner stays safe and stops fetching. Where TCP to the HTTPS
  reflector is **blocked outright** (refused or filtered, never answered by an impostor), the two
  DNS reflectors agreeing still confirm, so a box that blocks it and answers both DNS queries
  alike with a forged address (or a transparent DNS proxy that forwards both from its own
  address) has that address confirmed; the near-hop probe still catches a home router behind
  it, not a carrier-grade NAT pool farther away. A box that answers the HTTPS connection itself
  (any certificate this host does not trust) makes the DNS agreement count for nothing. A host
  whose public address changes without any change on the host (a new address from the ISP) is
  caught at the next discovery, at most 5 minutes later; while the reflectors are unreachable,
  the last confirmed address counts for at most 10 minutes after it was confirmed.
- **The facts can be a second stale.** A host that just joined a network is judged on facts at
  most a second old (a refusal re-reads them at once, and every connection is checked again once
  made). Facts that cannot be read again are trusted for 2 seconds more, then refuse.
- **NAT64 prefixes the host cannot learn.** A network-specific NAT64 prefix is learned from
  the host's DNS servers (RFC 7050); a translator reached without DNS64 (a static route to a
  NAT64 box, a DNS64 the host does not use) must be named in `[egress] nat64_prefixes`. On Linux
  a router's PREF64 is read only from advertisements the kernel processes while the miner runs,
  and only from the IPv6 default gateway (none where systemd-networkd or NetworkManager handle
  router advertisements themselves, which keep it to their own interfaces). Windows reads no
  router advertisement: on a network that names its prefix only there (PREF64, which Windows'
  own CLAT uses), a Windows host behind a CLAT refuses IPv6 destinations until the prefix is
  configured, and one with no IPv4 route at all and no CLAT judges `<prefix>::<private IPv4>` as
  an ordinary address unless the prefix is configured: name it in `[egress] nat64_prefixes`. A
  DNS64 that answers `ipv4only.arpa` with one of its two addresses only reveals nothing. On an
  IPv6-only host, addresses under a prefix are refused until the translator's IPv4 address is
  learned through it (or stated in `public_addresses`). The
  witness broker learns the prefix itself at startup and also gets, from the miner, the
  refusals it implies as prefixes; under a prefix shorter than `/64` that is the whole prefix
  (its "u" octet sits inside the embedded address), so the broker reaches no IPv4-only
  endpoint through such a translator.
- **Plain `http` and any port** are still accepted for program URLs on public addresses, as
  before; content hashes, not the transport, protect the bytes.
- **The broker's requester path is not in use yet.** Requester-chosen URLs (builder URIs, later
  phases) will go through the broker's requester floor (global, not an operator endpoint, port
  443), which stays public in developer mode; nothing calls it today.
- **Your own endpoints are trusted.** The chain RPC and the fixed download URLs are not
  checked by the guard: requesters cannot change them, and a local chain node is a normal
  setup (who may listen at its port: "A node on this host" above).
- **What an escaped guest in an inline worker can still do.** It cannot open a socket or connect
  anywhere, make a namespace, mount anything or change a file's metadata, but it keeps what the GPU
  stack needs: the GPU device nodes and their ioctls (a kernel driver bug is outside this model),
  reading the system's files and its own `/proc` entries (an SP1 worker or server all of `/proc`:
  other processes' command lines and status, not their memory or environment), and writing the
  caches listed above, which other GPU programs of the same user also load (a confined worker could
  poison an Intel kernel cache or risc0's CUDA Groth16 cache for them), and its own segment
  directories, which are on disk: it could fill the filesystem they are on. An SP1 server can write
  the Groth16 queue's lock files, which every SP1 server of the user on the host shares: it can hold a
  slot, and so delay the others' final wraps. Nothing of the uid's in `/dev/shm` can be opened (the
  system's listing of `/dev` still shows the names there). A witness
  proof's worker can read every bundle in the retention store, other requesters' included.
  Its results go back to the miner over its pipe, and a guest controls its journal, so anything it
  can read it can publish: keep secrets out of the readable paths.
- **A Low worker can still bring the miner down from outside (Windows).** It can neither open,
  read nor end the miner's process, but it shares the PC: a worker's job has no memory limit
  (Windows counts a card's video memory as committed memory, and the amount differs by vendor and
  driver), so a guest that took its worker over can commit memory until the system has none, or
  fill the system disk, and every process then fails to allocate, the miner included, which ends
  at once with no crash line and no page (a Rust allocation failure aborts); and code that reaches
  the GPU driver can hang the card until Windows resets it (every proof on that card fails, and a
  sixth reset within a minute stops the PC with a bug check). The crash-loop limit (three runs
  ended in the middle of one job's proof release it) bounds the repeats only where something
  starts the miner again: run it as a service.
- **The PC's own housekeeping (Windows).** The stay-awake request the miner keeps while it holds a
  claimed job does not stop a sleep someone asks for (the Start menu, the power button, a closed
  lid), the action at a critical battery level, or, on a Modern Standby laptop on battery, a sleep
  five minutes after its timer; a lock whose deadline passes meanwhile is slashed in full. A
  sign-out, a restart of Windows (Windows Update makes them by itself) or a power cut ends an
  interactive miner with no stop run (it loads gdi32 and user32, and Windows does not tell such a
  process of a shutdown or a sign-out): its locks stay in the journal, and nothing starts it
  again unless it runs as a service or a logon task. A wall clock that jumps forward by more than
  a job's remaining time makes the miner release the job at the penalty (every stop decision reads
  the larger of the PC's clock and the chain's); Windows does not correct a clock more than 15
  hours off by itself. A real-time scanner may lock or remove a file it does not like: a program
  it removes from the ELF cache is never claimed, a worker binary it removes loses every job its
  backend held, and a risc0 proof's segment files, which hold the guest's memory, are written
  masked (each XORed with a keystream of its own), so no byte the guest chose reaches the disk
  for a scanner to match. Keep the scanner on; restore and report a binary it flags.
- **An SP1 seal is not verified by the miner.** What a worker returns as a proof is checked in the
  miner's own process before anything is built on it. A RISC Zero Groth16 proof (inline and
  witness, and the Groth16 leg of the hybrid id) is verified there for the job's `programId` and
  the journal it came with, under the linked risc0's verifier parameters, which is what the
  chain's verifier decides. One that fails is never sent: an inline job's is a failed attempt of
  its card (the worker is ended and the job proven again on another), a witness lock is
  released. This build links no SP1 verifier, so an SP1 seal is held to its size and its
  circuit's 4-byte prefix only (and its journal to the job's binding). An SP1 worker under an
  escaped guest's control can therefore still return a seal the chain's verifier refuses: that
  costs one reverted fulfil's gas and the release penalty of that lock. A single-leg Keccak STARK
  proof carries no Groth16 seal; its receipt is re-proven by the CPU unit and that result is
  verified. The CPU unit is the one worker kept across every requester's job, so it is ended
  after any answer that is not a receipt (a refusal of the receipt included) and after a receipt
  that fails the miner's check; a fresh one serves the next job. When it refused a receipt, or its
  answer failed the check twice, the miner checks the GPU worker's receipt itself: only a receipt
  that fails that check too is held against the proving card (and a witness caller); one that
  verifies makes it the unit's failure, paged as `PQ-UNIT-FAILED`.
- **System V IPC of an inline worker (Linux).** The confinement of the inline workers and of
  SP1's server leaves the System V IPC calls open (`shmget` and `shmat`, message queues,
  semaphores): it has not been shown that the GPU runtimes do without them, and Landlock has no
  say over them. (The witness sandboxes refuse them.) A guest that escaped its executor in such a
  worker can therefore:
  - leave memory behind. A shared-memory segment is charged to the worker's cgroup while the
    cgroup exists, but it is not a process: ending the worker (`cgroup.kill`, the reaper) does
    not remove it, and with the kernel's default `kernel.shm_rmid_forced=0` it stays, with its
    pages, until `ipcrm` or a reboot, outside every worker's memory ceiling. One worker's life
    can leave up to its ceiling behind, and each worker started after it that meets such a guest
    as much again: the host's free memory shrinks, the miner claims less, and proofs already
    claimed can fail for memory. On a host that only mines, set `kernel.shm_rmid_forced=1` (in
    `/etc/sysctl.d`): a segment then goes with the last process attached to it, so with the
    worker. (It breaks programs that expect a segment to outlive its processes.) `ipcs -m -p`
    lists what is left and the pid that made each; `ipcrm -m <id>` removes one;
  - reach every System V segment, queue and semaphore set of the miner's user by key or id,
    whatever Landlock grants. Another program of that user that keeps data in one (the MIT-SHM
    images of an X11 session, a database) can be read or changed, and two confined workers can
    pass data to each other this way: one more reason to run the miner as a user that runs
    nothing else.

  It cannot reach another user's objects (their permission bits hold), and none of this opens a
  file, a socket, another process's memory or the key.
- **Commit a Windows worker leaves behind, or puts where it is not counted.** The Windows twin of
  the item above. A guest that escaped its executor in a Low worker can make a pagefile-backed
  section and hand it to another Low process it can open (another worker's `sp1-gpu-server`, which
  keeps its token's default access list): the section's commit then outlives the worker's job and
  counts against its holder, and no job limit sees it. It can also hold kernel pool (unread pipe
  writes, handles), which no job limit counts either; the miner counts each process's pool quotas
  in what it reads of a worker, but bounds neither. Such commit fails other proofs on the PC, each as
  an attempt of its own job (it is never taken as a reason to excuse one), and a holder's learned
  figure can rise by an eighth per proof while it holds what another made; it goes when its holder
  ends, or at a reboot.
- **SP1's shared memory.** SP1's executor shares the guest's memory and trace ring with its runner
  process through memfds, which have no name. That hides them from confined processes only: an
  unconfined process of the same uid (the miner, a worker before it confines itself, `rocm-smi`, or
  anything else the user runs) can still open them through `/proc/<pid>/fd`, as it could the named
  `/dev/shm` objects before. Run SP1 under a user that runs nothing else. The memory a process
  allocates through such a descriptor is bounded by the worker's cgroup (`MemoryMax`) and the host's
  RAM, not by the size of `/dev/shm`, and SP1's memory limit, which watches the runner's resident
  memory, does not see pages written through a descriptor and never mapped. Like every process that
  runs a guest, the runner is confined, and memfds of its own were already open to it (its seccomp
  filter does not refuse `memfd_create`), so sharing memory this way gives it nothing new. A worker
  offers SP1 only with a server whose executor shares memory this way (`sp1-gpu-server
  --capabilities` lists `fd-shared-memory`), and gives SP1 up on its slot if its own executor cannot
  run a small guest once confined. A declined slot is tried again with a fresh worker after ten
  minutes, then after twice the last wait, up to an hour, so a passing condition of the host does
  not take SP1 off it for good; a worker that still cannot run declines again before any job reaches
  it: an old server at its handshake, a measure worker in its set-up (where it runs that small
  guest, before anything of a requester's is sent to it), a proving worker in its next benchmark.
  A worker says so by its exit status, and the miner believes that only from a worker it has sent
  no requester's guest. One that exits the same way while it holds a guest has died like any
  other worker (the guest may have taken it over and chosen the status): the job answers for it as
  for a crash, and the slot starts a fresh worker, instead of being out of use for those ten
  minutes with nothing held against anyone.
- **Workers without a cgroup of their own.** With neither a delegated cgroup nor a systemd user
  manager (a container without systemd, another init), the miner logs that a worker is in no cgroup
  of its own, and the worker and what it starts end by process group, which a confined process
  cannot leave (the reaper kills that group too). A scope adopts its worker after `exec`: what the
  worker itself starts before the scope holds it (before its first command, so nothing a guest
  started) stays outside the scope and ends by process group.
- **Filesystems mounted later, or remote underneath.** A network or FUSE filesystem mounted while
  workers run ends every worker and everything they started (the miner's mount watch; each
  confined process also watches its own table) and refuses every later guest, but a guest that
  already escaped its executor has the moment between the mount and the kill (the kernel's
  notification, then microseconds) to look a name up on it: mount nothing of the kind while the
  miner runs. A builder runner, an execute worker or the broker
  checks only when it starts (each runs briefly per job, the broker for as long as the miner).
  Filesystems are judged by their own
  type, so storage that is remote underneath a local type is not seen: a block device on iSCSI,
  NBD, Ceph RBD or a file on NFS holding an `ext4` (a cloud VM's network disk included: such I/O
  carries no name the process chose), or an `overlay`/`ecryptfs` with a layer on a network
  filesystem that is not in the mount table.
- **Descriptors passed between confined processes.** `SCM_RIGHTS` over a Unix connection hands
  over an open socket, network ones included. The only connection a confined process keeps is an
  SP1 worker's to its own server, and both ends are confined from before either runs a guest, so
  neither has a network socket to pass. A confined process has no way to obtain one from an
  unconfined process: it cannot connect to one, and only its own worker connects to a server
  (another local program of the user could, but would have to choose to hand it a socket).
- **The server's socket.** Before its first connection the server may create Unix sockets in
  its worker's private temporary directory (no longer anywhere below `/tmp`); it runs only its
  own code then. Other local processes of the same user can connect to its socket, as before;
  another user's cannot (on Linux the directory is the worker's alone, and both ends refuse a
  peer of another uid). On macOS the socket is still in `/tmp`: both ends refuse another user's
  peer there too, but another user who creates the socket's path first keeps the server from
  starting (see `docs/macos-beta.md`).
- **What an escaped builder can still learn about the host.** The builder runner and the
  execute worker open no files (Landlock), start in `/`, and may not call `uname`, `sysinfo`,
  `readlink*`, `access`/`faccessat*`, `statfs`/`fstatfs`, the `*getxattr`/`*listxattr` family or
  `chdir`/`fchdir`; `statx` fails as unimplemented. `stat` by path (`newfstatat`) stays open:
  Rust and glibc need it, and only a mount namespace (the system mode, not implemented) hides
  the filesystem from it, so a compromised builder can still tell whether a path exists and read
  its size, owner, mode and times, though never its contents. No such lookup leaves the host: the
  runner and the worker refuse to start while a network or FUSE filesystem, or an automount map,
  is within reach (see "Filesystems within reach" above). They also may not read the mount
  table (`listmount`/`statmount`, which would show the internal host names of NFS or CIFS
  servers), the LSMs (`lsm_list_modules`, `lsm_get_self_attr`), `ustat` or `sysfs`, nor the
  session or process group of another process (`getsid`/`getpgid` of any pid but their own);
  their `argv[0]` is the binary's file name. What remains, irreducibly without a mount and pid
  namespace: whether `/proc/<pid>` exists for any pid (so the host's process ids, and with `stat`
  their owners, can be enumerated), the boot time (`CLOCK_BOOTTIME`), the kernel version (the
  vDSO's ELF note, readable without a syscall), the CPU count (`sched_getaffinity`), and the
  absolute path of the binary the miner started (`AT_EXECFN` in the auxiliary vector: the kernel
  records the path `execve` was given).
- **What a compromised broker can still do.** Within its sandbox, with the connector: open
  connections to the operator's configured endpoints only (at the paced rate), and send them
  anything — including requests its method sets would refuse, with the provider keys it holds.
  It can keep them open: on Windows at most twice an endpoint's `max_concurrency` plus eight at
  once and 1024 in all (the connector relays them and counts them), on Linux as many as its
  process may hold descriptors (the limit the miner was started with). On Windows the miner copies
  every byte of them, so a compromised broker can make it copy as fast as those endpoints send
  and take bytes, up to the relays' 64 MiB a second (asynchronous I/O on the miner's runtime; no
  thread waits on it).
  So an endpoint's own exposure (an operator node with admin APIs, a provider account's quota)
  is reachable by a broker compromise; keep endpoint nodes minimal (§11.1 of the design: `eth`,
  `net`, `web3` only) and keys scoped. It can lie to the miner about fetch results (the guest
  re-checks everything it uses) and read and write its own directory inside `spool_dir`
  (nothing else there, or anywhere). It can fill the filesystem that directory is on: the spool
  quota is a count the broker keeps itself, and its cgroup (its job object on Windows) caps
  memory and processes (on Windows also its share of the CPU, its threads and its handles), not
  disk. Keep `spool_dir` on a filesystem of its own or under a quota,
  apart from the miner's logs, its journal, `[retention] dir` and `[retention] segment_dir`,
  which a full disk would stop. What it writes to its log reaches the miner's log files only up
  to 256 KiB a minute (the rest is dropped and counted in one line). It cannot reach any other host,
  port, or address, private or public, nor resolve a name: every socket it holds was connected
  by the miner to an admitted address, and it can neither reconnect one (no `connect`) nor
  re-route one (no socket option but `TCP_NODELAY`, IP-level control messages ignored by TCP, no
  capability). On Windows it holds no socket at all: each of its connections stays in the miner,
  which relays the bytes over a pipe, and a pipe end cannot be connected anywhere. Bytes it writes
  go to the peer the connector chose and nowhere else.
