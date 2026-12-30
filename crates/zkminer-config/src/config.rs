use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

/// Top-level configuration for zkminer.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ZkMinerConfig {
    #[serde(default)]
    pub chain: ChainConfig,
    /// Empty on a chain with a built-in deployment: filled from it at load, and then not written.
    #[serde(default, skip_serializing_if = "ContractAddresses::is_from_builtin")]
    pub contracts: ContractAddresses,
    #[serde(default)]
    pub wallet: WalletConfig,
    #[serde(default)]
    pub prover: ProverConfig,
    /// Witness-construction jobs (docs/witness-construction-jobs.md §19); off by default.
    #[serde(default)]
    pub witness: crate::witness::WitnessConfig,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retention: Option<crate::witness::RetentionConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub broker: Option<crate::witness::BrokerSection>,
    /// Developer settings: never for a miner on a market. Not written when off.
    #[serde(default, skip_serializing_if = "DevConfig::is_off")]
    pub dev: DevConfig,
    /// The network guard's operator settings. Not written when empty.
    #[serde(default, skip_serializing_if = "EgressConfig::is_empty")]
    pub egress: EgressConfig,
    /// Where guest ELFs stored on Hemi as contract code are read. Not written when empty.
    #[serde(default, skip_serializing_if = "ArtifactsConfig::is_empty")]
    pub artifacts: ArtifactsConfig,
    /// Top-level keys and tables no field reads (a misspelt `[chian]`): reported by
    /// [`Self::key_issues`], never written back.
    #[serde(flatten, skip_serializing)]
    pub unknown: BTreeMap<String, toml::Value>,
    /// The file this config was read from (`None`: built in code, or the defaults). For messages.
    #[serde(skip)]
    pub source: Option<PathBuf>,
}

/// `[artifacts]`: the endpoint guest ELFs stored on Hemi as contract code (`hemi-code://` storage
/// URIs of the Custom type) are read from. Without `rpc_url` those URIs are skipped and a program's
/// other URIs serve its ELF, as before. Unknown keys are refused.
///
/// The witness broker's own file has an `[artifacts]` table too, for witness builders; this one
/// is the miner's, for ELFs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactsConfig {
    /// A JSON-RPC endpoint of the chain in `[chain] chain_id`, on another host than `[chain]
    /// rpc_url`: a program's registrant chooses how many chunks every miner reads before it can
    /// measure the program's jobs (up to 1,224 `eth_getCode` reads), and those reads must not delay
    /// claims and fulfils on the chain RPC or count against its rate limit. The same host is
    /// allowed only in developer mode (`[dev] private_network`), for a local test node. It may
    /// carry a provider key: it is never logged (logs name its host). Default: unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rpc_url: Option<String>,
    /// Ceiling on JSON-RPC requests per second to `rpc_url` (a batch of chunk reads is one
    /// request). Default: 2.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_requests_per_sec: Option<u32>,
    /// The largest ELF read this way, in bytes: a manifest declaring more is skipped before any
    /// chunk is read. At most 30,079,800 (what one manifest can list). Default: 16 MiB.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_elf_bytes: Option<u64>,
}

/// The default `[artifacts] max_requests_per_sec`.
pub const DEFAULT_ARTIFACT_REQUESTS_PER_SEC: u32 = 2;
/// The default `[artifacts] max_elf_bytes`.
pub const DEFAULT_MAX_HEMI_CODE_ELF_BYTES: u64 = 16 << 20;
/// The largest artifact one manifest can describe: its most chunks, each at most a full chunk body.
pub const MAX_HEMI_CODE_ARTIFACT_BYTES: u64 = zkminer_witness::manifest::MAX_MANIFEST_CHUNKS as u64
    * zkminer_witness::manifest::MAX_CHUNK_BODY as u64;

impl ArtifactsConfig {
    fn is_empty(&self) -> bool {
        self == &Self::default()
    }

    /// `max_requests_per_sec`, or its default.
    pub fn requests_per_sec(&self) -> u32 {
        self.max_requests_per_sec
            .unwrap_or(DEFAULT_ARTIFACT_REQUESTS_PER_SEC)
    }

    /// `max_elf_bytes`, or its default.
    pub fn elf_bytes(&self) -> u64 {
        self.max_elf_bytes
            .unwrap_or(DEFAULT_MAX_HEMI_CODE_ELF_BYTES)
    }
}

/// The host of `url`, lowercased and without IPv6 brackets; `None` when it does not parse or has
/// none.
fn url_host(url: &str) -> Option<String> {
    let u = zkminer_netguard::Url::parse(url).ok()?;
    let host = u.host_str()?;
    let bare = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    Some(bare.trim_end_matches('.').to_ascii_lowercase())
}

/// `[dev]`: developer settings. Unknown keys are refused, so a misspelt switch fails loudly instead
/// of leaving the guard in a state nobody chose.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DevConfig {
    /// Lets connections a requester causes (a program's ELF download URLs and their redirects)
    /// reach non-public destinations: loopback, the LAN, link-local, the host's own addresses.
    /// For local test networks and test scripts only, which serve programs from this machine.
    /// The ONLY way to turn the network guard off: there is no environment variable or flag.
    /// Needs [`Self::chain_id`] equal to `[chain] chain_id` (which the RPC confirms at startup);
    /// refused on Hemi mainnet (43111) whatever it says; announced by a warning at every start.
    /// Default false.
    #[serde(default)]
    pub private_network: bool,
    /// The test network `private_network` is meant for: it takes effect only on a config whose
    /// `[chain] chain_id` is this id. A config copied to another network (or a production
    /// deployment under a new chain id) then refuses to start instead of opening the guard there.
    /// Default: unset (and `private_network = true` without it is refused).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain_id: Option<u64>,
    /// A fixed DA backlog reading, in estimated bytes, for witness-job claim gates and fulfils
    /// (docs/witness-construction-jobs.md §5.5) and `zkminer artifact publish`, in place of reading
    /// the chain. For a local test network whose node serves no `l1GasUsed` in its receipts
    /// (anvil), where the reading is otherwise always unknown and every witness job is held. Only
    /// on a chain with no HemiProve deployment ([`DEPLOYED_CHAIN_IDS`]), or on a deployment's chain
    /// id when the RPC is on loopback (a local fork of it): never against the real testnet, whose
    /// shared router the backlog rule protects, and never on Hemi mainnet. Default: unset (read the
    /// chain).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub da_backlog_bytes: Option<u64>,
}

impl DevConfig {
    fn is_off(&self) -> bool {
        !self.private_network && self.chain_id.is_none() && self.da_backlog_bytes.is_none()
    }
}

/// `[egress]`: the network guard's operator settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EgressConfig {
    /// Extra CIDRs no requester-caused connection may reach (`"203.0.113.7/32"`, `"2001:db8::/32"`,
    /// or a bare address): the addresses of the rest of your fleet, your VPC's ranges, and this
    /// host's public address behind NAT if discovering it fails or is off. The host's own
    /// addresses, the networks it is connected to or routes off its default route, its IPv6 site
    /// and its DNS servers are refused already.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deny_cidrs: Vec<String>,
    /// The site around each of this host's own global IPv6 addresses that is refused: its
    /// enclosing /N, 16..=64 (default 32: what an organisation — a campus, a company — usually
    /// holds, whose other networks hold its other machines). The default also refuses the rest of
    /// this host's own ISP's /32 over IPv6 (a name there that also has an IPv4 address still
    /// connects over IPv4); set it longer (48, 56) if that is in the way and your site is no wider.
    #[serde(
        default = "default_ipv6_site_prefix_len",
        skip_serializing_if = "is_default_ipv6_site_prefix_len"
    )]
    pub ipv6_site_prefix_len: u8,
    /// The site around each global IPv4 address on one of this host's interfaces that is
    /// refused: its enclosing /N, 8..=32 (default 16). A host numbered from public IPv4 space sits
    /// in a network (a campus, a data centre) whose other subnets the default gateway reaches.
    #[serde(
        default = "default_ipv4_site_prefix_len",
        skip_serializing_if = "is_default_ipv4_site_prefix_len"
    )]
    pub ipv4_site_prefix_len: u8,
    /// Learn this host's public addresses behind NAT (asking fixed reflectors — Google's and
    /// Cloudflare's DNS ones, and Cloudflare's over HTTPS — which address the query came from)
    /// and refuse them. Default true. While a family this host routes has no known public
    /// address, requester connections over it are refused; off, `public_addresses` must name one
    /// per family.
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub discover_public_addresses: bool,
    /// This host's public addresses (behind NAT, its router's; on an IPv6-only host behind NAT64,
    /// the translator's IPv4 address), as you know them: refused as its own, and a family named
    /// here counts as known when discovery cannot reach the reflectors (DNS filtered or
    /// intercepted, HTTPS to 1.1.1.1 blocked).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub public_addresses: Vec<String>,
    /// The ranges of your own network that this host reaches by the same route as the internet
    /// (a campus's or data centre's public ranges, your VPC's, what a full-tunnel VPN leads to):
    /// refused like `deny_cidrs`. Required (`[]` if there are none) on a host with a global IPv4
    /// address on an interface or an uplink that is not plainly physical (a tunnel, a VPN's `ppp`,
    /// a default route in a table other than `main`, …): judged at startup and again whenever the
    /// host's network changes, and while it is required and unset, no requester-caused
    /// connection is made.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub internal_ranges: Option<Vec<String>>,
    /// The hop limit of the probe sent right before every requester-caused connection: a
    /// destination that answers within this many hops is this host's own network and is refused.
    /// 2..=16, default 2.
    #[serde(
        default = "default_near_hop_limit",
        skip_serializing_if = "is_default_near_hop_limit"
    )]
    pub near_hop_limit: u8,
    /// The DNS-over-HTTPS resolvers requester host names are resolved with (never the system
    /// resolver), as `https://` URLs whose host is a public IP literal
    /// (`"https://9.9.9.9/dns-query"`). Default: Cloudflare's, Google's and Quad9's, built in.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub doh_resolvers: Vec<String>,
    /// NAT64 network-specific prefixes this host's translator uses (RFC 6052: a /32, /40, /48,
    /// /56, /64 or /96 of IPv6, e.g. `"2001:db8:64::/96"`). An address under one carries an IPv4
    /// address the translator connects to from its own IPv4 side, so it is judged by that IPv4
    /// address: a private or metadata address there is refused. The prefix a DNS64 resolver uses
    /// is learned at startup by asking this host's DNS servers for `ipv4only.arpa` (RFC 7050);
    /// name it here when that cannot work. The well-known `64:ff9b::/96` needs no entry.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nat64_prefixes: Vec<String>,
}

fn default_ipv6_site_prefix_len() -> u8 {
    zkminer_netguard::DEFAULT_IPV6_SITE_PREFIX_LEN
}

fn is_default_ipv6_site_prefix_len(n: &u8) -> bool {
    *n == zkminer_netguard::DEFAULT_IPV6_SITE_PREFIX_LEN
}

fn default_ipv4_site_prefix_len() -> u8 {
    zkminer_netguard::DEFAULT_IPV4_SITE_PREFIX_LEN
}

fn is_default_ipv4_site_prefix_len(n: &u8) -> bool {
    *n == zkminer_netguard::DEFAULT_IPV4_SITE_PREFIX_LEN
}

fn default_near_hop_limit() -> u8 {
    zkminer_netguard::DEFAULT_NEAR_HOP_LIMIT
}

fn is_default_near_hop_limit(n: &u8) -> bool {
    *n == zkminer_netguard::DEFAULT_NEAR_HOP_LIMIT
}

fn default_true() -> bool {
    true
}

fn is_true(b: &bool) -> bool {
    *b
}

impl Default for EgressConfig {
    fn default() -> Self {
        EgressConfig {
            deny_cidrs: Vec::new(),
            ipv6_site_prefix_len: default_ipv6_site_prefix_len(),
            ipv4_site_prefix_len: default_ipv4_site_prefix_len(),
            discover_public_addresses: true,
            public_addresses: Vec::new(),
            internal_ranges: None,
            near_hop_limit: default_near_hop_limit(),
            doh_resolvers: Vec::new(),
            nat64_prefixes: Vec::new(),
        }
    }
}

impl EgressConfig {
    fn is_empty(&self) -> bool {
        *self == EgressConfig::default()
    }
}

/// `[egress] <key>` CIDRs (or bare addresses), parsed; host bits must be zero.
fn parse_cidrs(key: &str, v: &[String]) -> Result<Vec<zkminer_netguard::Prefix>> {
    v.iter()
        .map(|s| {
            s.parse::<zkminer_netguard::Prefix>()
                .map_err(|e| anyhow::anyhow!("egress.{key}: {e}"))
        })
        .collect()
}

/// Chain ids zkminer treats as production markets, where `[dev] private_network` is refused
/// (Hemi mainnet), whether the switch reaches netguard's mode, and what every start says while it
/// is on. Defined in zkminer-netguard, so the witness broker refuses exactly the same chains.
pub use zkminer_netguard::{is_production_chain, DEV_MODE_BANNER, PRODUCTION_CHAIN_IDS};

/// Chains with a HemiProve deployment (or one meant for them): Hemi mainnet and Hemi testnet. A
/// test setting that stands in for a chain reading (`[dev] da_backlog_bytes`) applies on these
/// only against a node on loopback. `zkminer_chain::deployment::known_deployment` lists a subset.
pub const DEPLOYED_CHAIN_IDS: &[u64] = &[43111, 743111];

/// Whether `url`'s host is a loopback address written as one (`127.0.0.0/8`, `::1`, an
/// IPv4-mapped loopback) or `localhost`: the address every connection to it is pinned to is this
/// host's own (the miner's RPC clients connect to `localhost` as `127.0.0.1`, see
/// [`rpc_localhost_name`]). A name that merely resolves to loopback today is not enough.
pub fn rpc_on_loopback(url: &str) -> bool {
    let Ok(u) = zkminer_netguard::Url::parse(url) else {
        return false;
    };
    let Some(host) = u.host_str() else {
        return false;
    };
    let bare = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    match bare.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(a)) => a.is_loopback(),
        Ok(std::net::IpAddr::V6(a)) => {
            a.is_loopback() || a.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
        Err(_) => is_localhost_name(bare),
    }
}

/// `localhost`, in any case, with or without trailing dots.
fn is_localhost_name(host: &str) -> bool {
    host.trim_end_matches('.').eq_ignore_ascii_case("localhost")
}

/// `url`'s host as the URL parser leaves it, when that is the name `localhost` ([`rpc_on_loopback`]
/// takes it for this host's own). The system resolver answers it with `::1` first on Windows and on
/// most Linux hosts, and an HTTP client tries that first: a node listening on `127.0.0.1` alone
/// leaves `[::1]` at its port to whoever listens there. So the miner's RPC clients never resolve
/// it: they connect to `127.0.0.1`.
pub fn rpc_localhost_name(url: &str) -> Option<String> {
    let u = zkminer_netguard::Url::parse(url).ok()?;
    let host = u.host_str()?;
    is_localhost_name(host).then(|| host.to_string())
}

/// The host of `url` when it is plain `http://` to a host other than this machine
/// ([`rpc_on_loopback`]): anyone on the network path can read what is sent there (the URL's own
/// key included) and answer in the endpoint's place. `None` for `https://`, for a loopback host,
/// and for what is not an http URL at all. The host only: the rest of the URL may be a secret.
pub fn rpc_plain_http_host(url: &str) -> Option<String> {
    let parsed = zkminer_netguard::Url::parse(url).ok()?;
    (parsed.scheme() == "http" && !rpc_on_loopback(url))
        .then(|| url_host(url))
        .flatten()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainConfig {
    #[serde(default = "default_rpc_url")]
    pub rpc_url: String,
    #[serde(default)]
    pub ws_url: Option<String>,
    #[serde(default = "default_chain_id")]
    pub chain_id: u64,
    /// Legacy gas price in gwei applied to all miner txs. Some chains have a tiny
    /// base fee where the default EIP-1559 filler under-prices txs and they stall;
    /// set e.g. 1.0 to force 1 gwei. None = use the provider's automatic pricing.
    /// It is every transaction's first tip; from about 0.7 x `fee_ceiling_gwei` up it leaves a
    /// fulfil (which bids at most 0.79 x the ceiling) no step, from about 0.89 x it claims and
    /// releases have none either (an unmined claim is given up after its first rung), and at or
    /// above the ceiling it raises the ceiling to itself, so a fulfil goes at 0.79 x the price
    /// (said at start and by `doctor`).
    #[serde(default)]
    pub gas_price_gwei: Option<f64>,
    /// How many blocks back to scan on startup for jobs this miner locked but
    /// never fulfilled (crash/restart recovery). None = built-in default (108,150: a lock can
    /// live a 7-day window plus grace, a downtime extension and pause credit — keep it that long).
    #[serde(default)]
    pub recovery_lookback_blocks: Option<u64>,
    /// How many blocks to rewind the job monitor's start block, so it also claims
    /// jobs that were already Open when the miner started (not just newly-submitted
    /// ones). None = built-in default: back to `scan_from_block` (5000 on a chain with no known
    /// deployment); 0 = forward-only.
    #[serde(default)]
    pub monitor_backfill_blocks: Option<u64>,
    /// Job monitor poll interval in seconds. Lower = jobs seen sooner (better in a
    /// competitive market); higher = fewer eth_blockNumber/eth_getLogs calls (good
    /// on a rate-limited RPC). None = built-in default (10, ~chain block time).
    #[serde(default)]
    pub monitor_poll_secs: Option<u64>,
    /// Minimum gas limit for `fulfillJob` txs. zkminer always sends at least the repo's formula
    /// (`4.6M + callbackGasLimit + 250k + 16 x calldata + 8 x journal + 500k`, ~5.6M for a 1 KB
    /// adapter job): the router refuses to start verifying below `4.6M + callbackGasLimit` and
    /// reverts `InsufficientGasForFullSettlement()`. 5,000,000 is TOO LOW. None = built-in default
    /// (10,000,000, above every valid job's formula). At most 30,000,000 (the chain's block gas
    /// limit): a larger value is refused at start, since no block could hold a fulfil sent with it.
    #[serde(default)]
    pub fulfill_gas_limit: Option<u64>,
    /// Key-wide fee ceiling (gwei, handoff §10): the most priority fee (tip) per gas any
    /// transaction this key signs carries: claims, fulfils, releases, the nonce-recovery
    /// self-transfers, staking and exits. Nothing the RPC endpoint reports (a base fee, a suggested
    /// tip, a balance) raises it. An unmined transaction is re-sent at the same nonce with both
    /// fees raised >= 12.5%, its tip up to this ceiling and no further; a fulfil stops two such
    /// steps below it (about 79% of it), so the release that replaces a stuck fulfil can always
    /// out-bid it. The max fee still follows the chain's base fee (`2 x base fee + tip`), up to
    /// what the node admits for the key's balance.
    /// Size it from what the cheapest lock this key takes is worth: `(price + lockedCollateral) x
    /// ETH-per-HEMI / ~643k gas` (about 3.6-4.7 gwei for 15-50 HEMI jobs at 50,000 HEMI/ETH). A low
    /// ceiling makes holding our fulfil out of blocks cheap, and while the going tip is above it (a
    /// fee spike) this key's transactions wait: a lock whose fulfil and release both wait past its
    /// deadline is slashed. To have the miner bid higher in a spike, raise it, and fund the key
    /// for `fulfil gas limit x ceiling` per pending fulfil. At least 0.02 (twice the 0.01-gwei tip
    /// every transaction carries). None = built-in default (4 gwei). A fixed `gas_price_gwei`
    /// above it raises it to that price.
    #[serde(default)]
    pub fee_ceiling_gwei: Option<f64>,
    /// First block of every HemiProve log scan (job discovery, lock recovery, descriptor
    /// reconstruction): the deployment's `fromBlock`. None = the known deployment's value for this
    /// chain (743111: 7226094, the 2026-11-16 deployment), else no floor.
    #[serde(default)]
    pub scan_from_block: Option<u64>,
    /// Whether to claim journal-bound jobs: a non-zero `expectedJournalHash` (FULL or FIELDS
    /// binding), which is every open-market job. A fulfil whose journal does not satisfy the binding
    /// reverts `JournalMismatch` after the lock, so such a job is claimed only when the journal its
    /// (program, input) measured satisfies the binding, and the proof's journal is checked again
    /// before the fulfil. None = built-in default (TRUE). `false` claims only NONE jobs assigned to
    /// this prover, and of those only the ones from `assigned_job_callers`.
    #[serde(default)]
    pub claim_predicate_jobs: Option<bool>,
    /// The submitters whose unbound (NONE) jobs assigned to this prover are claimed while
    /// `claim_predicate_jobs` is `false`. A NONE job names its one prover, anyone can name any
    /// prover, and only the prover named can ever lock the job: without a list, a prover that
    /// turned journal-bound jobs off would still work for whoever names it. Empty (the default):
    /// none of them is claimed. Not read while `claim_predicate_jobs` is on, where a job assigned
    /// to this prover is claimed on its merits like any other.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assigned_job_callers: Vec<alloy_primitives::Address>,
    /// Ceiling on JSON-RPC requests per second to `rpc_url`, so a burst cannot trip the endpoint's
    /// per-IP rate limit. None = built-in default: 4, or 1 for `run --watch-only`, which shares the
    /// limit with any miner on the same host and IP.
    #[serde(default)]
    pub max_requests_per_sec: Option<u32>,
    /// Share of the chain limiter that pre-claim reads may use (witness plan §17.6). None = 0.25.
    #[serde(default)]
    pub preclaim_read_share: Option<f64>,
    /// Windows, for an `rpc_url` (or `[artifacts] rpc_url`) on this machine: the accounts, besides
    /// the miner's own and SYSTEM, LOCAL SERVICE and NETWORK SERVICE, whose process may be the one
    /// listening there. Before each request the miner looks up the process listening at the
    /// endpoint and sends nothing to one of another account, at Low integrity, or of its own
    /// workers (`PAGE: RPC-LISTENER-UNTRUSTED`). Account names as Windows writes them
    /// (`NT SERVICE\geth`, `MYPC\node`; in TOML `'NT SERVICE\geth'`) or SIDs; `"*"` for any
    /// account. A listener that is a running service's process is judged as the account the
    /// service manager starts it as (a LocalSystem, LocalService or NetworkService service needs no
    /// entry). Windows does not show a standard account another account's processes: naming any
    /// account here also trusts any other listener whose account the miner cannot read, which may
    /// then be any account's. Empty (the default): only the four above, and such a listener is
    /// refused.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rpc_listener_accounts: Vec<String>,
    /// Keys of `[chain]` no field reads: see [`ZkMinerConfig::key_issues`].
    #[serde(flatten, skip_serializing)]
    pub unknown: BTreeMap<String, toml::Value>,
}

fn default_rpc_url() -> String {
    "https://rpc.hemi.network".to_string()
}

fn default_chain_id() -> u64 {
    43111 // Hemi mainnet
}

impl Default for ChainConfig {
    fn default() -> Self {
        Self {
            rpc_url: default_rpc_url(),
            ws_url: None,
            chain_id: default_chain_id(),
            gas_price_gwei: None,
            recovery_lookback_blocks: None,
            monitor_backfill_blocks: None,
            monitor_poll_secs: None,
            fulfill_gas_limit: None,
            fee_ceiling_gwei: None,
            scan_from_block: None,
            claim_predicate_jobs: None,
            assigned_job_callers: Vec::new(),
            max_requests_per_sec: None,
            preclaim_read_share: None,
            rpc_listener_accounts: Vec::new(),
            unknown: BTreeMap::new(),
        }
    }
}

/// The contracts of a deployment built into this release: what an empty `[contracts]` is filled
/// from at load ([`ZkMinerConfig::fill_builtin_contracts`]). `zkminer_chain::deployment`'s
/// `KnownDeployment` for the chain takes its addresses from here, so the two cannot drift, and
/// `verify_deployment` checks a config against them (and their wiring and code) as before.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BuiltinContracts {
    pub chain_id: u64,
    pub router: alloy_primitives::Address,
    pub staking: alloy_primitives::Address,
    pub registry: alloy_primitives::Address,
    pub token: alloy_primitives::Address,
    pub program_registry: alloy_primitives::Address,
}

/// Hemi testnet's live deployment (743111, 2026-11-16).
pub const HEMI_TESTNET_743111_CONTRACTS: BuiltinContracts = BuiltinContracts {
    chain_id: 743111,
    router: alloy_primitives::address!("D931725db336B57dBB9A3123F2238A4FE3c6Ed58"),
    staking: alloy_primitives::address!("F3498fCF729Eb7d4E0323880e4E6aD1EB6da2e2D"),
    registry: alloy_primitives::address!("A80D9172931521f9bce0491C6374A5f28e79f10F"),
    token: alloy_primitives::address!("46955EdCF61b23a8c0b0d71428A9F1C07Bbf36cc"),
    program_registry: alloy_primitives::address!("eBB9Fb9B82f80518f74725eFc2f3FD24ded7695D"),
};

/// The built-in deployment on `chain_id`, if any (Hemi mainnet, 43111, has none yet).
pub fn builtin_contracts(chain_id: u64) -> Option<&'static BuiltinContracts> {
    [&HEMI_TESTNET_743111_CONTRACTS]
        .into_iter()
        .find(|d| d.chain_id == chain_id)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ContractAddresses {
    /// HemiProve router proxy (diamond) — all Core/Fulfill/Aux calls target this.
    #[serde(default)]
    pub hemi_prove: String,
    /// HemiProveStaking contract address.
    #[serde(default)]
    pub hemi_prove_staking: String,
    /// HemiProveRegistry contract address.
    #[serde(default)]
    pub hemi_prove_registry: String,
    /// HEMI token (ERC20) address.
    #[serde(default)]
    pub hemi_token: String,
    /// ProgramRegistry contract address: where programs' ELF sources are read from. Unset: the known
    /// deployment's for the chain. On a known chain it must be the live one.
    #[serde(default)]
    pub program_registry: String,
    /// Keys of `[contracts]` no field reads: see [`ZkMinerConfig::key_issues`].
    #[serde(flatten, skip_serializing)]
    pub unknown: BTreeMap<String, toml::Value>,
    /// Filled from the built-in deployment at load (the file had no addresses): never written
    /// back, so the file keeps following the release's deployment.
    #[serde(skip)]
    pub from_builtin: bool,
}

impl ContractAddresses {
    /// Whether no address is set (the file has no `[contracts]`, or only empty values).
    pub fn is_unset(&self) -> bool {
        [
            &self.hemi_prove,
            &self.hemi_prove_staking,
            &self.hemi_prove_registry,
            &self.hemi_token,
            &self.program_registry,
        ]
        .iter()
        .all(|a| a.trim().is_empty())
    }

    fn is_from_builtin(&self) -> bool {
        self.from_builtin
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WalletConfig {
    /// Key source: "env", "keystore", "file"
    #[serde(default = "default_key_source")]
    pub key_source: String,
    /// Environment variable name for private key (when key_source = "env")
    #[serde(default = "default_key_env_var")]
    pub key_env_var: String,
    /// Path to keystore file (when key_source = "keystore")
    #[serde(default)]
    pub keystore_path: Option<String>,
    /// Path to plaintext key file (when key_source = "file")
    #[serde(default)]
    pub key_file_path: Option<String>,
    /// The variable `zkminer init --import-env-key` copied the key from into the key file. Copies
    /// of it outlive the move (a `setx` copy in the registry, a service's environment), so the
    /// miner keeps looking for them by this name, as by `key_env_var`'s, whatever the key source:
    /// on Windows a copy Low-integrity workers could read keeps them from starting until it is
    /// deleted. Unset in a config `init` did not import into (`key_env_var` and the default name
    /// are looked for all the same).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub imported_key_env_var: Option<String>,
    /// Keys of `[wallet]` no field reads: see [`ZkMinerConfig::key_issues`].
    #[serde(flatten, skip_serializing)]
    pub unknown: BTreeMap<String, toml::Value>,
}

fn default_key_source() -> String {
    "env".to_string()
}

fn default_key_env_var() -> String {
    "ZKMINER_PRIVATE_KEY".to_string()
}

impl Default for WalletConfig {
    fn default() -> Self {
        Self {
            key_source: default_key_source(),
            key_env_var: default_key_env_var(),
            keystore_path: None,
            key_file_path: None,
            imported_key_env_var: None,
            unknown: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProverConfig {
    #[serde(default = "default_max_concurrent")]
    pub max_concurrent_proofs: usize,
    /// Seconds of work to keep queued AHEAD on each GPU, so a finishing device always has its
    /// next job already locked instead of idling for a claim round-trip (~15-30s).
    ///
    /// `0` (the default) disables look-ahead entirely and preserves the historical behaviour
    /// exactly: one job per GPU, claimed only when that GPU is idle.
    ///
    /// This does NOT override deadline safety. A queued job is admitted only if it can finish
    /// from the start time it would actually get, with `deadline_safety_margin` over the whole
    /// of it: the work queued ahead of it on its GPU as well as its own proof (both are
    /// estimates, and a GPU that runs slow is slow on both). A GPU still proving a job that has
    /// run past even that margin takes no more queued work until that proof ends; a job waiting
    /// for its turn or a retry holds no GPU. `max_concurrent_proofs` still caps how many proofs
    /// run at once, and collateral still gates every claim. Raising it past a few minutes mostly
    /// locks more collateral for little gain, since the idle window it removes is bounded by the
    /// claim round-trip.
    #[serde(default)]
    pub queue_horizon_secs: u64,
    /// Minimum acceptable profit rate in HEMI/day.
    /// A proof taking T hours must net at least (threshold × T/24) HEMI after electricity costs.
    /// A finite number (`nan` and `inf` are refused when the miner starts); a negative one claims
    /// whatever covers its costs.
    #[serde(default = "default_min_profit")]
    pub min_profit_threshold: f64,
    /// Multiplier for estimated proving time to set safety margin before deadline: at least 1 (no
    /// margin) and at most 100. A job that would first wait for other work (look-ahead's queue,
    /// `queue_horizon_secs`, or a backend that proves fewer jobs at once here than there are
    /// GPUs) is claimed only if this multiple of the wait and its own proof together fits its
    /// window.
    #[serde(default = "default_deadline_safety")]
    pub deadline_safety_margin: f64,
    /// Electricity cost in USD/kWh for cost modeling. Zero or more, and finite: anything else
    /// (`nan` and `inf` included) is refused when the miner starts.
    #[serde(default = "default_electricity_cost")]
    pub electricity_cost_kwh: f64,
    /// Base system power overhead in watts (motherboard, fans, drives, PSU losses) —
    /// everything EXCEPT the CPU package and the GPUs, which are measured.
    ///
    /// Added to measured CPU and GPU power by
    /// `zkminer_strategy::cost_model::system_watts_for_suite`. It was not added by anything
    /// until then: the production path passed this value into `CostParams` as the whole
    /// machine's draw, so a two-GPU box costed its electricity at 75 W against ~872 W
    /// measured at the wall. Raise it if your board/drives/PSU losses exceed ~75 W; do NOT
    /// raise it to cover the GPUs. Zero or more, and finite: anything else is refused when the
    /// miner starts.
    #[serde(default = "default_system_watts")]
    pub system_power_watts: f64,
    /// Token price in USD for profitability calculation.
    #[serde(default = "default_token_price")]
    pub token_price_usd: f64,
    /// Estimated gas cost in USD for claim + fulfill transactions. Zero or more, and finite:
    /// anything else is refused when the miner starts.
    #[serde(default = "default_gas_cost")]
    pub gas_cost_usd: f64,
    /// Maximum time (seconds) for a single proof. Worker is killed after this.
    /// Values under 60, 0 included, are taken as 60: a proof always has a timeout.
    #[serde(default = "default_proving_timeout")]
    pub proving_timeout_secs: u64,
    /// Maximum time (seconds) for one step of a worker's benchmark: its warm-up, each program,
    /// each zkOP/s proof, each calibration proof. The worker is killed when a step runs past it,
    /// so a slow card's whole benchmark may take longer. 0 = no timeout.
    #[serde(default = "default_benchmark_timeout")]
    pub benchmark_timeout_secs: u64,
    /// Additional directories to search for prover worker binaries.
    #[serde(default)]
    pub worker_search_paths: Vec<String>,
    /// Explicit paths to worker binaries, keyed by backend name.
    /// e.g. { "risc0" = "/opt/zkminer/bin/zkminer-prove-risc0" }
    #[serde(default)]
    pub worker_binaries: HashMap<String, String>,
    /// Override for the RISC Zero groth16 seal selector (4-byte hex, e.g.
    /// "0x2f34b762"). The miner prepends this to each seal for on-chain
    /// verification; it must equal the target chain's verifier `SELECTOR` for
    /// the risc0 version in use. When unset it is derived from the linked risc0
    /// (first 4 bytes of its default Groth16 verifier parameters digest):
    /// 0x2f34b762 for risc0 3.2 (3.1 was 0xe71e6620, 3.0 0x73c457ba). An override does not change
    /// the proofs the worker makes, only the prefix: use it only for a chain whose
    /// verifier accepts this risc0's receipts under another selector. An override
    /// that differs from the linked risc0's selector refuses every risc0 claim
    /// (a startup PAGE) unless `ZKMINER_RISC0_SELECTOR_OVERRIDE_UNSAFE=1` is set.
    #[serde(default)]
    pub risc0_groth16_selector: Option<String>,
    /// The segment size (po2) a card measures and proves risc0 jobs at, keyed by its benchmark device
    /// id (`gpu0`, `gpu1`, … for NVIDIA cards, `gpu-rocm0`, … for AMD; the log lists them), e.g.
    /// `{ gpu1 = 19 }`: for a card the default (on NVIDIA 20 from 14 GiB of VRAM, 19 from 9.8 GiB,
    /// 18 from 6.5 GiB, nothing under that; on AMD and Intel 20 from 14 GiB) or its
    /// calibration doesn't suit. Held to 16..=22. The Settings screen's Advanced rows override it for
    /// the session. Not written when empty, so `zkminer init` leaves no empty table at the end of the
    /// file for a later line to land in.
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub risc0_job_po2: HashMap<String, u8>,
    /// If true, the brain will proceed with a synthetic conservative
    /// benchmark profile when no cached benchmark is available, rather
    /// than waiting for the user to run `[b]` on the Benchmark screen.
    /// Intended for operators who know their hardware and want the brain
    /// to start claiming jobs immediately on fresh installs. Written only when false, so
    /// `zkminer init` does not freeze the default into the file.
    #[serde(
        default = "default_skip_benchmark_gate",
        skip_serializing_if = "is_default_skip_benchmark_gate"
    )]
    pub skip_benchmark_gate: bool,
    /// SP1 on the Apple GPU (macOS only; SP1 Metal port KS1): `true` turns it on for this host,
    /// `false` turns it off. Unset, the default applies: ON on an M5 Max (not an Ultra) with at least
    /// 36 GiB of RAM, OFF on every other Mac (items KS1A and KS1B,
    /// `zkminer_prover_protocol::sp1_metal_default_enabled`). The environment
    /// variable `ZKMINER_SP1_METAL` (`1`/`0`) overrides it. Ignored on Linux and Windows. Not
    /// written when unset, so `zkminer init` leaves it out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sp1_metal: Option<bool>,
    /// The most of the total stake that every lock this miner holds and has not settled (fulfilled,
    /// released, slashed) may come to together, from more than 0 up to 1. A job that would take the
    /// locks held over it waits until some settle. A miner that cannot reach the chain until its
    /// locks' deadlines pass is slashed for all of them, and job submitters cost nothing to make, so
    /// this bounds what such an outage (a targeted DDoS, say) can cost. `1` lets the whole stake be
    /// locked. Never under the deployment's per-job minimum, so a small stake still holds one job.
    #[serde(default = "default_max_locked_stake_fraction")]
    pub max_locked_stake_fraction: f64,
    /// The most of the total stake that this miner's own release penalties may come to in any 24
    /// hours, from 0 up to 1 (default 0.05). Every penalised release counts (a proof that failed
    /// after the claim, a lack of GPU or host memory, a stage after the proof, a crash loop, a stop
    /// that releases); once one is counted, the penalties every lock still held would cost count
    /// too. At the budget no new job is claimed until the penalties of the last 24 hours fall under
    /// it again, or until `zkminer resume-claims`. Locks already held are still proven, fulfilled or
    /// released. The budget is never under three releases at the deployment's floor collateral,
    /// and grows with what this miner earns (`daily_penalty_budget_revenue_share`), within
    /// `daily_penalty_budget_cap_fraction`. `0` stops claiming at the first penalised release; `1`
    /// sets no bound.
    #[serde(default = "default_daily_penalty_budget_fraction")]
    pub daily_penalty_budget_fraction: f64,
    /// The share of this miner's average daily payout over the last 7 days that the daily penalty
    /// budget may also come to (default 0.25), so a busy miner is not stopped by the releases its
    /// volume brings. Not written when the default.
    #[serde(
        default = "default_daily_penalty_budget_revenue_share",
        skip_serializing_if = "is_default_daily_penalty_budget_revenue_share"
    )]
    pub daily_penalty_budget_revenue_share: f64,
    /// The most of the total stake the payout term of the daily penalty budget may bring it to
    /// (default 0.15). Not written when the default.
    #[serde(
        default = "default_daily_penalty_budget_cap_fraction",
        skip_serializing_if = "is_default_daily_penalty_budget_cap_fraction"
    )]
    pub daily_penalty_budget_cap_fraction: f64,
    /// The most of the total stake that this miner's own release penalties may come to in any 7
    /// days (default 0.1; never under six releases at the floor collateral, more with the payout
    /// term, within `weekly_penalty_budget_cap_fraction`). Penalties on jobs of submitters with no
    /// paid history are left out: their own pool bounds them (`[prover.strangers]`). At the budget
    /// claiming stops until `zkminer resume-claims`. `1` sets no bound. Not written when the
    /// default.
    #[serde(
        default = "default_weekly_penalty_budget_fraction",
        skip_serializing_if = "is_default_weekly_penalty_budget_fraction"
    )]
    pub weekly_penalty_budget_fraction: f64,
    /// The most of the total stake the payout term of the weekly penalty budget may bring it to
    /// (default 0.3). Not written when the default.
    #[serde(
        default = "default_weekly_penalty_budget_cap_fraction",
        skip_serializing_if = "is_default_weekly_penalty_budget_cap_fraction"
    )]
    pub weekly_penalty_budget_cap_fraction: f64,
    /// After the daily penalty budget was reached on this many days in a row (UTC days), claiming
    /// stops until `zkminer resume-claims` instead of lifting by itself (default 3; 0: never, the
    /// budget then only bounds each day). A requester that forces releases every day otherwise takes
    /// the budget every day from an unattended miner.
    #[serde(default = "default_penalty_budget_days_before_stop")]
    pub penalty_budget_days_before_stop: u32,
    /// Decline jobs whose program the ProgramRegistry marks other than Active (Deprecated or
    /// Revoked: its author pulled it). Default false: such jobs are proven, with a WARN, since the
    /// registry's status numbering is not in its ABI and a wrong reading would refuse Active
    /// programs. `ZKMINER_REFUSE_NONACTIVE_PROGRAMS` (a yes/no flag) overrides it. Not written when
    /// false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub refuse_nonactive_programs: bool,
    /// Seconds between the headless run's one-line status (`status: PROVING 2 · RPC ok · …`, the
    /// dashboard's badge as a log line); 0 turns it off. Not written when the default.
    #[serde(
        default = "default_status_line_secs",
        skip_serializing_if = "is_default_status_line_secs"
    )]
    pub status_line_secs: u64,
    /// The devices to prove on, by benchmark device id (`gpu0`, `gpu1`, … for NVIDIA cards,
    /// `gpu-rocm0` for AMD, `gpu-intel0` for Intel, `gpu-metal0` for the Apple GPU, `cpu` for the
    /// CPU provers; the log and `zkminer doctor` list them). Empty (the default): every device
    /// found. A device left out gets no worker. Not written when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub devices: Vec<String>,
    /// Devices to leave out, by the same ids; wins over `devices`. Not written when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude_devices: Vec<String>,
    /// The backends to start workers for (`risc0`, `sp1`, `openvm`). Empty (the default): every
    /// backend found. Not written when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub backends: Vec<String>,
    /// `[prover.sp1_preclaim]`: the gating policy of SP1's pre-claim provability check (see
    /// [`crate::preclaim::Sp1PreclaimConfig`]). Not written when the default.
    #[serde(
        default,
        skip_serializing_if = "crate::preclaim::Sp1PreclaimConfig::is_default"
    )]
    pub sp1_preclaim: crate::preclaim::Sp1PreclaimConfig,
    /// `[prover.strangers]`: the collateral caps and penalty pool of submitters with no paid
    /// history (see [`crate::preclaim::StrangerConfig`]). Not written when the default.
    #[serde(
        default,
        skip_serializing_if = "crate::preclaim::StrangerConfig::is_default"
    )]
    pub strangers: crate::preclaim::StrangerConfig,
    /// The Keccak STARK ids' `pq_*` keys: their pricing and claim gate, and the session uploader
    /// (see [`crate::pq::PqConfig`]).
    #[serde(flatten)]
    pub pq: crate::pq::PqConfig,
    /// Keys of `[prover]` no field reads: see [`ZkMinerConfig::key_issues`]. Declared after `pq`:
    /// serde hands each flattened field the keys still left, so the `pq_*` keys are taken first
    /// and only the rest land here.
    #[serde(flatten, skip_serializing)]
    pub unknown: BTreeMap<String, toml::Value>,
}

fn default_max_locked_stake_fraction() -> f64 {
    0.5
}

fn default_daily_penalty_budget_fraction() -> f64 {
    0.05
}

fn default_daily_penalty_budget_revenue_share() -> f64 {
    0.25
}

fn is_default_daily_penalty_budget_revenue_share(v: &f64) -> bool {
    *v == default_daily_penalty_budget_revenue_share()
}

fn default_daily_penalty_budget_cap_fraction() -> f64 {
    0.15
}

fn is_default_daily_penalty_budget_cap_fraction(v: &f64) -> bool {
    *v == default_daily_penalty_budget_cap_fraction()
}

fn default_weekly_penalty_budget_fraction() -> f64 {
    0.1
}

fn is_default_weekly_penalty_budget_fraction(v: &f64) -> bool {
    *v == default_weekly_penalty_budget_fraction()
}

fn default_weekly_penalty_budget_cap_fraction() -> f64 {
    0.3
}

fn is_default_weekly_penalty_budget_cap_fraction(v: &f64) -> bool {
    *v == default_weekly_penalty_budget_cap_fraction()
}

fn default_penalty_budget_days_before_stop() -> u32 {
    3
}

fn default_status_line_secs() -> u64 {
    60
}

fn is_default_status_line_secs(v: &u64) -> bool {
    *v == default_status_line_secs()
}

fn default_skip_benchmark_gate() -> bool {
    true
}

fn is_default_skip_benchmark_gate(v: &bool) -> bool {
    *v == default_skip_benchmark_gate()
}

fn default_max_concurrent() -> usize {
    // 0 = auto: resolved at startup to the number of detected proving GPUs (one job
    // per GPU). A positive value pins the concurrency limit explicitly.
    0
}
fn default_min_profit() -> f64 {
    10.0 // 10 HEMI/day
}
fn default_deadline_safety() -> f64 {
    1.5
}
fn default_electricity_cost() -> f64 {
    0.12
}
fn default_system_watts() -> f64 {
    // Board, fans, drives and PSU conversion loss on a desktop/workstation, with CPU and
    // GPU excluded because those are measured and added separately. The remaining
    // inaccuracy is that PSU loss scales with load rather than being fixed, which this
    // understates at full tilt — within tens of watts, not the order of magnitude that the
    // missing CPU+GPU terms cost.
    75.0
}
fn default_proving_timeout() -> u64 {
    PROVING_TIMEOUT_DEFAULT_SECS
}

/// The cap on one proof attempt. A measured job's watchdog is already sized on the job (four times
/// its expected time on the slowest card it was planned for), which is what catches a wedged GPU;
/// this cap bounds that, and the miner skips any job whose attempt would need longer. The old 600
/// assumed proofs of about 150M cycles; open-market jobs of 500M+ cycles take longer than that on a
/// 12 GB card and were all skipped as "too large", whatever their fulfilment window.
const PROVING_TIMEOUT_DEFAULT_SECS: u64 = 3600;
/// The default before it was raised, which `zkminer init` wrote into config files.
const PROVING_TIMEOUT_OLD_DEFAULT_SECS: u64 = 600;
fn default_benchmark_timeout() -> u64 {
    // A bound on each step of a benchmark (its warm-up, each program, each zkOP/s proof), not on the
    // whole run: an Arc A770's RISC Zero suite and score take over 30 minutes, and its slowest
    // step about 10 (the scored zkOP/s proof); its slowest calibration proof, at po2 18, 25.
    BENCHMARK_TIMEOUT_DEFAULT_SECS
}

const BENCHMARK_TIMEOUT_DEFAULT_SECS: u64 = 1800;
/// The default before the zkOP/s proofs were added, which `zkminer init` wrote into config files.
const BENCHMARK_TIMEOUT_OLD_DEFAULT_SECS: u64 = 600;

impl ProverConfig {
    /// The deadline of each step of a worker's benchmark, or `None` for no deadline.
    ///
    /// A config still carrying the old default gets the new one: that value was never a choice, and
    /// the worker would be killed partway through scoring a slower card.
    pub fn benchmark_timeout(&self) -> Option<std::time::Duration> {
        match self.benchmark_timeout_secs {
            0 => None,
            BENCHMARK_TIMEOUT_OLD_DEFAULT_SECS => Some(std::time::Duration::from_secs(
                BENCHMARK_TIMEOUT_DEFAULT_SECS,
            )),
            secs => Some(std::time::Duration::from_secs(secs)),
        }
    }

    /// The per-attempt proving cap in seconds, as the miner starts with it (the Settings screen can
    /// change it for the session). A config still carrying the old default gets the new one: that
    /// value was never a choice, and it made every job above about 500M cycles unclaimable.
    pub fn proving_timeout_secs(&self) -> u64 {
        match self.proving_timeout_secs {
            PROVING_TIMEOUT_OLD_DEFAULT_SECS => PROVING_TIMEOUT_DEFAULT_SECS,
            secs => secs,
        }
    }
}
fn default_token_price() -> f64 {
    0.80
}
fn default_gas_cost() -> f64 {
    0.01 // ~0.0005 ETH at ~$20/ETH (Hemi gas is cheap)
}

impl Default for ProverConfig {
    fn default() -> Self {
        Self {
            max_concurrent_proofs: default_max_concurrent(),
            queue_horizon_secs: 0, // look-ahead off by default: preserves one-job-per-GPU
            min_profit_threshold: default_min_profit(),
            deadline_safety_margin: default_deadline_safety(),
            electricity_cost_kwh: default_electricity_cost(),
            system_power_watts: default_system_watts(),
            token_price_usd: default_token_price(),
            gas_cost_usd: default_gas_cost(),
            proving_timeout_secs: default_proving_timeout(),
            benchmark_timeout_secs: default_benchmark_timeout(),
            worker_search_paths: Vec::new(),
            worker_binaries: HashMap::new(),
            risc0_groth16_selector: None,
            risc0_job_po2: HashMap::new(),
            skip_benchmark_gate: default_skip_benchmark_gate(),
            sp1_metal: None,
            max_locked_stake_fraction: default_max_locked_stake_fraction(),
            daily_penalty_budget_fraction: default_daily_penalty_budget_fraction(),
            daily_penalty_budget_revenue_share: default_daily_penalty_budget_revenue_share(),
            daily_penalty_budget_cap_fraction: default_daily_penalty_budget_cap_fraction(),
            weekly_penalty_budget_fraction: default_weekly_penalty_budget_fraction(),
            weekly_penalty_budget_cap_fraction: default_weekly_penalty_budget_cap_fraction(),
            penalty_budget_days_before_stop: default_penalty_budget_days_before_stop(),
            refuse_nonactive_programs: false,
            status_line_secs: default_status_line_secs(),
            devices: Vec::new(),
            exclude_devices: Vec::new(),
            backends: Vec::new(),
            sp1_preclaim: Default::default(),
            strangers: Default::default(),
            pq: crate::pq::PqConfig::default(),
            unknown: BTreeMap::new(),
        }
    }
}

/// A config file that could not be read just now (not there when named with `--config`, or an
/// error reading it other than its bytes not being text): unlike a file that reads and is refused,
/// it may read well a moment later. Found with `downcast_ref` on the error
/// [`ZkMinerConfig::read_text`] and [`ZkMinerConfig::load_for`] return.
#[derive(Debug)]
pub struct ConfigUnreadable(pub String);

impl std::fmt::Display for ConfigUnreadable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ConfigUnreadable {}

/// The text of the config file at `path`: a read error is [`ConfigUnreadable`], bytes that are not
/// UTF-8 (a file saved as UTF-16) a plain error.
fn read_config_text(path: &Path) -> Result<String> {
    std::fs::read_to_string(path).map_err(|e| {
        let msg = format!("Failed to read config from {}: {e}", path.display());
        if e.kind() == std::io::ErrorKind::InvalidData {
            anyhow::anyhow!(msg)
        } else {
            anyhow::Error::new(ConfigUnreadable(msg))
        }
    })
}

/// The tables serde refuses unknown keys in (`deny_unknown_fields`), by their path from the top
/// level, with the keys each reads.
fn closed_tables() -> Vec<(Vec<&'static str>, Vec<&'static str>)> {
    vec![
        (vec!["artifacts"], struct_fields::<ArtifactsConfig>()),
        (vec!["dev"], struct_fields::<DevConfig>()),
        (vec!["egress"], struct_fields::<EgressConfig>()),
        (
            vec!["witness"],
            struct_fields::<crate::witness::WitnessConfig>(),
        ),
        (
            vec!["witness", "builder_clamps"],
            struct_fields::<crate::witness::BuilderClamps>(),
        ),
        (
            vec!["witness", "probation_clamps"],
            struct_fields::<crate::witness::ProbationClamps>(),
        ),
        (
            vec!["witness", "unit_prices"],
            struct_fields::<crate::witness::UnitPrices>(),
        ),
        (
            vec!["retention"],
            struct_fields::<crate::witness::RetentionConfig>(),
        ),
        (
            vec!["prover", "sp1_preclaim"],
            struct_fields::<crate::preclaim::Sp1PreclaimConfig>(),
        ),
        (
            vec!["prover", "strangers"],
            struct_fields::<crate::preclaim::StrangerConfig>(),
        ),
        (
            vec!["broker"],
            struct_fields::<crate::witness::BrokerSection>(),
        ),
    ]
}

/// How strictly a command reads the config: see [`ZkMinerConfig::load_for`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigUse {
    /// A command that touches the chain (`run`, `stake`, `unstake`, `withdraw`, `status`): a
    /// missing default file and unknown keys are errors.
    Chain,
    /// A command that signs with chain settings it takes from its own flags (`artifact publish`):
    /// unknown keys are errors, as for [`ConfigUse::Chain`], but a missing default file is not
    /// (its defaults stand behind the flags).
    ChainFromFlags,
    /// Every other command: the defaults when the default file is missing, unknown keys WARN.
    Local,
    /// A read again of a file already checked at start (the witness kill switch's): nothing logged.
    Quiet,
}

/// Keys this release no longer reads, with why: accepted with a WARN ("no longer used"), never an
/// error, so a config written by an older release still runs.
const RETIRED_KEYS: &[(&str, &str)] = &[
    (
        "chain.min_staking_age_secs",
        "the contracts no longer have a minimum staking age",
    ),
    (
        "prover.strategy",
        "every value mined the same; nothing read it",
    ),
];

/// The tables (and top-level keys) a config has.
const TOP_LEVEL_KEYS: &[&str] = &[
    "chain",
    "contracts",
    "wallet",
    "prover",
    "witness",
    "retention",
    "broker",
    "dev",
    "egress",
    "artifacts",
];

/// `[chain]`'s keys. (The tables with a catch-all are deserialized as maps, so serde does not list
/// their fields: these lists are kept by hand, and a test checks them against the structs.)
const CHAIN_KEYS: &[&str] = &[
    "rpc_url",
    "ws_url",
    "chain_id",
    "gas_price_gwei",
    "recovery_lookback_blocks",
    "monitor_backfill_blocks",
    "monitor_poll_secs",
    "fulfill_gas_limit",
    "fee_ceiling_gwei",
    "scan_from_block",
    "claim_predicate_jobs",
    "assigned_job_callers",
    "max_requests_per_sec",
    "preclaim_read_share",
    "rpc_listener_accounts",
];

/// `[contracts]`'s keys.
const CONTRACTS_KEYS: &[&str] = &[
    "hemi_prove",
    "hemi_prove_staking",
    "hemi_prove_registry",
    "hemi_token",
    "program_registry",
];

/// `[wallet]`'s keys.
const WALLET_KEYS: &[&str] = &[
    "key_source",
    "key_env_var",
    "keystore_path",
    "key_file_path",
    "imported_key_env_var",
];

/// `[prover]`'s own keys (the `pq_*` ones come from [`crate::pq::PqConfig`]).
const PROVER_KEYS: &[&str] = &[
    "max_concurrent_proofs",
    "queue_horizon_secs",
    "min_profit_threshold",
    "deadline_safety_margin",
    "electricity_cost_kwh",
    "system_power_watts",
    "token_price_usd",
    "gas_cost_usd",
    "proving_timeout_secs",
    "benchmark_timeout_secs",
    "worker_search_paths",
    "worker_binaries",
    "risc0_groth16_selector",
    "risc0_job_po2",
    "skip_benchmark_gate",
    "sp1_metal",
    "max_locked_stake_fraction",
    "daily_penalty_budget_fraction",
    "daily_penalty_budget_revenue_share",
    "daily_penalty_budget_cap_fraction",
    "weekly_penalty_budget_fraction",
    "weekly_penalty_budget_cap_fraction",
    "penalty_budget_days_before_stop",
    "refuse_nonactive_programs",
    "status_line_secs",
    "devices",
    "exclude_devices",
    "backends",
    "sp1_preclaim",
    "strangers",
];

/// `value` serialized to a TOML table (what the file would hold).
fn toml_table<T: Serialize>(value: &T) -> Result<toml::Table> {
    match toml::Value::try_from(value).context("Failed to serialize config")? {
        toml::Value::Table(t) => Ok(t),
        _ => anyhow::bail!("config did not serialize to a table"),
    }
}

/// The keys `[table]` reads, for the tables whose unknown keys are caught (`chain`, `contracts`,
/// `wallet`, `prover`, with its `pq_*` keys); empty for another. `None` is the top level.
pub fn known_keys(table: Option<&str>) -> Vec<&'static str> {
    match table {
        None => TOP_LEVEL_KEYS.to_vec(),
        Some("chain") => CHAIN_KEYS.to_vec(),
        Some("contracts") => CONTRACTS_KEYS.to_vec(),
        Some("wallet") => WALLET_KEYS.to_vec(),
        Some("prover") => {
            let mut k = PROVER_KEYS.to_vec();
            k.extend(struct_fields::<crate::pq::PqConfig>());
            k
        }
        Some(_) => Vec::new(),
    }
}

/// The field names serde's derive gives a struct without a flattened field (it passes them to
/// `deserialize_struct`), read by a deserializer that records them and stops.
fn struct_fields<'de, T: Deserialize<'de>>() -> Vec<&'static str> {
    use serde::de::{self, Visitor};
    struct Probe<'a>(&'a mut &'static [&'static str]);
    impl<'de> de::Deserializer<'de> for Probe<'_> {
        type Error = de::value::Error;
        fn deserialize_any<V: Visitor<'de>>(self, _: V) -> Result<V::Value, Self::Error> {
            Err(de::Error::custom("probe"))
        }
        fn deserialize_struct<V: Visitor<'de>>(
            self,
            _: &'static str,
            fields: &'static [&'static str],
            _: V,
        ) -> Result<V::Value, Self::Error> {
            *self.0 = fields;
            Err(de::Error::custom("probe"))
        }
        serde::forward_to_deserialize_any! {
            bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string bytes byte_buf
            option unit unit_struct newtype_struct seq tuple tuple_struct map enum identifier
            ignored_any
        }
    }
    let mut fields: &'static [&'static str] = &[];
    let _ = T::deserialize(Probe(&mut fields));
    fields.to_vec()
}

/// The edit distance between two keys (insertions, deletions, substitutions, and swaps of two
/// neighbours, each 1): enough to suggest the key a typo meant.
fn edit_distance(a: &str, b: &str) -> usize {
    let (a, b): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    let mut d = vec![vec![0usize; b.len() + 1]; a.len() + 1];
    for (i, row) in d.iter_mut().enumerate() {
        row[0] = i;
    }
    for (j, cell) in d[0].iter_mut().enumerate() {
        *cell = j;
    }
    for i in 1..=a.len() {
        for j in 1..=b.len() {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            d[i][j] = (d[i - 1][j] + 1)
                .min(d[i][j - 1] + 1)
                .min(d[i - 1][j - 1] + cost);
            if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                d[i][j] = d[i][j].min(d[i - 2][j - 2] + 1);
            }
        }
    }
    d[a.len()][b.len()]
}

/// A key of the config that no field reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyIssue {
    /// Its dotted path: `chain.chainid`, `chian` (a top-level table or key).
    pub path: String,
    /// Why a retired key is no longer read; `None` for an unknown one.
    pub retired: Option<&'static str>,
    /// The key it probably meant, as written in the file: `chain_id`, `[chain]`, `[prover]
    /// max_concurrent_proofs` (a key of another table).
    pub did_you_mean: Option<String>,
}

impl KeyIssue {
    fn new(table: Option<&str>, key: &str) -> Self {
        let path = match table {
            Some(t) => format!("{t}.{key}"),
            None => key.to_string(),
        };
        let retired = RETIRED_KEYS
            .iter()
            .find(|(k, _)| *k == path)
            .map(|(_, why)| *why);
        let did_you_mean = retired.is_none().then(|| suggest(table, key)).flatten();
        KeyIssue {
            path,
            retired,
            did_you_mean,
        }
    }
}

/// The key `key` of `table` probably meant: the nearest of its table's keys (a typo), else the
/// same key in another table (a key placed in the wrong table, or above every table).
fn suggest(table: Option<&str>, key: &str) -> Option<String> {
    let lower = key.to_ascii_lowercase();
    let near = known_keys(table)
        .into_iter()
        .map(|k| (edit_distance(&lower, k), k))
        .filter(|(d, k)| *d <= (k.len() / 4).max(2))
        .min_by_key(|(d, _)| *d);
    if let Some((_, k)) = near {
        return Some(match table {
            None => format!("[{k}]"),
            Some(_) => k.to_string(),
        });
    }
    ["chain", "contracts", "wallet", "prover"]
        .into_iter()
        .filter(|t| Some(*t) != table)
        .find(|t| known_keys(Some(t)).contains(&lower.as_str()))
        .map(|t| format!("[{t}] {lower}"))
}

impl std::fmt::Display for KeyIssue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let shown = match self.path.split_once('.') {
            Some((table, key)) => format!("[{table}] {key}"),
            None => format!("`{}` (a top-level key or table)", self.path),
        };
        if let Some(why) = self.retired {
            return write!(f, "{shown} is no longer used ({why}); delete it");
        }
        write!(f, "unknown key {shown}")?;
        if let Some(m) = &self.did_you_mean {
            write!(f, " (did you mean {m}?)")?;
        }
        Ok(())
    }
}

/// A TOML parser's message (`toml::de::Error::message`) with what it quotes of the file left out
/// where that could be a secret: a quoted run (`"…"`, `` `…` ``) longer than 16 characters
/// or with a blank in it, any run of 32 or more hex digits, and everything past 300 characters. The
/// parser quotes values (`invalid type: string "…", expected …`), and a value may be a pasted key
/// or a mnemonic; what it quotes of its grammar (`` `=` ``) and short names stays.
pub fn redacted_parse_message(message: &str) -> String {
    let mut out = String::new();
    let mut rest = message;
    while let Some(at) = rest.find(['"', '`']) {
        out.push_str(&rest[..at]);
        let quote = rest[at..].chars().next().unwrap_or('"');
        let inner_start = at + quote.len_utf8();
        let Some(len) = rest[inner_start..].find(quote) else {
            // An unclosed quote: nothing after it is kept.
            out.push(quote);
            out.push_str("(not shown)");
            rest = "";
            break;
        };
        let inner = &rest[inner_start..inner_start + len];
        out.push(quote);
        if inner.chars().count() > 16 || inner.chars().any(char::is_whitespace) {
            out.push_str("(not shown)");
        } else {
            out.push_str(inner);
        }
        out.push(quote);
        rest = &rest[inner_start + len + quote.len_utf8()..];
    }
    out.push_str(rest);
    let mut redacted = String::new();
    let mut hex = String::new();
    for c in out.chars().chain(['\0']) {
        if c.is_ascii_hexdigit() {
            hex.push(c);
            continue;
        }
        if hex.len() >= 32 {
            redacted.push_str("(hex not shown)");
        } else {
            redacted.push_str(&hex);
        }
        hex.clear();
        if c != '\0' {
            redacted.push(c);
        }
    }
    if redacted.chars().count() > 300 {
        redacted = redacted.chars().take(300).collect::<String>() + "…";
    }
    redacted
}

/// Whether `text` reads as a TOML table or key name (what [`parse_error`] may name of a line):
/// short, of the characters names are written with, and no run of hex digits a key would be.
fn reads_as_name(text: &str) -> bool {
    (1..=64).contains(&text.len())
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '"' | ' '))
        && redacted_parse_message(text) == text
}

/// The error of the config file `path` (its text `content`) that does not parse (`error`), without
/// any of its text: the file, the line and column, the table and the key the line sets when those
/// read as names, and the parser's message with what it quotes left out
/// ([`redacted_parse_message`]). The parser's own report quotes the line under a caret, and a
/// private key pasted into the config (unquoted, or on a line of its own) was printed by every
/// command that loads it and kept in a service's log.
fn parse_error(path: &Path, content: &str, error: &toml::de::Error) -> anyhow::Error {
    let at = error.span().map_or(0, |s| s.start).min(content.len());
    let at = (0..=at)
        .rev()
        .find(|&i| content.is_char_boundary(i))
        .unwrap_or(0);
    let before = &content[..at];
    let line_no = before.matches('\n').count() + 1;
    let column = before
        .rsplit('\n')
        .next()
        .map_or(1, |l| l.chars().count() + 1);
    let line = content.lines().nth(line_no - 1).unwrap_or("");
    let table = content
        .lines()
        .take(line_no)
        .filter_map(|l| {
            let l = l.trim();
            l.strip_prefix('[')
                .and_then(|l| l.strip_suffix(']'))
                .map(|t| t.trim_matches(['[', ']']).trim())
        })
        .last()
        .filter(|t| reads_as_name(t));
    let key = line
        .split_once('=')
        .map(|(k, _)| k.trim())
        .filter(|k| !k.starts_with('[') && reads_as_name(k));
    let place = match (table, key) {
        (Some(t), Some(k)) => format!(" (in [{t}], the value of {k})"),
        (Some(t), None) => format!(" (in [{t}])"),
        (None, Some(k)) => format!(" (the value of {k})"),
        (None, None) => String::new(),
    };
    anyhow::anyhow!(
        "Failed to parse config from {}: line {line_no}, column {column}{place}: {}. The line is \
         not shown, as it may hold a secret: open the file to see it",
        path.display(),
        redacted_parse_message(error.message()).trim_end_matches('\n')
    )
}

impl ZkMinerConfig {
    /// Returns the default config directory: `~/.zkminer/`
    pub fn default_dir() -> PathBuf {
        dirs::home_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join(".zkminer")
    }

    /// Returns the default config file path: `~/.zkminer/config.toml`
    pub fn default_path() -> PathBuf {
        Self::default_dir().join("config.toml")
    }

    /// Load config from the given path, or the default path if None, for a command that does not
    /// touch the chain: [`ConfigUse::Local`].
    pub fn load(path: Option<&Path>) -> Result<Self> {
        Self::load_for(path, ConfigUse::Local)
    }

    /// Load config from the given path, or the default path if None, as `usage` reads it:
    ///
    /// - A `--config` path that does not exist is an error for every command.
    /// - A missing default file is an error for [`ConfigUse::Chain`] (there is no implicit
    ///   network), and the defaults otherwise.
    /// - A key no field reads (a misspelt key, or a key in the wrong table) is an error for
    ///   [`ConfigUse::Chain`] and a WARN otherwise: such a key is ignored and its default
    ///   applies, which on a money path is not a choice anyone made. A retired key only WARNs.
    pub fn load_for(path: Option<&Path>, usage: ConfigUse) -> Result<Self> {
        let explicit = path.is_some();
        let path = path.map(PathBuf::from).unwrap_or_else(Self::default_path);

        if !path.exists() {
            if explicit {
                return Err(anyhow::Error::new(ConfigUnreadable(format!(
                    "no config at {} (given with --config); check the path, or create one there \
                     with `zkminer -c {} init`",
                    path.display(),
                    path.display()
                ))));
            }
            if usage == ConfigUse::Chain {
                anyhow::bail!("no config at {}; run `zkminer init`", path.display());
            }
            if usage != ConfigUse::Quiet {
                tracing::info!(
                    "Config file not found at {}, using defaults",
                    path.display()
                );
            }
            return Ok(Self::default());
        }

        let content = read_config_text(&path)?;
        Self::from_text(&content, path, usage)
    }

    /// The config file `path` (`None`: the default) as text, read once, for a caller that keeps
    /// the bytes it checked ([`Self::from_text`]). `Ok(None)`: no default file, where `usage`
    /// takes the defaults. A file that is not there when named with `--config`, or that cannot be
    /// read just now, is a [`ConfigUnreadable`] error: it may be there and readable a moment later
    /// (a drive or share not mounted yet at boot, a file held without read sharing).
    pub fn read_text(path: Option<&Path>, usage: ConfigUse) -> Result<Option<(PathBuf, String)>> {
        let explicit = path.is_some();
        let path = path.map(PathBuf::from).unwrap_or_else(Self::default_path);
        if !path.exists() {
            if explicit {
                return Err(anyhow::Error::new(ConfigUnreadable(format!(
                    "no config at {} (given with --config); check the path, or create one there \
                     with `zkminer -c {} init`",
                    path.display(),
                    path.display()
                ))));
            }
            if usage == ConfigUse::Chain {
                anyhow::bail!("no config at {}; run `zkminer init`", path.display());
            }
            return Ok(None);
        }
        Ok(Some((path.clone(), read_config_text(&path)?)))
    }

    /// The config in `content`, read from `path`, as [`Self::load_for`] takes it.
    pub fn from_text(content: &str, path: PathBuf, usage: ConfigUse) -> Result<Self> {
        let mut config: Self =
            toml::from_str(content).map_err(|e| parse_error(&path, content, &e))?;
        config.source = Some(path);
        config.fill_builtin_contracts();
        if usage != ConfigUse::Quiet {
            config.check_keys(matches!(
                usage,
                ConfigUse::Chain | ConfigUse::ChainFromFlags
            ))?;
        }
        Ok(config)
    }

    /// The config in `content` as [`ConfigUse::Chain`] reads it, but with the keys this build
    /// does not read left out instead of refused, and their dotted names (`prover.some_key`,
    /// `egress.other`). For a start that holds locks: a key a later release added (a rollback)
    /// must not leave them undriven. A value this build cannot read in a key it knows is still
    /// an error. Retired keys WARN as always and are not listed.
    pub fn from_text_ignoring_unknown(content: &str, path: PathBuf) -> Result<(Self, Vec<String>)> {
        let mut table: toml::Table = toml::from_str(content)
            .with_context(|| format!("Failed to parse config from {}", path.display()))?;
        let mut ignored = Vec::new();
        for (at, fields) in closed_tables() {
            let mut node = Some(&mut table);
            for part in &at {
                node = node
                    .and_then(|t| t.get_mut(*part))
                    .and_then(|v| v.as_table_mut());
            }
            let Some(t) = node else { continue };
            let unknown: Vec<String> = t
                .keys()
                .filter(|k| !fields.contains(&k.as_str()))
                .cloned()
                .collect();
            for k in unknown {
                t.remove(&k);
                ignored.push(format!("{}.{k}", at.join(".")));
            }
        }
        let mut config: Self = toml::Value::Table(table)
            .try_into()
            .with_context(|| format!("Failed to parse config from {}", path.display()))?;
        config.source = Some(path);
        config.fill_builtin_contracts();
        let src = config.source_display();
        for i in config.key_issues() {
            if i.retired.is_some() {
                tracing::warn!("{src}: {i}");
            } else {
                ignored.push(i.path.clone());
            }
        }
        config.unknown.clear();
        config.chain.unknown.clear();
        config.contracts.unknown.clear();
        config.wallet.unknown.clear();
        config.prover.unknown.clear();
        Ok((config, ignored))
    }

    /// Fill an empty `[contracts]` from the chain's built-in deployment ([`builtin_contracts`]), so
    /// a config needs no addresses on a chain this release knows and follows the release when the
    /// deployment changes. A `[contracts]` with any address set is left as written:
    /// `verify_deployment` then checks it against the deployment as always. Whether it was filled:
    /// [`ContractAddresses::from_builtin`].
    pub fn fill_builtin_contracts(&mut self) -> bool {
        let Some(d) = builtin_contracts(self.chain.chain_id) else {
            return false;
        };
        if !self.contracts.is_unset() {
            return false;
        }
        let unknown = std::mem::take(&mut self.contracts.unknown);
        self.contracts = ContractAddresses {
            hemi_prove: d.router.to_string(),
            hemi_prove_staking: d.staking.to_string(),
            hemi_prove_registry: d.registry.to_string(),
            hemi_token: d.token.to_string(),
            program_registry: d.program_registry.to_string(),
            unknown,
            from_builtin: true,
        };
        true
    }

    /// Where this config came from, for messages: its file, else the default path.
    pub fn source_display(&self) -> String {
        self.source
            .clone()
            .unwrap_or_else(Self::default_path)
            .display()
            .to_string()
    }

    /// The keys of this config no field reads, with their dotted path, in file order of tables
    /// (top level, `[chain]`, `[contracts]`, `[wallet]`, `[prover]`). The other tables refuse
    /// unknown keys when they are parsed.
    pub fn key_issues(&self) -> Vec<KeyIssue> {
        let mut out = Vec::new();
        for key in self.unknown.keys() {
            out.push(KeyIssue::new(None, key));
        }
        for (table, unknown) in [
            ("chain", &self.chain.unknown),
            ("contracts", &self.contracts.unknown),
            ("wallet", &self.wallet.unknown),
            ("prover", &self.prover.unknown),
        ] {
            for key in unknown.keys() {
                out.push(KeyIssue::new(Some(table), key));
            }
        }
        out
    }

    /// WARNs for each retired key; for the other unknown keys an error when `strict`, else a WARN.
    fn check_keys(&self, strict: bool) -> Result<()> {
        let issues = self.key_issues();
        let src = self.source_display();
        let mut unknown = Vec::new();
        for i in &issues {
            if i.retired.is_some() {
                tracing::warn!("{src}: {i}");
            } else {
                unknown.push(i);
            }
        }
        if unknown.is_empty() {
            return Ok(());
        }
        if strict {
            anyhow::bail!(
                "{src}: {}. A key the miner does not know is ignored and its default applies, so \
                 these are refused for commands that touch the chain: fix or delete them",
                unknown
                    .iter()
                    .map(|i| i.to_string())
                    .collect::<Vec<_>>()
                    .join("; ")
            );
        }
        for i in unknown {
            tracing::warn!("{src}: {i} (ignored; `zkminer run` refuses it)");
        }
        Ok(())
    }

    /// The config as `zkminer init` writes it: a short commented file with the network, the key
    /// settings and only the values that differ from the defaults, so a later release's better
    /// default reaches it (a file holding every default froze them). On a chain with no built-in
    /// deployment `[contracts]` is written with every address, to be filled in. Read back, it is
    /// this config again (`template_round_trips`).
    pub fn to_template(&self) -> Result<String> {
        let mine = toml_table(self)?;
        let defaults = toml_table(&Self::default())?;
        let builtin = builtin_contracts(self.chain.chain_id);
        let mut out = String::from(
            "# zkminer config, written by `zkminer init`. Only the settings that differ from the\n\
             # built-in defaults are here; every other key keeps its default, so a release's new\n\
             # default reaches this file. `zkminer config show` lists every value and where it\n\
             # comes from.\n",
        );
        if let Some(d) = builtin {
            out.push_str(&format!(
                "# [contracts] is left out: on chain {} it is filled from the deployment built into\n\
                 # this release when the config is read.\n",
                d.chain_id
            ));
        }
        for &name in TOP_LEVEL_KEYS {
            let Some(value) = mine.get(name) else {
                continue;
            };
            let kept: toml::Value = match (value, defaults.get(name)) {
                (toml::Value::Table(t), Some(toml::Value::Table(d))) => {
                    let mut kept = toml::Table::new();
                    for (k, v) in t {
                        let always = matches!(
                            (name, k.as_str()),
                            ("chain", "rpc_url" | "chain_id")
                                | ("wallet", "key_source" | "key_env_var")
                        ) || (name == "contracts" && builtin.is_none());
                        if always || d.get(k) != Some(v) {
                            kept.insert(k.clone(), v.clone());
                        }
                    }
                    if kept.is_empty() {
                        continue;
                    }
                    toml::Value::Table(kept)
                }
                (v, Some(d)) if v == d => continue,
                (v, _) => v.clone(),
            };
            let comment = match name {
                "chain" => "# The network: the RPC endpoint the miner reads and sends through, and its chain id.",
                "contracts" if builtin.is_some() => {
                    "# The addresses as given (delete this table to use the built-in deployment's)."
                }
                "contracts" => {
                    "# No HemiProve deployment is built in for this chain: fill in every address before\n\
                     # `zkminer run`, which checks their wiring and that they run the audited code."
                }
                "wallet" => "# Where the miner's key comes from. The key itself is never written here.",
                "prover" => "# Proving and claiming: only the values that differ from the defaults.",
                _ => "",
            };
            out.push('\n');
            if !comment.is_empty() {
                out.push_str(comment);
                out.push('\n');
            }
            let mut one = toml::Table::new();
            one.insert(name.to_string(), kept);
            out.push_str(&toml::to_string_pretty(&one).context("Failed to serialize config")?);
        }
        Ok(out)
    }

    /// Write [`Self::to_template`] to `path` (the default path when `None`), as [`Self::save`]
    /// writes.
    pub fn save_template(&self, path: Option<&Path>) -> Result<()> {
        let content = self.to_template()?;
        self.write_file(path, &content)
    }

    /// `zkminer init --force`: carry the tuning `old` had onto this config, freshly written for a
    /// network. Kept: `[prover]`, `[chain]`'s tuning keys, the witness, retention, broker, egress
    /// and artifacts tables, and — when the chain id is unchanged — `[chain]` rpc_url, ws_url and
    /// rpc_listener_accounts (who may answer at that url).
    /// Not kept: `[contracts]` and `scan_from_block` (the network's), `[dev]`, and an old release's
    /// default that `init` used to write (the 600 s timeouts). Returns the keys kept that differ
    /// from this config's, as `[table] key`, for the operator.
    pub fn carry_tuning_from(&mut self, old: &ZkMinerConfig) -> Vec<String> {
        let before = toml_table(self).unwrap_or_default();
        let unknown = std::mem::take(&mut self.prover.unknown);
        self.prover = old.prover.clone();
        self.prover.unknown = unknown;
        if self.prover.proving_timeout_secs == PROVING_TIMEOUT_OLD_DEFAULT_SECS {
            self.prover.proving_timeout_secs = PROVING_TIMEOUT_DEFAULT_SECS;
        }
        if self.prover.benchmark_timeout_secs == BENCHMARK_TIMEOUT_OLD_DEFAULT_SECS {
            self.prover.benchmark_timeout_secs = BENCHMARK_TIMEOUT_DEFAULT_SECS;
        }
        let (c, o) = (&mut self.chain, &old.chain);
        if c.chain_id == o.chain_id {
            c.rpc_url = o.rpc_url.clone();
            c.ws_url = o.ws_url.clone();
            c.rpc_listener_accounts = o.rpc_listener_accounts.clone();
        }
        c.gas_price_gwei = o.gas_price_gwei;
        c.recovery_lookback_blocks = o.recovery_lookback_blocks;
        c.monitor_backfill_blocks = o.monitor_backfill_blocks;
        c.monitor_poll_secs = o.monitor_poll_secs;
        c.fulfill_gas_limit = o.fulfill_gas_limit;
        c.fee_ceiling_gwei = o.fee_ceiling_gwei;
        c.claim_predicate_jobs = o.claim_predicate_jobs;
        c.assigned_job_callers = o.assigned_job_callers.clone();
        c.max_requests_per_sec = o.max_requests_per_sec;
        c.preclaim_read_share = o.preclaim_read_share;
        self.witness = old.witness.clone();
        self.retention = old.retention.clone();
        self.broker = old.broker.clone();
        self.egress = old.egress.clone();
        self.artifacts = old.artifacts.clone();
        let after = toml_table(self).unwrap_or_default();
        let mut kept = Vec::new();
        for (name, value) in &after {
            match (value, before.get(name)) {
                (toml::Value::Table(t), Some(toml::Value::Table(b))) => {
                    for (k, v) in t {
                        if b.get(k) != Some(v) {
                            kept.push(format!("[{name}] {k}"));
                        }
                    }
                }
                (v, b) if b != Some(v) => kept.push(format!("[{name}]")),
                _ => {}
            }
        }
        kept
    }

    /// Save config to the given path, creating directories as needed.
    pub fn save(&self, path: Option<&Path>) -> Result<()> {
        let content = toml::to_string_pretty(self).context("Failed to serialize config")?;
        self.write_file(path, &content)
    }

    fn write_file(&self, path: Option<&Path>, content: &str) -> Result<()> {
        let path = path.map(PathBuf::from).unwrap_or_else(Self::default_path);

        // Made private from birth on Windows, where a folder made below a volume's root would let
        // every authenticated user rename it away and put a config of their own in its place.
        if let Some(parent) = path.parent() {
            crate::wallet::create_private_dirs(parent).with_context(|| {
                format!("Failed to create config directory {}", parent.display())
            })?;
        }

        // Windows: written private and labelled unreadable to Low-integrity processes from its
        // creation (`wallet::create_private`, as the key file is): its RPC URLs may carry a
        // provider's key, and the miner's workers run at Low. A new file renamed over the old one,
        // so a write that fails leaves the old config as it was.
        #[cfg(windows)]
        {
            use std::io::Write;
            let mut tmp = path.as_os_str().to_owned();
            tmp.push(format!(".{}.tmp", std::process::id()));
            let tmp = PathBuf::from(tmp);
            let _ = std::fs::remove_file(&tmp);
            let written = crate::wallet::create_private(&tmp)
                .and_then(|mut f| f.write_all(content.as_bytes()).and_then(|()| f.sync_all()))
                .and_then(|()| std::fs::rename(&tmp, &path));
            if let Err(e) = written {
                let _ = std::fs::remove_file(&tmp);
                return Err(e)
                    .with_context(|| format!("Failed to write config to {}", path.display()));
            }
        }
        #[cfg(not(windows))]
        std::fs::write(&path, content)
            .with_context(|| format!("Failed to write config to {}", path.display()))?;

        // Restrict config file permissions on Unix
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let perms = std::fs::Permissions::from_mode(0o600);
            std::fs::set_permissions(&path, perms).ok();
        }

        Ok(())
    }

    /// The network guard's mode for connections a requester causes: [`NetMode::DevPrivate`] only
    /// with `[dev] private_network = true` and `[dev] chain_id` equal to `[chain] chain_id`, on a
    /// chain that is not a production market. Otherwise this is [`NetMode::Public`] whatever the
    /// config says ([`Self::validate_for_chain`] refuses such a config outright; this holds even
    /// where validation was skipped).
    ///
    /// [`NetMode::DevPrivate`]: zkminer_netguard::NetMode::DevPrivate
    /// [`NetMode::Public`]: zkminer_netguard::NetMode::Public
    pub fn net_mode(&self) -> zkminer_netguard::NetMode {
        if self.dev.private_network
            && self.dev.chain_id == Some(self.chain.chain_id)
            && !is_production_chain(self.chain.chain_id)
        {
            zkminer_netguard::NetMode::DevPrivate
        } else {
            zkminer_netguard::NetMode::Public
        }
    }

    /// `[egress] deny_cidrs` and `internal_ranges`, parsed: what every requester-caused
    /// connection is refused besides the host's own facts. Host bits must be zero (`10.0.0.1/8`
    /// is an error).
    pub fn egress_deny(&self) -> Result<Vec<zkminer_netguard::Prefix>> {
        let mut deny = parse_cidrs("deny_cidrs", &self.egress.deny_cidrs)?;
        for p in self.egress_internal_ranges()?.into_iter().flatten() {
            if !deny.contains(&p) {
                deny.push(p);
            }
        }
        Ok(deny)
    }

    /// `[egress] internal_ranges`, parsed (`None` when the key is absent).
    pub fn egress_internal_ranges(&self) -> Result<Option<Vec<zkminer_netguard::Prefix>>> {
        self.egress
            .internal_ranges
            .as_ref()
            .map(|v| parse_cidrs("internal_ranges", v))
            .transpose()
    }

    /// `[egress] public_addresses`, parsed: bare addresses, each a public internet address.
    pub fn egress_public_addresses(&self) -> Result<Vec<std::net::IpAddr>> {
        self.egress
            .public_addresses
            .iter()
            .map(|s| {
                let ip: std::net::IpAddr = s.trim().parse().map_err(|_| {
                    anyhow::anyhow!("egress.public_addresses: {s:?} is not an IP address")
                })?;
                if !zkminer_netguard::is_global(ip) {
                    anyhow::bail!("egress.public_addresses: {ip} is not a public internet address");
                }
                Ok(ip)
            })
            .collect()
    }

    /// `[egress] doh_resolvers`, parsed ([`zkminer_netguard::DohServer::parse`]).
    pub fn egress_doh_resolvers(&self) -> Result<Vec<zkminer_netguard::DohServer>> {
        self.egress
            .doh_resolvers
            .iter()
            .map(|s| {
                zkminer_netguard::DohServer::parse(s)
                    .map_err(|e| anyhow::anyhow!("egress.doh_resolvers: {e}"))
            })
            .collect()
    }

    /// `[egress] nat64_prefixes`, parsed: IPv6 prefixes of an RFC 6052 length (/32, /40, /48,
    /// /56, /64, /96), host bits zero.
    pub fn egress_nat64_prefixes(&self) -> Result<Vec<zkminer_netguard::Prefix>> {
        self.egress
            .nat64_prefixes
            .iter()
            .map(|s| {
                let p = s
                    .parse::<zkminer_netguard::Prefix>()
                    .map_err(|e| anyhow::anyhow!("egress.nat64_prefixes: {e}"))?;
                zkminer_netguard::nat64::check_prefix(p)
                    .map_err(|e| anyhow::anyhow!("egress.nat64_prefixes: {e}"))
            })
            .collect()
    }

    /// The options the network guard runs with (`[egress]` `ipv6_site_prefix_len`,
    /// `ipv4_site_prefix_len`, `discover_public_addresses`, `public_addresses`,
    /// `internal_ranges`, `near_hop_limit`, `doh_resolvers`). Refuses a length or limit outside
    /// its range and a malformed or non-public entry.
    ///
    /// Also puts `[egress] nat64_prefixes` in force, process-wide
    /// ([`zkminer_netguard::nat64::set_configured`]): the network guard's address predicate reads
    /// them wherever it runs in this process, and every component that judges requester-caused
    /// connections (the ELF fetch, the witness broker's host facts) builds its options here.
    pub fn egress_facts_options(&self) -> Result<zkminer_netguard::FactsOptions> {
        let o = zkminer_netguard::FactsOptions {
            ipv6_site_prefix_len: self.egress.ipv6_site_prefix_len,
            ipv4_site_prefix_len: self.egress.ipv4_site_prefix_len,
            discover_public_addresses: self.egress.discover_public_addresses,
            public_addresses: self.egress_public_addresses()?,
            internal_ranges: self.egress_internal_ranges()?,
            near_hop_limit: self.egress.near_hop_limit,
            doh_resolvers: self.egress_doh_resolvers()?,
        };
        o.validate().map_err(|e| anyhow::anyhow!("egress.{e}"))?;
        zkminer_netguard::nat64::set_configured(&self.egress_nat64_prefixes()?)
            .map_err(|e| anyhow::anyhow!("egress.nat64_prefixes: {e}"))?;
        Ok(o)
    }

    /// [`DEV_MODE_BANNER`] while developer mode is in force, else `None`.
    pub fn dev_mode_banner(&self) -> Option<&'static str> {
        (self.net_mode() == zkminer_netguard::NetMode::DevPrivate).then_some(DEV_MODE_BANNER)
    }

    /// Refuses `[dev] private_network` on a production chain or without a matching `[dev]
    /// chain_id`, and a malformed `[egress]` (CIDRs, addresses, resolvers, lengths and limits out
    /// of range: [`Self::egress_facts_options`], `nat64_prefixes`). What needs the host's facts
    /// (`internal_ranges` required, `public_addresses` with discovery off) is checked when the
    /// network guard starts.
    pub fn validate_network(&self) -> Result<()> {
        if self.dev.private_network && is_production_chain(self.chain.chain_id) {
            anyhow::bail!(
                "[dev] private_network = true is refused on chain {} (a production market): it lets \
                 requesters reach this host's private network. Remove it, or point the config at a \
                 test network",
                self.chain.chain_id
            );
        }
        if self.dev.private_network {
            match self.dev.chain_id {
                None => anyhow::bail!(
                    "[dev] private_network = true also needs `chain_id = {}` in [dev], naming the \
                     test network it is meant for (this config's [chain] chain_id): developer mode \
                     lets requesters reach this host's private network, so it takes effect only on \
                     the network it names",
                    self.chain.chain_id
                ),
                Some(id) if id != self.chain.chain_id => anyhow::bail!(
                    "[dev] chain_id = {id} does not match [chain] chain_id = {}: [dev] \
                     private_network = true is meant for chain {id} only. Point the config at that \
                     network, or remove [dev] private_network",
                    self.chain.chain_id
                ),
                Some(_) => {}
            }
        }
        if self.dev.da_backlog_bytes.is_some() && is_production_chain(self.chain.chain_id) {
            anyhow::bail!(
                "[dev] da_backlog_bytes is refused on chain {} (a production market): the DA \
                 backlog must be read from the chain there",
                self.chain.chain_id
            );
        }
        if self.dev.da_backlog_bytes.is_some()
            && DEPLOYED_CHAIN_IDS.contains(&self.chain.chain_id)
            && !rpc_on_loopback(&self.chain.rpc_url)
        {
            anyhow::bail!(
                "[dev] da_backlog_bytes is refused on chain {} unless [chain] rpc_url is a loopback \
                 address (a local fork): the HemiProve router there is shared, and its DA backlog \
                 must be read from the chain",
                self.chain.chain_id
            );
        }
        self.egress_deny()?;
        self.egress_facts_options()?;
        self.validate_artifacts()?;
        Ok(())
    }

    /// Refuses a malformed `[artifacts]`: an `rpc_url` that is not `http(s)://` with a host, or on
    /// `[chain] rpc_url`'s host outside developer mode; a zero request rate; an ELF cap of zero or
    /// above what one manifest can describe.
    pub fn validate_artifacts(&self) -> Result<()> {
        let a = &self.artifacts;
        if let Some(url) = &a.rpc_url {
            // The URL may carry a provider key: never repeat it in an error.
            let parsed = zkminer_netguard::Url::parse(url)
                .map_err(|_| anyhow::anyhow!("[artifacts] rpc_url is not a URL"))?;
            if !matches!(parsed.scheme(), "http" | "https") {
                anyhow::bail!("[artifacts] rpc_url must be http:// or https://");
            }
            let Some(host) = url_host(url) else {
                anyhow::bail!("[artifacts] rpc_url has no host");
            };
            if url_host(&self.chain.rpc_url).as_deref() == Some(host.as_str())
                && self.net_mode() != zkminer_netguard::NetMode::DevPrivate
            {
                anyhow::bail!(
                    "[artifacts] rpc_url is on {host}, the host of [chain] rpc_url: use an endpoint \
                     on another host, so that reading programs' ELFs (as many reads as a \
                     registrant chooses) cannot delay claims and fulfils or spend the chain RPC's \
                     rate limit"
                );
            }
        }
        if a.max_requests_per_sec == Some(0) {
            anyhow::bail!("[artifacts] max_requests_per_sec must be positive");
        }
        if let Some(n) = a.max_elf_bytes {
            if n == 0 || n > MAX_HEMI_CODE_ARTIFACT_BYTES {
                anyhow::bail!(
                    "[artifacts] max_elf_bytes must be 1..={MAX_HEMI_CODE_ARTIFACT_BYTES} (what one \
                     manifest can describe)"
                );
            }
        }
        Ok(())
    }

    /// `[dev] da_backlog_bytes` for the miner's own reads (`[chain] rpc_url`): see
    /// [`Self::dev_da_backlog_bytes_for`].
    pub fn dev_da_backlog_bytes(&self) -> Option<u64> {
        self.dev_da_backlog_bytes_for(&self.chain.rpc_url)
    }

    /// `[dev] da_backlog_bytes` for backlog reads through `rpc_url`: never on a production chain,
    /// and on a chain with a HemiProve deployment only when `rpc_url` is on loopback
    /// ([`rpc_on_loopback`]); validation refuses the configurations it ignores.
    pub fn dev_da_backlog_bytes_for(&self, rpc_url: &str) -> Option<u64> {
        let id = self.chain.chain_id;
        self.dev.da_backlog_bytes.filter(|_| {
            !is_production_chain(id)
                && (!DEPLOYED_CHAIN_IDS.contains(&id) || rpc_on_loopback(rpc_url))
        })
    }

    /// The most `[chain] fulfill_gas_limit` may be: Hemi's block gas limit. A fulfil sent with
    /// more could be in no block.
    pub const MAX_FULFILL_GAS_LIMIT: u64 = 30_000_000;

    /// Validate that required fields are set for production use.
    pub fn validate_for_chain(&self) -> Result<()> {
        // First, so no other error can hide it.
        self.validate_network()?;
        // A floor for the fulfil's gas limit (every fulfil is sent with at least what its job
        // needs), so only a value too HIGH can hurt: above the block gas limit no block can hold
        // the fulfil, and every job claimed would end in a release at its penalty.
        if let Some(g) = self.chain.fulfill_gas_limit {
            let max = Self::MAX_FULFILL_GAS_LIMIT;
            if g > max {
                anyhow::bail!(
                    "chain.fulfill_gas_limit is {g}, above {max} (the chain's block gas limit): no \
                     block could hold a fulfil sent with it, so every job claimed would be \
                     released at its penalty. It is only a floor (every fulfil is sent with at \
                     least what its job needs): omit it to use the default (10,000,000)"
                );
            }
        }
        // `gas_price_gwei` reaches the client as `(g * 1e9).round() as u128`, which saturates
        // a negative or NaN to 0 — and `base_fees` short-circuits `Some(0)` to `(0, 0)` BEFORE
        // the floor. Every escalation path is gated on `base_max_fee > 0`, so a zero
        // here silently disables the whole fee ladder AND the per-nonce ratchet: a stuck tx can
        // then never clear a node's +12.5% replacement threshold and strands. Reject it here
        // rather than let it degrade a live money path in silence.
        if let Some(g) = self.chain.gas_price_gwei {
            // Mirror the CLIENT's conversion exactly — `(g * 1e9).round() as u128` — rather
            // than testing `g > 0.0`. Any `0 < g < 5e-10` is positive and finite yet rounds to
            // ZERO wei, so the naive check passed it straight through to the failure this
            // validation exists to prevent.
            let wei = (g * 1e9).round();
            if !g.is_finite() || g <= 0.0 || wei < 1.0 {
                anyhow::bail!(
                    "chain.gas_price_gwei must be a positive finite number of at least 1 wei \
                     (got {g}, which rounds to {} wei); omit it to use automatic EIP-1559 \
                     estimation",
                    wei.max(0.0) as u128
                );
            }
        }
        if let Some(c) = self.chain.fee_ceiling_gwei {
            // A hard limit on every tip: it needs room above the 0.01-gwei tip every transaction
            // carries, for a fulfil's release to out-bid it inside the ceiling.
            if !c.is_finite() || !(0.02..=10_000.0).contains(&c) {
                anyhow::bail!(
                    "chain.fee_ceiling_gwei must be between 0.02 and 10000 gwei (got {c}): it is \
                     the most tip any transaction of the key carries, and each carries at least \
                     0.01 gwei; omit it for the built-in default (4)"
                );
            }
        }
        let f = self.prover.max_locked_stake_fraction;
        if !(f.is_finite() && f > 0.0 && f <= 1.0) {
            anyhow::bail!(
                "prover.max_locked_stake_fraction must be more than 0 and at most 1 (got {f}): the \
                 share of the stake every lock held at once may come to; omit it for the default 0.5"
            );
        }
        let b = self.prover.daily_penalty_budget_fraction;
        if !(b.is_finite() && (0.0..=1.0).contains(&b)) {
            anyhow::bail!(
                "prover.daily_penalty_budget_fraction must be from 0 to 1 (got {b}): the share of the \
                 stake this miner's release penalties may come to in 24 hours before it stops \
                 claiming; omit it for the default 0.05"
            );
        }
        for (name, v) in [
            (
                "daily_penalty_budget_revenue_share",
                self.prover.daily_penalty_budget_revenue_share,
            ),
            (
                "daily_penalty_budget_cap_fraction",
                self.prover.daily_penalty_budget_cap_fraction,
            ),
            (
                "weekly_penalty_budget_fraction",
                self.prover.weekly_penalty_budget_fraction,
            ),
            (
                "weekly_penalty_budget_cap_fraction",
                self.prover.weekly_penalty_budget_cap_fraction,
            ),
        ] {
            if !(v.is_finite() && (0.0..=1.0).contains(&v)) {
                anyhow::bail!("prover.{name} must be from 0 to 1 (got {v})");
            }
        }
        self.prover.pq.validate()?;
        self.prover.sp1_preclaim.validate()?;
        self.prover.strangers.validate()?;
        // At least 1: under it the deadline check shrinks the estimate and claims jobs that cannot
        // finish. Finite and bounded: it multiplies a duration (`Duration::from_secs_f64` panics on a
        // negative, NaN or overflowing product).
        let m = self.prover.deadline_safety_margin;
        if !(m.is_finite() && (1.0..=100.0).contains(&m)) {
            anyhow::bail!(
                "prover.deadline_safety_margin must be from 1 to 100 (got {m}): the factor a proof's \
                 estimated time is multiplied by against its deadline; omit it for the default 1.5"
            );
        }
        // What the profit check is made of. TOML reads `nan` and `inf` as floats, and a cost or a
        // threshold that is not a number makes every comparison with it false: the check then
        // passed every job whose reward covered its on-chain cost, whatever power it burned. A
        // negative cost would count as income. (A negative threshold is a choice: claim whatever
        // covers its costs.)
        for (key, value, is_cost) in [
            (
                "min_profit_threshold",
                self.prover.min_profit_threshold,
                false,
            ),
            (
                "electricity_cost_kwh",
                self.prover.electricity_cost_kwh,
                true,
            ),
            ("system_power_watts", self.prover.system_power_watts, true),
            ("gas_cost_usd", self.prover.gas_cost_usd, true),
        ] {
            if !value.is_finite() {
                anyhow::bail!(
                    "prover.{key} must be a finite number (got {value}): the miner cannot weigh a                      job's profit with it. Set a number, or omit the key for the default"
                );
            }
            if is_cost && value < 0.0 {
                anyhow::bail!(
                    "prover.{key} must not be negative (got {value}): a negative cost would count                      as income when a job's profit is weighed. Set 0 or more, or omit the key for                      the default"
                );
            }
        }
        if self.contracts.hemi_prove.is_empty() {
            anyhow::bail!(
                "[contracts] hemi_prove is not set in {}: run `zkminer init`, or set it there",
                self.source_display()
            );
        }
        if self.contracts.hemi_token.is_empty() {
            anyhow::bail!(
                "[contracts] hemi_token is not set in {}: run `zkminer init`, or set it there",
                self.source_display()
            );
        }
        if !(self.prover.token_price_usd.is_finite() && self.prover.token_price_usd > 0.0) {
            anyhow::bail!(
                "token_price_usd must be positive (used as divisor in profitability calculation)"
            );
        }
        // max_concurrent_proofs == 0 is valid and means "auto" (resolved at startup
        // to the detected proving-GPU count); any positive value pins it explicitly.
        Ok(())
    }

    /// For a run that drives the locks it holds and claims nothing (`zkminer run` with locks on
    /// record and a config this build refuses): the refusals of [`Self::validate_for_chain`] this
    /// release added that only bound what is sent or price new claims, set to what this build
    /// accepts. `fulfill_gas_limit` above the cap is the cap (it is only a floor), a fee ceiling
    /// outside its range is its nearest bound (or, not a number, the default), and a profit
    /// threshold or cost that is not a number, or a negative cost, is its default (they only weigh
    /// new claims). One line per value changed, for the page; nothing else is touched, so a config
    /// refused for anything else is still refused.
    pub fn clamp_for_held_locks(&mut self) -> Vec<String> {
        let mut changed = Vec::new();
        if let Some(g) = self.chain.fulfill_gas_limit {
            let max = Self::MAX_FULFILL_GAS_LIMIT;
            if g > max {
                self.chain.fulfill_gas_limit = Some(max);
                changed.push(format!("chain.fulfill_gas_limit {g} -> {max}"));
            }
        }
        if let Some(c) = self.chain.fee_ceiling_gwei {
            if !c.is_finite() || !(0.02..=10_000.0).contains(&c) {
                let to = c.is_finite().then(|| c.clamp(0.02, 10_000.0));
                self.chain.fee_ceiling_gwei = to;
                changed.push(match to {
                    Some(to) => format!("chain.fee_ceiling_gwei {c} -> {to}"),
                    None => format!("chain.fee_ceiling_gwei {c} -> the default"),
                });
            }
        }
        let defaults = ProverConfig::default();
        for (key, value, default, is_cost) in [
            (
                "min_profit_threshold",
                &mut self.prover.min_profit_threshold,
                defaults.min_profit_threshold,
                false,
            ),
            (
                "electricity_cost_kwh",
                &mut self.prover.electricity_cost_kwh,
                defaults.electricity_cost_kwh,
                true,
            ),
            (
                "system_power_watts",
                &mut self.prover.system_power_watts,
                defaults.system_power_watts,
                true,
            ),
            (
                "gas_cost_usd",
                &mut self.prover.gas_cost_usd,
                defaults.gas_cost_usd,
                true,
            ),
        ] {
            if !value.is_finite() || (is_cost && *value < 0.0) {
                changed.push(format!("prover.{key} {value} -> {default}"));
                *value = default;
            }
        }
        changed
    }
}

#[cfg(test)]
mod validation_tests {
    use super::*;

    /// A plain-http chain endpoint on another host is named, by its host alone (the URL may carry
    /// a key); https, this machine and what is no http URL are not.
    #[test]
    fn a_plain_http_rpc_url_to_another_host_is_named() {
        assert_eq!(
            rpc_plain_http_host("http://rpc.example.com/v1/SECRETKEY").as_deref(),
            Some("rpc.example.com")
        );
        assert_eq!(
            rpc_plain_http_host("HTTP://10.0.0.5:8545").as_deref(),
            Some("10.0.0.5")
        );
        for fine in [
            "https://rpc.example.com/v1/KEY",
            "http://127.0.0.1:8545",
            "http://localhost:8545",
            "http://[::1]:8545",
            "ws://rpc.example.com",
            "not a url",
        ] {
            assert_eq!(rpc_plain_http_host(fine), None, "{fine}");
        }
    }

    /// The fee ceiling is a hard limit on every tip, so it must leave room above the 0.01-gwei
    /// tip every transaction carries.
    #[test]
    fn a_fee_ceiling_under_twice_the_minimum_tip_is_refused() {
        let refusal = |c: f64| {
            let mut cfg = ZkMinerConfig::default();
            cfg.chain.fee_ceiling_gwei = Some(c);
            cfg.validate_for_chain()
                .err()
                .map(|e| e.to_string())
                .filter(|e| e.contains("fee_ceiling_gwei"))
        };
        for bad in [0.0, 0.01, 0.019, -1.0, f64::NAN, 10_001.0] {
            assert!(refusal(bad).is_some(), "{bad}");
        }
        for good in [0.02, 4.0, 10_000.0] {
            assert_eq!(refusal(good), None, "{good}");
        }
    }

    /// A run that only drives the locks it holds sets this release's claim-only refusals to what is
    /// accepted (each named), so none of them is left in the way, and touches nothing else: a
    /// config refused for another reason stays refused.
    #[test]
    fn a_held_locks_run_clamps_the_claim_only_refusals_and_nothing_else() {
        let refused_for = |c: &ZkMinerConfig, key: &str| {
            c.validate_for_chain()
                .err()
                .is_some_and(|e| e.to_string().contains(key))
        };
        let mut c = ZkMinerConfig::default();
        c.chain.fulfill_gas_limit = Some(40_000_000);
        c.chain.fee_ceiling_gwei = Some(0.01);
        c.prover.electricity_cost_kwh = -1.0;
        c.prover.min_profit_threshold = f64::NAN;
        assert!(refused_for(&c, "fulfill_gas_limit"));
        let changed = c.clamp_for_held_locks();
        assert_eq!(changed.len(), 4, "{changed:?}");
        assert!(changed[0].contains("-> 30000000") && changed[1].contains("-> 0.02"));
        for key in [
            "fulfill_gas_limit",
            "fee_ceiling_gwei",
            "electricity_cost_kwh",
            "min_profit_threshold",
        ] {
            assert!(!refused_for(&c, key), "{key} still refused");
        }
        let defaults = ProverConfig::default();
        assert_eq!(c.prover.electricity_cost_kwh, defaults.electricity_cost_kwh);
        let mut nan = ZkMinerConfig::default();
        nan.chain.fee_ceiling_gwei = Some(f64::NAN);
        assert_eq!(nan.clamp_for_held_locks().len(), 1);
        assert_eq!(nan.chain.fee_ceiling_gwei, None, "the default");
        // Refused for something else: nothing to clamp, still refused.
        let mut other = ZkMinerConfig::default();
        other.prover.max_locked_stake_fraction = 50.0;
        assert!(other.clamp_for_held_locks().is_empty());
        assert!(refused_for(&other, "max_locked_stake_fraction"));
    }

    /// A positive, finite gwei value can still round to ZERO wei.
    ///
    /// The client converts with `(g * 1e9).round() as u128`, so any `0 < g < 5e-10` becomes
    /// `Some(0)` — and `base_fees` short-circuits that to `(0, 0)` BEFORE its own floor,
    /// disabling every `base_max_fee > 0` escalation gate and the whole per-nonce ratchet.
    /// A bare `g > 0.0` check passes it straight through to the failure this validation
    /// exists to prevent, so the validation must mirror the client's expression.
    #[test]
    fn a_sub_wei_gas_price_is_rejected() {
        for g in [4e-10_f64, 1e-10, 1e-12] {
            let mut c = ZkMinerConfig::default();
            c.chain.gas_price_gwei = Some(g);
            let err = c
                .validate_for_chain()
                .expect_err(&format!(
                    "gas_price_gwei={g} rounds to 0 wei and must be rejected"
                ))
                .to_string();
            assert!(
                err.contains("at least 1 wei"),
                "wrong rejection reason for {g}: {err}"
            );
        }
    }

    fn parse(toml_text: &str) -> Result<ZkMinerConfig> {
        Ok(toml::from_str(toml_text)?)
    }

    /// A config that does not parse is reported by file, line, column, table and key, never by
    /// its text: a private key pasted into it (unquoted, quoted where a number goes, on a line of
    /// its own, after a valid key) or a mnemonic is in no error, whatever the parser quotes.
    #[test]
    fn a_config_that_does_not_parse_is_reported_without_its_text() {
        const KEY: &str = "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
        let mnemonic = "test test test test test test test test test test test junk";
        let dir = std::env::temp_dir().join(format!("zkminer-parse-error-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cases = [
            (format!("[chain]\nrpc_url = 0x{KEY}\n"), 2, Some("rpc_url")),
            (format!("[wallet]\n0x{KEY}\n"), 2, None),
            (
                format!("[prover]\nmax_concurrent_proofs = \"0x{KEY}\"\n"),
                2,
                Some("max_concurrent_proofs"),
            ),
            (
                format!("[chain]\nchain_id = 743111\nrpc_url = \"x\" 0x{KEY}\n"),
                3,
                Some("rpc_url"),
            ),
            (
                format!("[wallet]\nkey_source = \"file\"\nkey_file_path = {mnemonic}\n"),
                3,
                Some("key_file_path"),
            ),
            (
                format!("[prover]\nmax_concurrent_proofs = \"{mnemonic}\"\n"),
                2,
                Some("max_concurrent_proofs"),
            ),
        ];
        for (n, (text, line, key)) in cases.iter().enumerate() {
            let path = dir.join(format!("c{n}.toml"));
            std::fs::write(&path, text).unwrap();
            let err = format!("{:#}", ZkMinerConfig::load(Some(&path)).unwrap_err());
            assert!(!err.contains(&KEY[..32]), "{err}");
            assert!(!err.contains("test test"), "{err}");
            assert!(err.contains(&format!("line {line}")), "{err}");
            assert!(err.contains("not shown"), "{err}");
            if let Some(key) = key {
                assert!(err.contains(&format!("the value of {key}")), "{err}");
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
        // What the parser quotes of its grammar or a short name stays; a long or spaced quote,
        // a run of hex digits and a long message do not.
        assert_eq!(
            redacted_parse_message("expected `=`, found `x`"),
            "expected `=`, found `x`"
        );
        assert_eq!(
            redacted_parse_message("invalid type: string \"a b\", expected u64"),
            "invalid type: string \"(not shown)\", expected u64"
        );
        assert_eq!(
            redacted_parse_message(&format!("invalid number 0x{KEY}")),
            "invalid number 0x(hex not shown)"
        );
        assert!(redacted_parse_message(&"x".repeat(400)).chars().count() <= 301);
        assert_eq!(
            redacted_parse_message("unclosed `abc"),
            "unclosed `(not shown)"
        );
    }

    /// SP1 on Metal's kill switch (SP1 Metal port KS1): unset by default and not written, so the
    /// release's default (off) applies; `true` and `false` read back.
    #[test]
    fn sp1_metal_is_unset_by_default_and_unwritten() {
        let c = ZkMinerConfig::default();
        assert_eq!(c.prover.sp1_metal, None);
        let text = toml::to_string_pretty(&c).unwrap();
        assert!(!text.contains("sp1_metal"), "{text}");
        assert_eq!(parse("[prover]\n").unwrap().prover.sp1_metal, None);
        for (line, want) in [("true", Some(true)), ("false", Some(false))] {
            let c = parse(&format!("[prover]\nsp1_metal = {line}\n")).unwrap();
            assert_eq!(c.prover.sp1_metal, want, "{line}");
            let again: ZkMinerConfig =
                toml::from_str(&toml::to_string_pretty(&c).unwrap()).unwrap();
            assert_eq!(again.prover.sp1_metal, want, "{line}");
        }
        assert!(parse("[prover]\nsp1_metal = \"yes\"\n").is_err());
    }

    /// `[chain] min_staking_age_secs` is retired (the contracts have no minimum staking age): an old
    /// config that has it still loads, through `load_for(Chain)` too (a WARN, not an error), it is
    /// reported as retired, and a save leaves it out.
    #[test]
    fn retired_min_staking_age_loads_and_is_not_written() {
        let c = parse("[chain]\nmin_staking_age_secs = 60\n").unwrap();
        let issues = c.key_issues();
        assert_eq!(issues.len(), 1, "{issues:?}");
        assert_eq!(issues[0].path, "chain.min_staking_age_secs");
        assert!(issues[0].retired.is_some());
        assert!(
            issues[0].to_string().contains("no longer used"),
            "{}",
            issues[0]
        );
        let text = toml::to_string_pretty(&c).unwrap();
        assert!(!text.contains("min_staking_age_secs"), "{text}");
        let dir = TempDir::new("age");
        let path = dir.write("[chain]\nmin_staking_age_secs = 60\n");
        ZkMinerConfig::load_for(Some(&path), ConfigUse::Chain).unwrap();
    }

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            let dir = std::env::temp_dir().join(format!(
                "zkminer-cfg-{tag}-{}-{}",
                std::process::id(),
                N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&dir).unwrap();
            TempDir(dir)
        }

        fn write(&self, text: &str) -> PathBuf {
            let path = self.0.join("config.toml");
            std::fs::write(&path, text).unwrap();
            path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).ok();
        }
    }

    /// The `pq_*` keys are read by the flattened `PqConfig` and never reported unknown; a misspelt
    /// key in each old table and a misspelt table name are, each with its dotted path and the key
    /// it probably meant.
    #[test]
    fn unknown_keys_are_reported_with_a_suggestion_and_pq_keys_are_not() {
        let c = parse(
            "rpc_url = \"https://above.example\"\n\
             [chian]\nchain_id = 1\n\
             [chain]\nchainid = 743111\nmax_concurrent_proofs = 2\n\
             [contracts]\nhemi_prvoe = \"0x01\"\n\
             [wallet]\nkey_sourc = \"env\"\n\
             [prover]\npq_gas_headroom = 1.5\npq_claim_hold_bytes = 9500000\n\
             pq_fulfil_da_cap_bytes = 7000\nmax_concurent_proofs = 3\nzzz_unrelated = 1\n",
        )
        .unwrap();
        assert_eq!(c.prover.pq.gas_headroom(), 1.5);
        let got: Vec<(String, Option<String>)> = c
            .key_issues()
            .into_iter()
            .map(|i| {
                assert!(i.retired.is_none(), "{i:?}");
                (i.path, i.did_you_mean)
            })
            .collect();
        let want = |p: &str, m: Option<&str>| (p.to_string(), m.map(str::to_string));
        assert_eq!(
            got,
            vec![
                want("chian", Some("[chain]")),
                want("rpc_url", Some("[chain] rpc_url")),
                want("chain.chainid", Some("chain_id")),
                want(
                    "chain.max_concurrent_proofs",
                    Some("[prover] max_concurrent_proofs")
                ),
                want("contracts.hemi_prvoe", Some("hemi_prove")),
                want("wallet.key_sourc", Some("key_source")),
                want("prover.max_concurent_proofs", Some("max_concurrent_proofs")),
                want("prover.zzz_unrelated", None),
            ]
        );
        assert!(got.iter().all(|(p, _)| !p.contains("pq_")), "{got:?}");
        let shown = c.key_issues()[2].to_string();
        assert_eq!(
            shown,
            "unknown key [chain] chainid (did you mean chain_id?)"
        );
    }

    /// Unknown keys are an error for a command that touches the chain and a WARN otherwise; the
    /// error names the file, every key and its suggestion. `prover.strategy` (retired) is neither.
    #[test]
    fn unknown_keys_refuse_chain_commands_only() {
        let dir = TempDir::new("unknown");
        let path =
            dir.write("[chain]\nchain_id = 743111\nchainid = 5\n[prover]\nstrategy = \"auto\"\n");
        let local = ZkMinerConfig::load_for(Some(&path), ConfigUse::Local).unwrap();
        assert_eq!(local.chain.chain_id, 743111);
        assert_eq!(local.source.as_deref(), Some(path.as_path()));
        ZkMinerConfig::load(Some(&path)).unwrap();
        ZkMinerConfig::load_for(Some(&path), ConfigUse::Quiet).unwrap();
        let e = ZkMinerConfig::load_for(Some(&path), ConfigUse::Chain)
            .unwrap_err()
            .to_string();
        assert!(e.contains(&path.display().to_string()), "{e}");
        // `artifact publish` refuses them too.
        let flags = ZkMinerConfig::load_for(Some(&path), ConfigUse::ChainFromFlags)
            .unwrap_err()
            .to_string();
        assert!(flags.contains("chainid"), "{flags}");
        assert!(
            e.contains("[chain] chainid (did you mean chain_id?)"),
            "{e}"
        );
        assert!(!e.contains("strategy"), "{e}");
        let path = dir.write("[chain]\nchain_id = 743111\n[prover]\nstrategy = \"auto\"\n");
        ZkMinerConfig::load_for(Some(&path), ConfigUse::Chain).unwrap();
    }

    /// Keys this build does not read, in the tables that catch them and in the tables serde closes
    /// (nested ones too), are left out and named; a retired key is not named; a value this build
    /// cannot read in a key it knows is still refused.
    #[test]
    fn unknown_keys_can_be_ignored_for_a_start_that_holds_locks() {
        let text = "[chain]\nchain_id = 743111\nmin_staking_age_secs = 60\n\
                    [prover]\nsome_future_key = 1\n\
                    [egress]\nanother = 1\n\
                    [witness]\nnewer_switch = true\n\
                    [witness.builder_clamps]\nfuel = 5\nnewest = 2\n";
        assert!(ZkMinerConfig::from_text(text, "c.toml".into(), ConfigUse::Chain).is_err());
        let (c, ignored) =
            ZkMinerConfig::from_text_ignoring_unknown(text, "c.toml".into()).unwrap();
        assert_eq!(c.chain.chain_id, 743111);
        assert_eq!(c.witness.builder_clamps.fuel, 5);
        let mut ignored = ignored;
        ignored.sort();
        assert_eq!(
            ignored,
            vec![
                "egress.another",
                "prover.some_future_key",
                "witness.builder_clamps.newest",
                "witness.newer_switch",
            ]
        );
        assert!(c.key_issues().is_empty());
        // A known key with a value this build does not know.
        let bad = "[chain]\nchain_id = 743111\n[witness]\nsandbox_mode = \"future\"\n";
        assert!(ZkMinerConfig::from_text_ignoring_unknown(bad, "c.toml".into()).is_err());
        // Nothing unknown: nothing named.
        let (_, none) = ZkMinerConfig::from_text_ignoring_unknown(
            "[chain]\nchain_id = 743111\n",
            "c.toml".into(),
        )
        .unwrap();
        assert!(none.is_empty());
    }

    /// A `--config` path that is not there, or a file that cannot be read, is "unreadable" (it may
    /// be there a moment later); a missing default file and bytes that are not text are not.
    #[test]
    fn a_config_that_cannot_be_read_now_is_told_from_one_refused() {
        let dir = TempDir::new("unreadable");
        let gone = dir.0.join("nope.toml");
        let e = ZkMinerConfig::read_text(Some(&gone), ConfigUse::Chain).unwrap_err();
        assert!(e.downcast_ref::<ConfigUnreadable>().is_some(), "{e:#}");
        let e = ZkMinerConfig::load_for(Some(&gone), ConfigUse::Chain).unwrap_err();
        assert!(e.downcast_ref::<ConfigUnreadable>().is_some(), "{e:#}");
        // A directory where the file should be: a read error.
        std::fs::create_dir_all(dir.0.join("dir.toml")).unwrap();
        let e =
            ZkMinerConfig::read_text(Some(&dir.0.join("dir.toml")), ConfigUse::Chain).unwrap_err();
        assert!(e.downcast_ref::<ConfigUnreadable>().is_some(), "{e:#}");
        let utf16 = dir.0.join("utf16.toml");
        std::fs::write(&utf16, [0xff, 0xfe, b'[', 0]).unwrap();
        let e = ZkMinerConfig::read_text(Some(&utf16), ConfigUse::Chain).unwrap_err();
        assert!(e.downcast_ref::<ConfigUnreadable>().is_none(), "{e:#}");
        let path = dir.write("[chain]\nchain_id = 743111\n");
        let (at, text) = ZkMinerConfig::read_text(Some(&path), ConfigUse::Chain)
            .unwrap()
            .unwrap();
        assert_eq!(at, path);
        assert_eq!(text, "[chain]\nchain_id = 743111\n");
        if !ZkMinerConfig::default_path().exists() {
            let e = ZkMinerConfig::read_text(None, ConfigUse::Chain).unwrap_err();
            assert!(e.downcast_ref::<ConfigUnreadable>().is_none(), "{e:#}");
            assert!(ZkMinerConfig::read_text(None, ConfigUse::Local)
                .unwrap()
                .is_none());
        }
    }

    /// A `--config` path that does not exist is an error for every command; a missing default
    /// file only for a command that touches the chain.
    #[test]
    fn a_missing_config_file() {
        let dir = TempDir::new("missing");
        let gone = dir.0.join("nope.toml");
        for usage in [
            ConfigUse::Chain,
            ConfigUse::ChainFromFlags,
            ConfigUse::Local,
            ConfigUse::Quiet,
        ] {
            let e = ZkMinerConfig::load_for(Some(&gone), usage)
                .unwrap_err()
                .to_string();
            assert!(e.contains("no config at") && e.contains("nope.toml"), "{e}");
        }
        // The default path: the test kit's HOME has no ~/.zkminer/config.toml.
        if !ZkMinerConfig::default_path().exists() {
            let e = ZkMinerConfig::load_for(None, ConfigUse::Chain)
                .unwrap_err()
                .to_string();
            assert!(e.contains("run `zkminer init`"), "{e}");
            let c = ZkMinerConfig::load_for(None, ConfigUse::Local).unwrap();
            assert!(c.source.is_none());
            // `artifact publish` takes its chain settings from flags: no file is needed.
            let c = ZkMinerConfig::load_for(None, ConfigUse::ChainFromFlags).unwrap();
            assert!(c.source.is_none());
        }
    }

    /// The headless status line's interval: 60 s unless set, 0 turns it off, and the default is
    /// not written.
    #[test]
    fn status_line_secs_defaults_to_a_minute_and_zero_is_off() {
        let p = |text: &str| toml::from_str::<ProverConfig>(text).unwrap();
        assert_eq!(p("").status_line_secs, 60);
        assert_eq!(p("status_line_secs = 0").status_line_secs, 0);
        assert!(p("status_line_secs = 0").unknown.is_empty());
        let written = toml::to_string(&ProverConfig::default()).unwrap();
        assert!(!written.contains("status_line_secs"), "{written}");
    }

    /// validate_for_chain names the file the config came from.
    #[test]
    fn missing_contracts_name_the_source_file() {
        let c = ZkMinerConfig {
            source: Some(PathBuf::from("/srv/miner/zk.toml")),
            ..Default::default()
        };
        let e = c.validate_for_chain().unwrap_err().to_string();
        assert!(e.contains("hemi_prove") && e.contains("zk.toml"), "{e}");
    }

    /// The key lists the suggestions are drawn from cover every key a default config writes, and
    /// the probe reads the plain tables' fields.
    #[test]
    fn known_key_lists_cover_the_written_keys() {
        let text = toml::to_string_pretty(&ZkMinerConfig::default()).unwrap();
        let table: toml::Table = toml::from_str(&text).unwrap();
        for (top, v) in &table {
            assert!(known_keys(None).contains(&top.as_str()), "{top}");
            let listed = ["chain", "contracts", "wallet", "prover"].contains(&top.as_str());
            if let Some(t) = v.as_table().filter(|_| listed) {
                let known = known_keys(Some(top));
                for k in t.keys() {
                    assert!(known.contains(&k.as_str()), "[{top}] {k}");
                }
            }
        }
        assert!(struct_fields::<crate::pq::PqConfig>().contains(&"pq_gas_headroom"));
        // Every listed key is a field: set to a string, it is either read (no issue) or refused
        // as the wrong type, never reported unknown.
        for (table, keys) in [
            ("chain", CHAIN_KEYS),
            ("contracts", CONTRACTS_KEYS),
            ("wallet", WALLET_KEYS),
            ("prover", PROVER_KEYS),
            ("", TOP_LEVEL_KEYS),
        ] {
            for k in keys {
                let text = if table.is_empty() {
                    format!("{k} = \"x\"\n")
                } else {
                    format!("[{table}]\n{k} = \"x\"\n")
                };
                if let Ok(c) = parse(&text) {
                    assert!(c.key_issues().is_empty(), "{text}: {:?}", c.key_issues());
                }
            }
        }
        assert_eq!(edit_distance("chainid", "chain_id"), 1);
        assert_eq!(edit_distance("hemi_prvoe", "hemi_prove"), 1);
        assert_eq!(edit_distance("", "abc"), 3);
    }

    /// `skip_benchmark_gate` is written only when it differs from its default (true), and reads
    /// back either way.
    #[test]
    fn skip_benchmark_gate_is_written_only_when_off() {
        let c = ZkMinerConfig::default();
        assert!(c.prover.skip_benchmark_gate);
        let text = toml::to_string_pretty(&c).unwrap();
        assert!(!text.contains("skip_benchmark_gate"), "{text}");
        assert!(parse("[prover]\n").unwrap().prover.skip_benchmark_gate);
        let mut off = ZkMinerConfig::default();
        off.prover.skip_benchmark_gate = false;
        let text = toml::to_string_pretty(&off).unwrap();
        assert!(text.contains("skip_benchmark_gate = false"), "{text}");
        let again: ZkMinerConfig = toml::from_str(&text).unwrap();
        assert!(!again.prover.skip_benchmark_gate);
    }

    /// `[artifacts]`: off unless `rpc_url` is set, defaults filled in, unknown keys refused, and
    /// not written back when empty.
    #[test]
    fn artifacts_parse_with_defaults_and_refuse_unknown_keys() {
        let c = ZkMinerConfig::default();
        assert_eq!(c.artifacts.rpc_url, None);
        assert_eq!(c.artifacts.requests_per_sec(), 2);
        assert_eq!(c.artifacts.elf_bytes(), 16 << 20);
        assert!(!toml::to_string(&c).unwrap().contains("artifacts"));
        let c = parse(
            "[artifacts]\nrpc_url = \"https://artifacts.example/rpc\"\nmax_requests_per_sec = 5\n\
             max_elf_bytes = 1000\n",
        )
        .unwrap();
        assert_eq!(
            c.artifacts.rpc_url.as_deref(),
            Some("https://artifacts.example/rpc")
        );
        assert_eq!(c.artifacts.requests_per_sec(), 5);
        assert_eq!(c.artifacts.elf_bytes(), 1000);
        c.validate_network().unwrap();
        assert!(toml::to_string(&c).unwrap().contains("[artifacts]"));
        assert!(parse("[artifacts]\nrpc_urll = \"https://a.example\"\n").is_err());
    }

    /// An `[artifacts] rpc_url` on the chain RPC's host is refused, except in developer mode for a
    /// local test node; a malformed URL, a zero rate and an ELF cap out of range are refused, and
    /// no error repeats the URL (it may carry a key).
    #[test]
    fn artifacts_are_validated() {
        let with = |url: &str| {
            let mut c = ZkMinerConfig::default();
            c.chain.rpc_url = "https://rpc.hemi.network/v1/chainkey".into();
            c.artifacts.rpc_url = Some(url.into());
            c
        };
        let err = |c: &ZkMinerConfig| c.validate_network().unwrap_err().to_string();
        let e = err(&with("https://RPC.hemi.network./artifacts/s3cr3t"));
        assert!(e.contains("another host"), "{e}");
        assert!(!e.contains("s3cr3t"), "{e}");
        with("https://artifacts.example/v1/key")
            .validate_network()
            .unwrap();
        for bad in ["ftp://a.example/", "not a url s3cr3t", "unix:/run/s3cr3t"] {
            let e = err(&with(bad));
            assert!(e.contains("[artifacts] rpc_url"), "{bad}: {e}");
            assert!(!e.contains("s3cr3t"), "{bad}: {e}");
        }
        // One local node serves both in developer mode, on a test chain.
        let mut c = with("http://127.0.0.1:8545");
        c.chain.rpc_url = "http://127.0.0.1:8545".into();
        c.chain.chain_id = 31337;
        assert!(err(&c).contains("another host"));
        c.dev.private_network = true;
        c.dev.chain_id = Some(31337);
        c.validate_network().unwrap();

        let mut c = ZkMinerConfig::default();
        c.artifacts.max_requests_per_sec = Some(0);
        assert!(err(&c).contains("max_requests_per_sec"));
        for n in [0, MAX_HEMI_CODE_ARTIFACT_BYTES + 1] {
            let mut c = ZkMinerConfig::default();
            c.artifacts.max_elf_bytes = Some(n);
            assert!(err(&c).contains("max_elf_bytes"), "{n}");
        }
        let mut c = ZkMinerConfig::default();
        c.artifacts.max_elf_bytes = Some(MAX_HEMI_CODE_ARTIFACT_BYTES);
        c.validate_network().unwrap();
        assert_eq!(MAX_HEMI_CODE_ARTIFACT_BYTES, 30_079_800);
    }

    /// The Keccak STARK pricing knobs: their defaults unless set, never written when unset, and held
    /// to their ranges.
    #[test]
    fn pq_knobs_default_and_are_held_to_their_ranges() {
        let c = parse("[prover]\n").unwrap();
        assert_eq!(c.prover.pq.gas_headroom(), 3.0);
        assert_eq!(c.prover.pq.l1_fee_headroom(), 3.0);
        assert_eq!(c.prover.pq.claim_hold_bytes(), 1_500_000);
        assert_eq!(c.prover.pq.fulfil_da_cap_bytes(), 7_113);
        let written = toml::to_string(&ZkMinerConfig::default()).unwrap();
        assert!(!written.contains("pq_"), "{written}");
        let c = parse("[prover]\npq_gas_headroom = 1.25\npq_claim_hold_bytes = 9500000\n").unwrap();
        assert_eq!(c.prover.pq.gas_headroom(), 1.25);
        assert_eq!(c.prover.pq.claim_hold_bytes(), 9_500_000);
        let refused = |f: &dyn Fn(&mut ZkMinerConfig), what: &str| {
            let mut c = ZkMinerConfig::default();
            f(&mut c);
            c.validate_for_chain()
                .err()
                .is_some_and(|e| e.to_string().contains(what))
        };
        for h in [0.5, f64::NAN, 101.0] {
            assert!(refused(
                &|c| c.prover.pq.pq_gas_headroom = Some(h),
                "pq_gas_headroom"
            ));
            assert!(refused(
                &|c| c.prover.pq.pq_l1_fee_headroom = Some(h),
                "pq_l1_fee_headroom"
            ));
        }
        assert!(refused(
            &|c| c.prover.pq.pq_claim_hold_bytes = Some(0),
            "pq_claim_hold_bytes"
        ));
        for b in [99, 8_501] {
            assert!(refused(
                &|c| c.prover.pq.pq_fulfil_da_cap_bytes = Some(b),
                "pq_fulfil_da_cap_bytes"
            ));
        }
        assert!(!refused(
            &|c| c.prover.pq.pq_gas_headroom = Some(1.0),
            "pq_"
        ));
    }

    /// The share of the stake a day's release penalties may come to: 5% unless set, and only
    /// from 0 up to 1; the payout term and the weekly budget likewise.
    #[test]
    fn daily_penalty_budget_fraction_defaults_to_a_twentieth_and_is_held_to_its_range() {
        let default = |c: ZkMinerConfig| c.prover.daily_penalty_budget_fraction;
        assert_eq!(default(ZkMinerConfig::default()), 0.05);
        assert_eq!(default(parse("[prover]\n").unwrap()), 0.05);
        let p = parse("[prover]\n").unwrap().prover;
        assert_eq!(
            (
                p.daily_penalty_budget_revenue_share,
                p.daily_penalty_budget_cap_fraction,
                p.weekly_penalty_budget_fraction,
                p.weekly_penalty_budget_cap_fraction
            ),
            (0.25, 0.15, 0.1, 0.3)
        );
        let mut c = ZkMinerConfig::default();
        c.prover.weekly_penalty_budget_fraction = 1.5;
        assert!(c
            .validate_for_chain()
            .err()
            .is_some_and(|e| e.to_string().contains("weekly_penalty_budget_fraction")));
        assert_eq!(
            ZkMinerConfig::default()
                .prover
                .penalty_budget_days_before_stop,
            3
        );
        let c = parse("[prover]\ndaily_penalty_budget_fraction = 0.05\n").unwrap();
        assert_eq!(c.prover.daily_penalty_budget_fraction, 0.05);
        let refused = |f: f64| {
            let mut c = ZkMinerConfig::default();
            c.prover.daily_penalty_budget_fraction = f;
            c.validate_for_chain()
                .err()
                .is_some_and(|e| e.to_string().contains("daily_penalty_budget_fraction"))
        };
        for f in [-0.1, 1.01, f64::NAN, f64::INFINITY] {
            assert!(refused(f), "{f}");
        }
        for f in [0.0, 0.1, 1.0] {
            assert!(!refused(f), "{f}");
        }
    }

    /// The share of the stake every held lock may come to together: half unless set, and only from
    /// more than 0 up to 1.
    #[test]
    fn max_locked_stake_fraction_defaults_to_half_and_is_held_to_its_range() {
        let default = |c: ZkMinerConfig| c.prover.max_locked_stake_fraction;
        assert_eq!(default(ZkMinerConfig::default()), 0.5);
        assert_eq!(default(parse("[prover]\n").unwrap()), 0.5);
        let c = parse("[prover]\nmax_locked_stake_fraction = 0.3\n").unwrap();
        assert_eq!(c.prover.max_locked_stake_fraction, 0.3);
        let refused = |f: f64| {
            let mut c = ZkMinerConfig::default();
            c.prover.max_locked_stake_fraction = f;
            c.validate_for_chain()
                .err()
                .is_some_and(|e| e.to_string().contains("max_locked_stake_fraction"))
        };
        for f in [0.0, -0.5, 1.01, f64::NAN, f64::INFINITY] {
            assert!(refused(f), "{f}");
        }
        for f in [0.01, 0.5, 1.0] {
            assert!(!refused(f), "{f}");
        }
    }

    /// The deadline safety margin is from 1 (no margin) to 100: under 1 it would claim jobs that
    /// cannot finish, and a NaN, negative or huge one would panic the evaluator.
    #[test]
    fn deadline_safety_margin_is_held_to_its_range() {
        let refused = |m: f64| {
            let mut c = ZkMinerConfig::default();
            c.prover.deadline_safety_margin = m;
            c.validate_for_chain()
                .err()
                .is_some_and(|e| e.to_string().contains("deadline_safety_margin"))
        };
        for m in [0.0, 0.9, -1.0, 101.0, 1e300, f64::NAN, f64::INFINITY] {
            assert!(refused(m), "{m}");
        }
        for m in [1.0, 1.5, 5.0, 100.0] {
            assert!(!refused(m), "{m}");
        }
        let mut c = ZkMinerConfig::default();
        c.contracts.hemi_prove = "0x00000000000000000000000000000000000000CC".into();
        c.contracts.hemi_token = "0x00000000000000000000000000000000000000AA".into();
        assert!(c.validate_for_chain().is_ok());
        c.prover.token_price_usd = f64::NAN;
        let err = c.validate_for_chain().unwrap_err().to_string();
        assert!(err.contains("token_price_usd"), "{err}");
    }

    /// TOML reads `nan`, `inf` and negative numbers as floats. A cost or a threshold that is not
    /// a number makes every profit comparison false (which claimed every job), so each of the
    /// four is refused unless finite, and a cost unless zero or more.
    #[test]
    fn cost_settings_must_be_finite_and_costs_not_negative() {
        let with = |key: &str, value: &str| {
            let mut c = ZkMinerConfig::default();
            c.contracts.hemi_prove = "0x00000000000000000000000000000000000000CC".into();
            c.contracts.hemi_token = "0x00000000000000000000000000000000000000AA".into();
            c.prover = parse(&format!("[prover]\n{key} = {value}\n"))
                .unwrap()
                .prover;
            c.validate_for_chain()
        };
        let costs = ["electricity_cost_kwh", "system_power_watts", "gas_cost_usd"];
        for key in costs.into_iter().chain(["min_profit_threshold"]) {
            for value in ["nan", "-nan", "inf", "-inf"] {
                let err = with(key, value)
                    .expect_err(&format!("{key} = {value}"))
                    .to_string();
                assert!(
                    err.contains(&format!("prover.{key}")) && err.contains("finite number"),
                    "{key} = {value}: {err}"
                );
            }
            for value in ["0.0", "0", "12.5"] {
                assert!(with(key, value).is_ok(), "{key} = {value}");
            }
        }
        for key in costs {
            let err = with(key, "-0.01").expect_err(key).to_string();
            assert!(
                err.contains(&format!("prover.{key}")) && err.contains("negative"),
                "{err}"
            );
        }
        // A negative threshold is a choice (claim whatever covers its on-chain cost).
        assert!(with("min_profit_threshold", "-5.0").is_ok());
    }

    #[test]
    fn dev_mode_is_off_by_default_and_unwritten() {
        let c = ZkMinerConfig::default();
        assert!(!c.dev.private_network);
        assert_eq!(c.net_mode(), zkminer_netguard::NetMode::Public);
        assert_eq!(c.dev_mode_banner(), None);
        let text = toml::to_string_pretty(&c).unwrap();
        assert!(
            !text.contains("[dev]") && !text.contains("[egress]"),
            "{text}"
        );
        let c = parse("[chain]\nchain_id = 743111\n").unwrap();
        assert_eq!(c.net_mode(), zkminer_netguard::NetMode::Public);
    }

    #[test]
    fn dev_mode_is_refused_on_mainnet() {
        for text in [
            // Explicitly mainnet, and by default (43111 is the default chain id).
            "[chain]\nchain_id = 43111\n[dev]\nprivate_network = true\n",
            "[dev]\nprivate_network = true\n",
        ] {
            let c = parse(text).unwrap();
            let err = c.validate_for_chain().expect_err(text).to_string();
            assert!(
                err.contains("private_network") && err.contains("43111"),
                "{err}"
            );
            // And even where validation is skipped, the mode stays public on mainnet.
            assert_eq!(c.net_mode(), zkminer_netguard::NetMode::Public, "{text}");
            assert_eq!(c.dev_mode_banner(), None);
        }
        assert!(is_production_chain(43111) && !is_production_chain(743111));
    }

    #[test]
    fn dev_mode_on_a_test_network_is_announced() {
        let c =
            parse("[chain]\nchain_id = 743111\n[dev]\nprivate_network = true\nchain_id = 743111\n")
                .unwrap();
        assert!(c.validate_network().is_ok());
        assert_eq!(c.net_mode(), zkminer_netguard::NetMode::DevPrivate);
        let banner = c.dev_mode_banner().expect("a banner");
        assert_eq!(banner, DEV_MODE_BANNER);
        assert!(banner.starts_with("DEV MODE: private network access enabled"));
        assert!(banner.contains("never run on a public market"));
        // It round-trips through the file, which is how the localnet test turns it on.
        let text = toml::to_string_pretty(&c).unwrap();
        assert!(
            text.contains("[dev]\nprivate_network = true\nchain_id = 743111"),
            "{text}"
        );
        assert_eq!(
            parse(&text).unwrap().net_mode(),
            zkminer_netguard::NetMode::DevPrivate
        );
    }

    /// Developer mode names the test network it is for: without `[dev] chain_id`, or with one
    /// that is not the config's chain, the config is refused and the mode stays public (a
    /// production deployment under a chain id zkminer does not know as one included).
    #[test]
    fn dev_mode_needs_the_chain_id_it_is_meant_for() {
        for (text, why) in [
            (
                "[chain]\nchain_id = 743111\n[dev]\nprivate_network = true\n",
                "chain_id = 743111",
            ),
            (
                "[chain]\nchain_id = 743111\n[dev]\nprivate_network = true\nchain_id = 31337\n",
                "does not match",
            ),
            (
                "[chain]\nchain_id = 999\n[dev]\nprivate_network = true\nchain_id = 743111\n",
                "does not match",
            ),
        ] {
            let c = parse(text).unwrap();
            let err = c.validate_network().expect_err(text).to_string();
            assert!(err.contains(why), "{text}: {err}");
            assert_eq!(c.net_mode(), zkminer_netguard::NetMode::Public, "{text}");
            assert_eq!(c.dev_mode_banner(), None, "{text}");
        }
        // Mainnet stays refused even when the ids agree.
        let c =
            parse("[chain]\nchain_id = 43111\n[dev]\nprivate_network = true\nchain_id = 43111\n")
                .unwrap();
        assert!(c
            .validate_network()
            .unwrap_err()
            .to_string()
            .contains("43111"));
        assert_eq!(c.net_mode(), zkminer_netguard::NetMode::Public);
        // A chain id alone changes nothing.
        let c = parse("[chain]\nchain_id = 31337\n[dev]\nchain_id = 31337\n").unwrap();
        assert!(c.validate_network().is_ok());
        assert_eq!(c.net_mode(), zkminer_netguard::NetMode::Public);
        let c =
            parse("[chain]\nchain_id = 31337\n[dev]\nprivate_network = true\nchain_id = 31337\n")
                .unwrap();
        assert!(c.validate_network().is_ok());
        assert_eq!(c.net_mode(), zkminer_netguard::NetMode::DevPrivate);
    }

    #[test]
    fn a_fixed_da_backlog_is_a_test_network_setting() {
        let c = parse("[chain]\nchain_id = 743111\nrpc_url = \"http://127.0.0.1:8545\"\n[dev]\nda_backlog_bytes = 0\n").unwrap();
        assert!(c.validate_network().is_ok());
        assert_eq!(c.dev_da_backlog_bytes(), Some(0));
        // Alone, it does not turn on private-network access.
        assert_eq!(c.net_mode(), zkminer_netguard::NetMode::Public);
        let text = toml::to_string_pretty(&c).unwrap();
        assert!(text.contains("da_backlog_bytes = 0"), "{text}");
        for mainnet in [
            "[dev]\nda_backlog_bytes = 5\n",
            "[chain]\nchain_id = 43111\n[dev]\nda_backlog_bytes = 5\n",
        ] {
            let c = parse(mainnet).unwrap();
            let err = c.validate_for_chain().expect_err(mainnet).to_string();
            assert!(err.contains("da_backlog_bytes"), "{err}");
            assert_eq!(c.dev_da_backlog_bytes(), None, "never honoured on mainnet");
        }
        // Unset by default, and not written.
        let c = parse("[chain]\nchain_id = 743111\n").unwrap();
        assert_eq!(c.dev_da_backlog_bytes(), None);
        assert!(!toml::to_string_pretty(&c).unwrap().contains("[dev]"));
    }

    #[test]
    fn a_fixed_da_backlog_reaches_a_deployments_chain_only_on_loopback() {
        // The real testnet (the default URL, or any public one): refused, and never honoured.
        for url in [
            "",
            "rpc_url = \"https://testnet.rpc.hemi.network/rpc\"\n",
            "rpc_url = \"http://10.0.0.5:8545\"\n",
        ] {
            let text = format!("[chain]\nchain_id = 743111\n{url}[dev]\nda_backlog_bytes = 0\n");
            let c = parse(&text).unwrap();
            let err = c.validate_network().expect_err(&text).to_string();
            assert!(err.contains("loopback"), "{err}");
            assert_eq!(c.dev_da_backlog_bytes(), None, "{text}");
        }
        // A local fork of it: honoured.
        let c = parse("[chain]\nchain_id = 743111\nrpc_url = \"http://[::1]:8545\"\n[dev]\nda_backlog_bytes = 7\n").unwrap();
        assert!(c.validate_network().is_ok());
        assert_eq!(c.dev_da_backlog_bytes(), Some(7));
        // ... but not for reads through another RPC.
        assert_eq!(
            c.dev_da_backlog_bytes_for("https://testnet.rpc.hemi.network/rpc"),
            None
        );
        assert_eq!(c.dev_da_backlog_bytes_for("http://127.0.0.1:9545"), Some(7));
        // A chain with no deployment: honoured whatever the RPC.
        let c = parse("[chain]\nchain_id = 31337\nrpc_url = \"https://rpc.example.com\"\n[dev]\nda_backlog_bytes = 3\n").unwrap();
        assert!(c.validate_network().is_ok());
        assert_eq!(c.dev_da_backlog_bytes(), Some(3));
        assert_eq!(
            c.dev_da_backlog_bytes_for("https://rpc.example.com"),
            Some(3)
        );
        // Mainnet: never, loopback or not.
        let c = parse("[chain]\nchain_id = 43111\nrpc_url = \"http://127.0.0.1:8545\"\n[dev]\nda_backlog_bytes = 3\n").unwrap();
        assert!(c.validate_network().is_err());
        assert_eq!(c.dev_da_backlog_bytes(), None);
    }

    #[test]
    fn loopback_rpcs_are_loopback_addresses_as_written() {
        for url in [
            "http://127.0.0.1:8545",
            "http://127.9.9.9",
            "https://[::1]:8545/rpc",
            "http://[::ffff:127.0.0.1]:8545",
            "http://localhost:8545",
            "http://LOCALHOST.:8545",
        ] {
            assert!(rpc_on_loopback(url), "{url}");
        }
        for url in [
            "http://10.0.0.1:8545",
            "http://127.0.0.1.nip.io:8545",
            "http://localhost.example.com",
            "http://[64:ff9b::7f00:1]:8545",
            "http://0.0.0.0:8545",
            "https://testnet.rpc.hemi.network/rpc",
            "not a url",
            "",
        ] {
            assert!(!rpc_on_loopback(url), "{url}");
        }
    }

    /// The name `localhost` is recognised as the URL parser leaves it (the RPC clients pin that
    /// exact host to 127.0.0.1); loopback literals and other names are not it.
    #[test]
    fn localhost_is_recognised_by_name_only() {
        assert_eq!(
            rpc_localhost_name("http://localhost:8545").as_deref(),
            Some("localhost")
        );
        assert_eq!(
            rpc_localhost_name("http://LocalHost.:8545/rpc").as_deref(),
            Some("localhost.")
        );
        for url in [
            "http://127.0.0.1:8545",
            "http://[::1]:8545",
            "http://localhost.example.com",
            "http://foo.localhost:8545",
            "not a url",
        ] {
            assert_eq!(rpc_localhost_name(url), None, "{url}");
        }
    }

    /// `prover.strategy` was parsed and shown but never read; it is gone, and a config that still
    /// sets it loads.
    #[test]
    fn a_config_that_still_sets_the_old_strategy_loads() {
        assert!(parse("[prover]\nstrategy = \"aggressive\"\n").is_ok());
    }

    #[test]
    fn unknown_keys_in_dev_and_egress_are_refused() {
        for text in [
            "[dev]\nprivate_netwrok = true\n",
            "[dev]\nprivate_network = true\nallow_everything = true\n",
            "[dev]\nprivate_network = \"true\"\n",
            "[egress]\ndeny_cidr = [\"10.0.0.0/8\"]\n",
        ] {
            assert!(parse(text).is_err(), "{text}");
        }
    }

    #[test]
    fn egress_deny_cidrs_parse_strictly() {
        let c = parse(
            "[chain]\nchain_id = 743111\n[egress]\ndeny_cidrs = [\"203.0.113.7/32\", \"2001:db8::/32\", \"198.51.100.4\"]\n",
        )
        .unwrap();
        let deny = c.egress_deny().unwrap();
        assert_eq!(
            deny.iter().map(|p| p.to_string()).collect::<Vec<_>>(),
            ["203.0.113.7/32", "2001:db8::/32", "198.51.100.4/32"]
        );
        assert!(c.validate_network().is_ok());
        for bad in ["10.0.0.1/8", "not-an-ip", "10.0.0.0/33", ""] {
            let c = parse(&format!(
                "[chain]\nchain_id = 743111\n[egress]\ndeny_cidrs = [\"{bad}\"]\n"
            ))
            .unwrap();
            let err = c.validate_network().expect_err(bad).to_string();
            assert!(err.contains("egress.deny_cidrs"), "{err}");
        }
    }

    /// Review r1 (fetch F1b/F1c): `[egress] ipv6_site_prefix_len` (16..=64, default 32) and
    /// `discover_public_addresses` (default true) reach netguard's facts options, and are not
    /// written while they hold their defaults.
    #[test]
    fn egress_site_prefix_and_discovery_options() {
        let c = parse("[chain]\nchain_id = 743111\n").unwrap();
        assert_eq!(
            c.egress_facts_options().unwrap(),
            zkminer_netguard::FactsOptions::default()
        );
        assert_eq!(c.egress.ipv6_site_prefix_len, 32);
        assert_eq!(c.egress.ipv4_site_prefix_len, 16);
        assert_eq!(c.egress.near_hop_limit, 2);
        assert!(c.egress.discover_public_addresses);
        assert_eq!(c.egress.internal_ranges, None);
        let c = parse(
            "[chain]\nchain_id = 743111\n[egress]\nipv6_site_prefix_len = 56\ndiscover_public_addresses = false\n",
        )
        .unwrap();
        let o = c.egress_facts_options().unwrap();
        assert_eq!(o.ipv6_site_prefix_len, 56);
        assert!(!o.discover_public_addresses);
        assert!(c.validate_network().is_ok());
        let text = toml::to_string_pretty(&c).unwrap();
        assert!(text.contains("ipv6_site_prefix_len = 56"), "{text}");
        assert!(text.contains("discover_public_addresses = false"), "{text}");
        assert_eq!(parse(&text).unwrap().egress, c.egress);
        for (len, ok) in [
            (15, false),
            (16, true),
            (32, true),
            (48, true),
            (56, true),
            (64, true),
            (65, false),
            (0, false),
        ] {
            let c = parse(&format!(
                "[chain]\nchain_id = 743111\n[egress]\nipv6_site_prefix_len = {len}\n"
            ))
            .unwrap();
            assert_eq!(c.validate_network().is_ok(), ok, "{len}");
            if !ok {
                let err = c.validate_network().unwrap_err().to_string();
                assert!(err.contains("ipv6_site_prefix_len"), "{err}");
            }
        }
        assert!(parse("[egress]\nipv6_site_prefix_len = 300\n").is_err());
    }

    /// The `[egress]` keys the guard's host checks run with: the IPv4 site, the stated public
    /// addresses, the internal ranges (refused like deny CIDRs; absent and empty differ), the
    /// near-hop limit and the DNS-over-HTTPS resolvers, each parsed strictly and round-tripped.
    #[test]
    fn egress_host_keys_parse_strictly() {
        let c = parse(
            "[chain]\nchain_id = 743111\n[egress]\nipv4_site_prefix_len = 12\n\
             public_addresses = [\"81.2.69.160\", \"2a02:8070::5\"]\n\
             internal_ranges = [\"128.112.0.0/16\", \"2620:c4::/32\"]\nnear_hop_limit = 3\n\
             doh_resolvers = [\"https://9.9.9.9/dns-query\", \"https://[2620:fe::fe]\"]\n",
        )
        .unwrap();
        assert!(c.validate_network().is_ok());
        let o = c.egress_facts_options().unwrap();
        assert_eq!(o.ipv4_site_prefix_len, 12);
        assert_eq!(
            o.public_addresses,
            vec![
                "81.2.69.160".parse::<std::net::IpAddr>().unwrap(),
                "2a02:8070::5".parse().unwrap()
            ]
        );
        assert_eq!(
            o.internal_ranges,
            Some(vec![
                "128.112.0.0/16".parse().unwrap(),
                "2620:c4::/32".parse().unwrap()
            ])
        );
        assert_eq!(o.near_hop_limit, 3);
        assert_eq!(o.doh_resolvers.len(), 2);
        assert_eq!(
            o.doh_resolvers[1].addr,
            "[2620:fe::fe]:443".parse().unwrap()
        );
        // Internal ranges are refused like deny CIDRs.
        let deny = c.egress_deny().unwrap();
        assert!(deny.contains(&"128.112.0.0/16".parse().unwrap()));
        let text = toml::to_string_pretty(&c).unwrap();
        assert_eq!(parse(&text).unwrap().egress, c.egress);
        // `internal_ranges = []` is a statement; its absence is none.
        let empty = parse("[chain]\nchain_id = 743111\n[egress]\ninternal_ranges = []\n").unwrap();
        assert_eq!(
            empty.egress_facts_options().unwrap().internal_ranges,
            Some(vec![])
        );
        let text = toml::to_string_pretty(&empty).unwrap();
        assert!(text.contains("internal_ranges = []"), "{text}");
        for bad in [
            "ipv4_site_prefix_len = 7\n",
            "ipv4_site_prefix_len = 33\n",
            "near_hop_limit = 1\n",
            "near_hop_limit = 17\n",
            "public_addresses = [\"192.168.1.1\"]\n",
            "public_addresses = [\"81.2.69.0/24\"]\n",
            "internal_ranges = [\"10.0.0.1/8\"]\n",
            "doh_resolvers = [\"https://dns.google/dns-query\"]\n",
            "doh_resolvers = [\"https://192.168.1.1/dns-query\"]\n",
            "doh_resolvers = [\"http://9.9.9.9/dns-query\"]\n",
        ] {
            let c = parse(&format!("[chain]\nchain_id = 743111\n[egress]\n{bad}")).unwrap();
            assert!(c.validate_network().is_err(), "{bad}");
        }
    }

    /// Review r2 R2-NG-4: `[egress] nat64_prefixes` parses strictly (RFC 6052 lengths, host bits
    /// zero), round-trips, and is not written while empty.
    #[test]
    fn egress_nat64_prefixes() {
        let c = parse("[chain]\nchain_id = 743111\n").unwrap();
        assert!(c.egress_nat64_prefixes().unwrap().is_empty());
        assert!(!toml::to_string_pretty(&c)
            .unwrap()
            .contains("nat64_prefixes"));
        let c = parse(
            "[chain]\nchain_id = 743111\n[egress]\nnat64_prefixes = [\"2001:db8:64::/96\", \"2001:db8:122:344::/64\"]\n",
        )
        .unwrap();
        assert_eq!(
            c.egress_nat64_prefixes().unwrap(),
            vec![
                "2001:db8:64::/96".parse().unwrap(),
                "2001:db8:122:344::/64".parse().unwrap()
            ]
        );
        assert!(c.validate_network().is_ok());
        let text = toml::to_string_pretty(&c).unwrap();
        assert_eq!(parse(&text).unwrap().egress, c.egress);
        for bad in [
            "10.0.0.0/8",
            "2001:db8::/33",
            "2001:db8::1/96",
            "2001:db8::/128",
            "nope",
        ] {
            let c = parse(&format!(
                "[chain]\nchain_id = 743111\n[egress]\nnat64_prefixes = [\"{bad}\"]\n"
            ))
            .unwrap();
            let err = c.validate_network().expect_err(bad).to_string();
            assert!(err.contains("egress.nat64_prefixes"), "{bad}: {err}");
            assert!(c.egress_facts_options().is_err(), "{bad}");
        }
    }

    /// `refuse_nonactive_programs`: off unless set, not written while off, read back when on.
    #[test]
    fn refuse_nonactive_programs_defaults_off_and_is_written_only_when_on() {
        let c = ZkMinerConfig::default();
        assert!(!c.prover.refuse_nonactive_programs);
        let text = toml::to_string_pretty(&c).unwrap();
        assert!(!text.contains("refuse_nonactive_programs"), "{text}");
        let c = parse("[prover]\nrefuse_nonactive_programs = true\n").unwrap();
        assert!(c.prover.refuse_nonactive_programs);
        assert!(c.key_issues().is_empty());
        let text = toml::to_string_pretty(&c).unwrap();
        assert!(text.contains("refuse_nonactive_programs = true"), "{text}");
    }

    /// `[chain] assigned_job_callers`: empty unless set, not written while empty, read back as
    /// addresses, and anything that is not a list of addresses is refused.
    #[test]
    fn assigned_job_callers_default_to_none_and_are_written_only_when_set() {
        let c = ZkMinerConfig::default();
        assert!(c.chain.assigned_job_callers.is_empty());
        let text = toml::to_string_pretty(&c).unwrap();
        assert!(!text.contains("assigned_job_callers"), "{text}");
        let a = "0x00000000000000000000000000000000000000a1";
        let c = parse(&format!(
            "[chain]\nclaim_predicate_jobs = false\nassigned_job_callers = [\"{a}\"]\n"
        ))
        .unwrap();
        assert_eq!(
            c.chain.assigned_job_callers,
            vec![a.parse::<alloy_primitives::Address>().unwrap()]
        );
        assert!(c.key_issues().is_empty());
        let text = toml::to_string_pretty(&c).unwrap();
        assert!(text.contains("assigned_job_callers"), "{text}");
        assert!(parse("[chain]\nassigned_job_callers = [\"not an address\"]\n").is_err());
        assert!(parse(&format!("[chain]\nassigned_job_callers = \"{a}\"\n")).is_err());
        // A re-run of `init` keeps the list.
        let mut fresh = ZkMinerConfig::default();
        fresh.carry_tuning_from(&c);
        assert_eq!(
            fresh.chain.assigned_job_callers,
            c.chain.assigned_job_callers
        );
    }

    /// `fulfill_gas_limit` is a floor, so only a value no block can hold is refused: one zero too
    /// many made every fulfil unsendable after its claim.
    #[test]
    fn a_fulfil_gas_limit_above_the_block_gas_limit_is_refused() {
        for g in [30_000_001_u64, 100_000_000, u64::MAX] {
            let mut c = ZkMinerConfig::default();
            c.chain.fulfill_gas_limit = Some(g);
            let err = c
                .validate_for_chain()
                .expect_err("above the block gas limit")
                .to_string();
            assert!(err.contains("chain.fulfill_gas_limit"), "{g}: {err}");
            assert!(err.contains("omit it"), "{err}");
        }
        for g in [
            None,
            Some(0),
            Some(5_000_000),
            Some(10_000_000),
            Some(30_000_000),
        ] {
            let mut c = ZkMinerConfig::default();
            c.chain.fulfill_gas_limit = g;
            if let Err(e) = c.validate_for_chain() {
                assert!(
                    !e.to_string().contains("fulfill_gas_limit"),
                    "refused a valid {g:?}: {e}"
                );
            }
        }
    }

    /// The guard must not reject a genuine value — it is easy to write one that rejects all.
    #[test]
    fn a_normal_gas_price_passes_the_wei_guard() {
        for g in [1.0_f64, 1.5, 0.001] {
            let mut c = ZkMinerConfig::default();
            c.chain.gas_price_gwei = Some(g);
            if let Err(e) = c.validate_for_chain() {
                assert!(
                    !e.to_string().contains("at least 1 wei"),
                    "rejected a valid {g} gwei: {e}"
                );
            }
        }
    }

    /// A config `zkminer init` wrote with the old 600 s default gets the new one; any other value,
    /// including one the operator chose, stands.
    #[test]
    fn the_old_proving_timeout_default_is_upgraded() {
        let mut p = ProverConfig::default();
        assert_eq!(p.proving_timeout_secs(), 3600);
        p.proving_timeout_secs = 600;
        assert_eq!(p.proving_timeout_secs(), 3600);
        p.proving_timeout_secs = 900;
        assert_eq!(p.proving_timeout_secs(), 900);
    }

    /// An empty `[contracts]` on a chain with a built-in deployment is filled from it at load and
    /// not written back; one with any address set is left as written (the deployment check then
    /// refuses what differs); a chain without one is never filled.
    #[test]
    fn an_empty_contracts_table_is_filled_from_the_builtin_deployment() {
        let d = &HEMI_TESTNET_743111_CONTRACTS;
        let dir = TempDir::new("fill");
        for text in [
            "[chain]\nchain_id = 743111\n",
            "[chain]\nchain_id = 743111\n[contracts]\nhemi_prove = \"\"\n",
        ] {
            let c = ZkMinerConfig::load_for(Some(&dir.write(text)), ConfigUse::Chain).unwrap();
            assert!(c.contracts.from_builtin, "{text}");
            assert_eq!(c.contracts.hemi_prove, d.router.to_string());
            assert_eq!(c.contracts.hemi_prove_staking, d.staking.to_string());
            assert_eq!(c.contracts.hemi_prove_registry, d.registry.to_string());
            assert_eq!(c.contracts.hemi_token, d.token.to_string());
            assert_eq!(c.contracts.program_registry, d.program_registry.to_string());
            c.validate_for_chain().unwrap();
            let written = toml::to_string_pretty(&c).unwrap();
            assert!(!written.contains("[contracts]"), "{written}");
            assert!(!written.contains(&d.router.to_string()), "{written}");
        }
        // Any address set: as written, even a wrong one (`verify_deployment` refuses it).
        let partial = "[chain]\nchain_id = 743111\n[contracts]\nhemi_prove = \"0x0000000000000000000000000000000000000001\"\n";
        let c = ZkMinerConfig::load_for(Some(&dir.write(partial)), ConfigUse::Chain).unwrap();
        assert!(!c.contracts.from_builtin);
        assert_eq!(
            c.contracts.hemi_prove,
            "0x0000000000000000000000000000000000000001"
        );
        assert!(c.contracts.hemi_token.is_empty());
        assert!(toml::to_string_pretty(&c).unwrap().contains("[contracts]"));
        // No built-in deployment (mainnet today): nothing filled, the table stays to be filled in.
        let c = ZkMinerConfig::load_for(
            Some(&dir.write("[chain]\nchain_id = 43111\n")),
            ConfigUse::Chain,
        )
        .unwrap();
        assert!(!c.contracts.from_builtin && c.contracts.is_unset());
        assert!(c.validate_for_chain().is_err());
    }

    /// A testnet config with the given changes, as `init` builds one (the contracts filled).
    fn testnet(edit: impl FnOnce(&mut ZkMinerConfig)) -> ZkMinerConfig {
        let mut c = ZkMinerConfig::default();
        c.chain.rpc_url = "https://testnet.rpc.hemi.network/rpc".into();
        c.chain.chain_id = 743111;
        c.fill_builtin_contracts();
        edit(&mut c);
        c
    }

    /// `init`'s template holds the network, the key settings and only what differs from the
    /// defaults, and reads back as the same config: on testnet (no [contracts]), on mainnet (an
    /// empty [contracts] to fill in), and with tuning in [chain], [prover] and its sub-tables.
    #[test]
    fn template_round_trips() {
        let dir = TempDir::new("template");
        let mainnet = {
            let mut c = ZkMinerConfig::default();
            c.wallet.key_source = "file".into();
            c.wallet.key_file_path = Some("/home/m/.zkminer/key".into());
            c
        };
        let tuned = testnet(|c| {
            c.chain.fee_ceiling_gwei = Some(6.5);
            c.chain.max_requests_per_sec = Some(2);
            c.prover.max_concurrent_proofs = 3;
            c.prover.min_profit_threshold = 2.5;
            c.prover.skip_benchmark_gate = false;
            c.prover.status_line_secs = 0;
            c.prover.risc0_job_po2.insert("gpu1".into(), 19);
            c.prover
                .worker_binaries
                .insert("risc0".into(), "/opt/zk/zkminer-prove-risc0-cuda".into());
            c.prover.pq.pq_uploader_keys = Some(4);
        });
        for (what, c) in [
            ("testnet", testnet(|_| {})),
            ("mainnet", mainnet),
            ("tuned", tuned),
        ] {
            let text = c.to_template().unwrap();
            let back = ZkMinerConfig::load_for(Some(&dir.write(&text)), ConfigUse::Chain)
                .unwrap_or_else(|e| panic!("{what}: {e:#}\n{text}"));
            assert_eq!(
                toml::Value::try_from(&back).unwrap(),
                toml::Value::try_from(&c).unwrap(),
                "{what}:\n{text}"
            );
            assert_eq!(
                back.contracts.from_builtin, c.contracts.from_builtin,
                "{what}"
            );
            assert!(
                back.key_issues().is_empty(),
                "{what}: {:?}",
                back.key_issues()
            );
            assert!(text.starts_with("# zkminer config"), "{what}:\n{text}");
            for key in ["[chain]", "rpc_url", "chain_id", "[wallet]", "key_source"] {
                assert!(text.contains(key), "{what}: no {key}:\n{text}");
            }
            // Defaults are not frozen into the file.
            for default in [
                "deadline_safety_margin",
                "electricity_cost_kwh",
                "token_price_usd",
            ] {
                assert!(!text.contains(default), "{what}: {default}:\n{text}");
            }
        }
        let t = testnet(|_| {}).to_template().unwrap();
        assert!(
            !t.contains("\n[contracts]") && !t.contains("scan_from_block"),
            "{t}"
        );
        assert!(!t.contains("[prover]"), "{t}");
        let m = ZkMinerConfig::default().to_template().unwrap();
        assert!(
            m.contains("[contracts]") && m.contains("hemi_prove = \"\""),
            "{m}"
        );
        assert!(m.contains("fill in every address"), "{m}");
    }

    /// `init --force` keeps the tuning of the file it rewrites, not its network: [prover], the
    /// [chain] tuning keys, the RPC only on the same chain, never [contracts] or [dev]; an old
    /// release's written default (600 s timeouts) becomes today's.
    #[test]
    fn force_carries_the_old_tuning_over() {
        let mut old = testnet(|c| {
            c.chain.rpc_url = "https://my-node.example/rpc".into();
            c.chain.rpc_listener_accounts = vec![r"NT SERVICE\geth".into()];
            c.chain.fee_ceiling_gwei = Some(7.0);
            c.chain.scan_from_block = Some(1);
            c.prover.max_concurrent_proofs = 2;
            c.prover.proving_timeout_secs = 600;
            c.prover.benchmark_timeout_secs = 600;
            c.prover.risc0_job_po2.insert("gpu-rocm0".into(), 18);
            c.dev.private_network = true;
        });
        old.contracts.from_builtin = false;
        old.contracts.hemi_prove = "0x0000000000000000000000000000000000000001".into();
        let mut fresh = testnet(|_| {});
        let kept = fresh.carry_tuning_from(&old);
        assert_eq!(fresh.chain.rpc_url, "https://my-node.example/rpc");
        assert_eq!(fresh.chain.rpc_listener_accounts, [r"NT SERVICE\geth"]);
        assert_eq!(fresh.chain.fee_ceiling_gwei, Some(7.0));
        assert_eq!(fresh.chain.scan_from_block, None);
        assert_eq!(fresh.prover.max_concurrent_proofs, 2);
        assert_eq!(fresh.prover.proving_timeout_secs, 3600);
        assert_eq!(fresh.prover.benchmark_timeout_secs, 1800);
        assert_eq!(fresh.prover.risc0_job_po2.get("gpu-rocm0"), Some(&18));
        assert!(!fresh.dev.private_network);
        assert!(fresh.contracts.from_builtin);
        for k in [
            "[chain] rpc_url",
            "[chain] fee_ceiling_gwei",
            "[prover] max_concurrent_proofs",
            "[prover] risc0_job_po2",
        ] {
            assert!(kept.contains(&k.to_string()), "{k}: {kept:?}");
        }
        assert!(!kept.iter().any(|k| k.contains("timeout")), "{kept:?}");
        let text = fresh.to_template().unwrap();
        assert!(text.contains("max_concurrent_proofs = 2"), "{text}");
        assert!(!text.contains("proving_timeout_secs"), "{text}");
        // Another chain: its own RPC, the tuning still kept.
        let mut mainnet = ZkMinerConfig::default();
        mainnet.carry_tuning_from(&old);
        assert_eq!(mainnet.chain.rpc_url, "https://rpc.hemi.network");
        assert!(mainnet.chain.rpc_listener_accounts.is_empty());
        assert_eq!(mainnet.prover.max_concurrent_proofs, 2);
    }

    /// `[chain] rpc_listener_accounts`: a list of strings, empty unless set and written only then.
    #[test]
    fn rpc_listener_accounts_are_a_list_written_only_when_set() {
        let c = parse("[chain]\n").unwrap();
        assert!(c.chain.rpc_listener_accounts.is_empty());
        assert!(!c.to_template().unwrap().contains("rpc_listener_accounts"));
        let c =
            parse("[chain]\nrpc_listener_accounts = ['NT SERVICE\\geth', 'S-1-5-18']\n").unwrap();
        assert_eq!(
            c.chain.rpc_listener_accounts,
            [r"NT SERVICE\geth", "S-1-5-18"]
        );
        assert!(c.key_issues().is_empty());
        assert!(c.to_template().unwrap().contains("rpc_listener_accounts"));
        assert!(parse("[chain]\nrpc_listener_accounts = 'S-1-5-18'\n").is_err());
    }
}
