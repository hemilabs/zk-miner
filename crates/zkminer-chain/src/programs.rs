//! Program registry operations — query ELF metadata and download URIs.
//!
//! The ProgramRegistry is an on-chain advisory registry where program authors
//! register their compiled ELF binaries with metadata and download locations.
//! Provers use this to discover where to obtain the ELF for a given programId.

use std::time::Duration;

use alloy::primitives::B256;
use anyhow::{bail, Context, Result};

use crate::client::ChainClient;
use zkminer_contracts::bindings::IProgramRegistry;
use zkminer_netguard::{ContentIdDenied, GuardedClient, NetMode, NetPolicy};

/// Strip control/escape bytes (keep tab) and cap length before logging a submitter-controlled string
/// (storage URIs, program names). Otherwise a crafted URI/name with ANSI escapes
/// could inject into the operator's terminal or forge log lines (via carriage returns) when the log
/// is viewed.
pub fn sanitize_log(s: &str) -> String {
    const MAX: usize = 512;
    // `char::is_control()` is Unicode category Cc only — it strips ESC/CR/LF/C1 (the ANSI/OSC/CRLF
    // injection vectors), but NOT the bidirectional-override/isolate format chars (Cf) or the
    // line/paragraph separators U+2028/U+2029 (Zl/Zp). Those enable Trojan-Source visual reordering
    // (CVE-2021-42574) and apparent-newline forging in log viewers — the same "forge log lines"
    // outcome, from a submitter-controlled URI / CID / program name. Strip them too. Keep TAB.
    let mut out: String = s
        .chars()
        .filter(|&c| c == '\t' || (!c.is_control() && !is_log_unsafe_format(c)))
        .take(MAX)
        .collect();
    if s.chars().count() > MAX {
        out.push('…');
    }
    out
}

/// Error text from an RPC or a remote endpoint, made safe to show and keep: control and bidi
/// characters stripped and the length bounded first (so none can hide a URL from the redaction: a
/// control char between a scheme and its `://`, stripped after, would rejoin it), then every URL
/// cut to its scheme and host ([`redact_urls`]).
pub fn clean_error_text(text: &str) -> String {
    redact_urls(&sanitize_log(text))
}

/// [`clean_error_text`] for a multi-line error (an error chain printed with its causes), not
/// bounded: control characters but `\n`, bidi controls and line separators stripped, then every URL
/// cut to its scheme and host.
pub fn clean_error_lines(text: &str) -> String {
    let kept: String = text
        .chars()
        .filter(|&c| c == '\n' || (!c.is_control() && !is_log_unsafe_format(c)))
        .collect();
    redact_urls(&kept)
}

/// `text` with every URL cut to its scheme and host. An RPC client's error embeds the request URL,
/// and an operator's RPC URL carries its API key in the path, the query or the userinfo: a report is
/// stored and served by its reader, so no reason may carry one.
pub fn redact_urls(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = rest.find("://") {
        // The scheme: the ASCII letters (and + - .) just before "://".
        let head = &rest[..i];
        // On a char boundary: the char before the scheme may be multi-byte ("“https://…").
        let scheme_start = head
            .char_indices()
            .rev()
            .find(|&(_, c)| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')))
            .map_or(0, |(p, c)| p + c.len_utf8());
        let after = &rest[i + 3..];
        // The URL ends at white space, a quote or backtick, or a closing bracket that is not an
        // IPv6 host's (`[::1]`): the text's own `)`, `>` or `]` stays in the output.
        let mut bracket = false;
        let end = after
            .char_indices()
            .find(|&(_, c)| {
                if c == '[' {
                    bracket = true;
                }
                c.is_whitespace()
                    || matches!(c, '"' | '\'' | '`' | ')' | '>' | '<')
                    || (c == ']' && !std::mem::take(&mut bracket))
            })
            .map_or(after.len(), |(p, _)| p);
        let span = &after[..end];
        // Drop userinfo (`user:pass@host`) up to the LAST `@`: a password may hold an unencoded
        // `/`, `?` or `#`, which would otherwise end the authority inside it and show the rest.
        let host_start = span.rfind('@').map_or(0, |p| p + 1);
        let tail = &span[host_start..];
        let authority_end = host_start + tail.find(['/', '?', '#']).unwrap_or(tail.len());
        // An `@` after a `/`, `?` or `#` makes the host ambiguous: a password with an unencoded
        // `/`, or a path that only looks like userinfo (`https://a.example/x@b.example/`, whose
        // host is `a.example`). Showing the part after the `@` would let a requester's URI pass
        // for another host's, and showing the part before it could show a password: neither is
        // shown.
        let ambiguous = host_start > 0 && span[..host_start - 1].contains(['/', '?', '#']);
        let host = if ambiguous {
            "…"
        } else {
            &span[host_start..authority_end]
        };
        out.push_str(&rest[..scheme_start]);
        if scheme_start == i {
            // No scheme letters: not a URL, keep the text as it is.
            out.push_str("://");
            rest = after;
            continue;
        }
        out.push_str(&head[scheme_start..]);
        out.push_str("://");
        out.push_str(host);
        if end > authority_end || host_start > 0 {
            out.push_str("/…");
        }
        rest = &after[end..];
    }
    out.push_str(rest);
    out
}

/// Bidi controls / explicit directional format chars and the line/paragraph separators that
/// `char::is_control()` (Cc-only) does not catch but that can still reorder or forge log lines.
pub fn is_log_unsafe_format(c: char) -> bool {
    matches!(
        c,
        '\u{2028}' | '\u{2029}'               // line / paragraph separator (Zl, Zp)
        | '\u{200E}' | '\u{200F}' | '\u{061C}' // LRM / RLM / ALM
        | '\u{202A}'..='\u{202E}'             // LRE / RLE / PDF / LRO / RLO
        | '\u{2066}'..='\u{2069}'             // LRI / RLI / FSI / PDI (isolates)
        // Invisible characters (format or filler): text in them is drawn as nothing, so a name
        // or a refused URI could hide part of itself. Kept out at the price of an emoji joined by
        // a zero-width joiner or a variation selector showing as its parts.
        | '\u{00AD}' | '\u{034F}' | '\u{180E}'   // soft hyphen, grapheme joiner, Mongolian VS
        | '\u{200B}'..='\u{200D}'             // zero-width space / non-joiner / joiner
        | '\u{2060}'..='\u{2064}'             // word joiner, invisible operators
        | '\u{FE00}'..='\u{FE0F}' | '\u{FEFF}' // variation selectors, zero-width no-break space
        | '\u{E0000}'..='\u{E007F}'           // tag characters
        | '\u{E0100}'..='\u{E01EF}'           // variation selectors supplement
        | '\u{180B}'..='\u{180D}' | '\u{180F}' // Mongolian free variation selectors
        | '\u{2065}' | '\u{206A}'..='\u{206F}' // unassigned, deprecated format controls
        | '\u{FFF9}'..='\u{FFFB}'             // interlinear annotation
        | '\u{1BCA0}'..='\u{1BCA3}'           // shorthand format controls
        | '\u{1D173}'..='\u{1D17A}'           // musical format controls
        | '\u{115F}' | '\u{1160}' | '\u{3164}' | '\u{FFA0}' // Hangul fillers: blank width
    )
}

/// Per-request connect + total timeout for an ELF download. A submitter endpoint that trickles bytes
/// or never closes must not pin a socket — and, on the pre-claim measurement path, a worker slot —
/// indefinitely. Overridable with `ZKMINER_ELF_FETCH_TIMEOUT_SECS`.
fn elf_fetch_timeout() -> Duration {
    let secs = std::env::var("ZKMINER_ELF_FETCH_TIMEOUT_SECS")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(60);
    // Bounded: this is added to an `Instant`, which panics past what it can hold.
    Duration::from_secs(secs.min(24 * 60 * 60))
}

/// How many redirects one ELF fetch follows.
const MAX_ELF_REDIRECTS: usize = 5;

/// The gateway an IPFS storage URI (a CID) is fetched through. Fixed: the requester names only the
/// content, never the host (see [`zkminer_netguard::ipfs_gateway_url`]).
const IPFS_GATEWAY: &str = "https://ipfs.io";

/// The gateway an Arweave storage URI (a transaction id) is fetched through.
const ARWEAVE_GATEWAY: &str = "https://arweave.net";

/// Downloads programs' ELFs from their registered storage URIs, through the network guard.
///
/// Every storage URI is submitter-controlled, so every hop of every fetch (the URI and each
/// redirect, up to [`MAX_ELF_REDIRECTS`]) passes [`zkminer_netguard::check_url`], and every
/// connection goes only to an address the guarded resolver admitted from its one lookup: in the
/// default [`NetMode::Public`], names are resolved over DNS-over-HTTPS to fixed public resolvers
/// (never the system resolver), and an address is admitted only if it is globally routable, not
/// this host's (public NAT addresses included), not on a network it is connected to or in its
/// IPv6 or IPv4 site, not a DNS server it uses, reached by its default route (the kernel asked
/// with the port), not in `[egress] deny_cidrs` or `internal_ranges`, on a path whose public
/// address is known, and — probed right before the connection — found farther than `[egress]
/// near_hop_limit` hops on positive evidence only (a router past the limit said a probe ran out
/// of hops; silence refuses), the connection then made from the probes' source address. No
/// proxy is used. The only way to reach a private address is `[dev]
/// private_network = true` with `[dev] chain_id` ([`NetMode::DevPrivate`]), which is refused on
/// mainnet; there is no environment-variable bypass.
///
/// A `hemi-code://` storage URI (the Custom type) is not a URL: it names a manifest of contract code
/// on the chain, read from the operator's `[artifacts] rpc_url` ([`crate::hemi_code`]) when that is
/// set, and skipped otherwise.
#[derive(Debug, Clone)]
pub struct ElfFetcher {
    client: GuardedClient,
    hemi_code: Option<std::sync::Arc<crate::hemi_code::HemiCodeReader>>,
}

/// Whether the network guard's near-hop check can work on this host, or why not (a Mac without
/// its ICMP socket, a Windows host without the ICMP API, the BSDs). Where it cannot, public mode
/// refuses every requester connection; `zkminer doctor` says so without connecting to a chain.
pub fn near_hop_supported() -> Result<(), String> {
    zkminer_netguard::nearhop::supported()
}

impl ElfFetcher {
    /// A fetcher under `config`'s network mode, deny CIDRs and `[egress]` facts options, over this
    /// host's facts (own and public addresses, connected and site prefixes, DNS servers, routing
    /// table). Says [`zkminer_config::DEV_MODE_BANNER`] when developer mode is on.
    pub fn from_config(config: &zkminer_config::ZkMinerConfig) -> Result<Self> {
        let mode = config.net_mode();
        let policy =
            NetPolicy::with_options(mode, config.egress_deny()?, config.egress_facts_options()?)
                .context(
                    "reading this host's network interfaces and routes (the ELF fetch refuses \
                     this host's own addresses and networks, so it cannot run without knowing \
                     them)",
                )?;
        let fetcher = Self::new(&policy)?;
        Ok(
            match crate::hemi_code::HemiCodeReader::from_config(config)? {
                Some(reader) => {
                    tracing::info!(
                        "hemi-code ELF sources are read through {} ([artifacts] rpc_url)",
                        reader.host()
                    );
                    fetcher.with_hemi_code(reader)
                }
                None => fetcher,
            },
        )
    }

    /// A fetcher under `policy`.
    pub fn new(policy: &NetPolicy) -> Result<Self> {
        if policy.mode() == NetMode::DevPrivate {
            tracing::warn!(
                "{}: ELF downloads may reach loopback and the local network",
                zkminer_config::DEV_MODE_BANNER
            );
        }
        let client = zkminer_netguard::guarded_client(policy)
            .context("building the guarded ELF download client")?;
        Ok(Self::from_client(client))
    }

    /// A fetcher over a guarded client of the caller's (tests: a staged lookup).
    pub fn from_client(client: GuardedClient) -> Self {
        ElfFetcher {
            client,
            hemi_code: None,
        }
    }

    /// This fetcher, reading `hemi-code://` storage URIs through `reader`.
    pub fn with_hemi_code(mut self, reader: crate::hemi_code::HemiCodeReader) -> Self {
        self.hemi_code = Some(std::sync::Arc::new(reader));
        self
    }

    /// The reader of `hemi-code://` storage URIs, when `[artifacts] rpc_url` is set.
    pub fn hemi_code(&self) -> Option<&crate::hemi_code::HemiCodeReader> {
        self.hemi_code.as_deref()
    }

    /// The network mode its fetches run under.
    pub fn mode(&self) -> NetMode {
        self.client.policy().mode()
    }

    /// What the network guard refuses for want of configuration, as lines to show the operator:
    /// that public mode cannot work on this platform at all
    /// ([`zkminer_netguard::public_mode_unsupported`]), that every requester connection is refused
    /// because the host's network facts could not be read again (`HostFacts::unreadable_reason`,
    /// every platform), each path whose public address is not known (every requester connection
    /// over it is refused), and, when the host now needs `[egress] internal_ranges` the config does
    /// not state, that every requester connection is refused; with what to set. Empty when there is
    /// none (and in developer mode).
    pub fn guard_warnings(&self) -> Vec<String> {
        if self.mode() != NetMode::Public {
            return Vec::new();
        }
        let facts = self.client.policy().facts();
        let mut lines: Vec<String> = zkminer_netguard::public_mode_unsupported()
            .map(|why| format!("network guard: {why}"))
            .into_iter()
            .collect();
        // The near-hop check cannot find anything far here (a Mac without its ICMP socket, a
        // Windows host without the ICMP API): every requester connection is refused.
        if lines.is_empty() {
            if let Err(why) = zkminer_netguard::nearhop::supported() {
                lines.push(format!("network guard: {why}"));
            }
        }
        lines.extend(facts.unknown_paths().into_iter().map(|path| {
            if facts.relearning(path) {
                format!(
                    "network guard: this host moved to another network; its public {path} \
                     address there is being learned again, and requester connections over \
                     {path} are refused until it is"
                )
            } else {
                format!(
                    "network guard: this host's public {path} address is not known, so \
                     requester connections over {path} are refused. To fix: {}",
                    path.advice()
                )
            }
        }));
        if let Some(why) = facts.unreadable_reason() {
            lines.insert(
                0,
                format!(
                    "network guard: this host's network facts (interfaces, routes, DNS servers) \
                     could not be read again ({why}), so every requester connection is refused \
                     until they can be"
                ),
            );
        }
        let gaps = facts.config_gaps();
        if !gaps.is_empty() {
            lines.push(format!(
                "network guard: {}; this host now needs `internal_ranges = [\"<cidr>\", ...]` in \
                 [egress] (`[]` if there are none), so every requester connection is refused \
                 until it is set",
                gaps.join("; ")
            ));
        }
        lines
    }
}

/// The URL a storage URI is fetched from: an HTTP URI as given (the guard checks it), an IPFS CID or
/// an Arweave id on its fixed gateway (syntax-checked, so it cannot leave the gateway), `None` for
/// a Custom one, which is not a URL (a `hemi-code://` one is read by [`read_hemi_code`] instead).
fn storage_url(uri: &ResolvedURI) -> std::result::Result<Option<String>, ContentIdDenied> {
    match uri.storage_type {
        StorageKind::HTTP => Ok(Some(uri.uri.clone())),
        StorageKind::IPFS => zkminer_netguard::ipfs_gateway_url(IPFS_GATEWAY, &uri.uri).map(Some),
        StorageKind::Arweave => {
            zkminer_netguard::arweave_gateway_url(ARWEAVE_GATEWAY, &uri.uri).map(Some)
        }
        StorageKind::Custom => Ok(None),
    }
}

/// Hard cap on a downloaded ELF. Real guest ELFs are single-digit MB; this bounds a
/// submitter-controlled storage URI so an accidentally- or maliciously-huge response
/// can't OOM the miner (the outer timeout bounds TIME, not bytes).
///
/// Kept strictly BELOW the worker-IPC frame cap (MAX_FRAME_SIZE = 256 MiB in zkminer-prover-protocol):
/// the Execute/Prove command serializes the ELF plus its input and a small envelope, so an ELF AT a
/// 256 MiB cap would be un-sendable over the pipe (FrameTooLarge) after a full download + disk write +
/// triple allocation — a pointless bounded griefing lever and an over-block of any ~256 MiB program.
/// 248 MiB leaves ample headroom for the command envelope and bounded input. No real guest is near it.
const MAX_ELF_BYTES: u64 = 248 * 1024 * 1024;

/// Resolved program info with download URIs.
#[derive(Debug, Clone)]
pub struct ProgramInfo {
    pub program_id: B256,
    pub proof_system_id: B256,
    pub name: String,
    pub status: u8,
    pub estimated_cycles: u64,
    pub storage_uris: Vec<ResolvedURI>,
    pub elf_hash: Option<B256>,
}

/// A resolved storage URI with type information.
#[derive(Debug, Clone)]
pub struct ResolvedURI {
    pub storage_type: StorageKind,
    pub uri: String,
    pub content_hash: B256,
}

/// Storage type enum matching the contract's StorageType.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageKind {
    IPFS,
    Arweave,
    HTTP,
    Custom,
}

impl From<u8> for StorageKind {
    fn from(v: u8) -> Self {
        match v {
            0 => StorageKind::IPFS,
            1 => StorageKind::Arweave,
            2 => StorageKind::HTTP,
            3 => StorageKind::Custom,
            _ => StorageKind::Custom,
        }
    }
}

impl ChainClient {
    /// Query the ProgramRegistry for a program's metadata. Cached per programId for a short TTL:
    /// registered metadata is MUTABLE (`addStorageURI`, `removeStorageURI`, `setBuildInfo`), and an
    /// unregistered or URI-less read — which succeeds with empty values — is never cached at all, so
    /// a job seen before its program's registration cannot block that program for the process's life.
    pub async fn get_program_info(&self, program_id: B256) -> Result<ProgramInfo> {
        if let Some(hit) = self.program_info_cache.lock().unwrap().get(&program_id) {
            return Ok(hit);
        }

        let registry_addr = self
            .program_registry
            .ok_or_else(|| anyhow::anyhow!("program_registry address not configured"))?;

        let registry = IProgramRegistry::new(registry_addr, &*self.provider);

        // Fetch program metadata
        let version = registry
            .getProgram(program_id)
            .call()
            .await
            .context("Failed to query ProgramRegistry.getProgram")?;

        // Fetch storage URIs
        let uris = registry
            .getStorageURIs(program_id)
            .call()
            .await
            .context("Failed to query ProgramRegistry.getStorageURIs")?;

        // Fetch ELF hash for verification. Distinguish an AUTHORITATIVE "no elf_hash registered yet"
        // (Ok + elfHash == ZERO) from a NON-AUTHORITATIVE transient RPC failure (a 429/timeout on a
        // hosted or load-balanced node). The two sibling reads above propagate their errors via `?`;
        // this one MUST too, because for SP1 a false `elf_hash = None` becomes a session-long over-block
        // of a legit program (the SP1 measure gate refuses a program with no elf_hash, and this info is
        // cached). Swallowing `Err` into `None` conflated a transient blip — which the attacker's job
        // flood can drive the operator RPC into, and which most plausibly hits THIS call as the last of
        // the three sequential reads — with a genuine no-hash verdict. Propagate instead: a transient
        // failure then leaves nothing cached and is retried next tick; only a real ZERO read yields None.
        let build_hashes = registry
            .getBuildHashes(program_id)
            .call()
            .await
            .context("Failed to query ProgramRegistry.getBuildHashes")?;
        let elf_hash = if build_hashes.elfHash == B256::ZERO {
            None
        } else {
            Some(build_hashes.elfHash)
        };

        let storage_uris: Vec<ResolvedURI> = uris
            .iter()
            .map(|u| ResolvedURI {
                storage_type: StorageKind::from(u.storageType),
                uri: u.uri.clone(),
                content_hash: u.contentHash,
            })
            .collect();

        let info = ProgramInfo {
            program_id,
            proof_system_id: version.proofSystemId,
            name: version.name.clone(),
            status: version.status,
            estimated_cycles: version.resources.estimatedCycles,
            storage_uris,
            elf_hash,
        };
        // `elf_hash` is the ONE field that is NOT immutable at registration: `registerProgram` takes no
        // elfHash argument (the chain cannot keccak an off-chain ELF), so the hash is set by a LATER
        // call. A brand-new legit SP1 program therefore reads `elfHash == ZERO` in the window between
        // registration and the hash being set. SP1 REQUIRES the hash to size/claim, and this cache
        // keeps an entry for `PROGRAM_INFO_TTL` (10 min), so caching a None for an SP1 program would pin
        // that transient absence that long and over-block the program after its hash appears.
        // So do NOT cache a None elf_hash for an SP1 program — re-read it until the hash is set, then
        // cache normally. (The SP1 measure gate re-checks on a self-healing TTL, so this re-read is
        // bounded, not per-tick.) risc0 legitimately has no registry elf_hash — it is bound by its
        // image-id — so its None is immutable and cached as before, with no re-read cost. "An SP1
        // program" means EITHER SP1 id: a program entry is served under both `sp1.groth16.v1` and
        // `sp1.plonk.v1` (same vkey), so testing one id would re-open the permanent pin for the other.
        let cacheable = !info.storage_uris.is_empty()
            && (info.elf_hash.is_some() || !crate::auction::is_sp1_id(info.proof_system_id));
        if cacheable {
            self.program_info_cache
                .lock()
                .unwrap()
                .insert(program_id, info.clone());
        }
        Ok(info)
    }

    /// Check if a program is registered in the ProgramRegistry.
    pub async fn is_program_registered(&self, program_id: B256) -> Result<bool> {
        let registry_addr = self
            .program_registry
            .ok_or_else(|| anyhow::anyhow!("program_registry address not configured"))?;

        let registry = IProgramRegistry::new(registry_addr, &*self.provider);
        let registered = registry
            .isRegistered(program_id)
            .call()
            .await
            .context("Failed to query ProgramRegistry.isRegistered")?;

        Ok(registered)
    }
}

/// Program ids whose on-disk ELF must NOT be LRU-evicted right now, as a refcount (several in-flight
/// jobs can share a program). A lifecycle task pins its program from claim through prove: the on-disk
/// LRU is small (default 4 GiB) relative to the 256 MiB-ish ELF size, so a submitter flooding distinct
/// decoy programs during the claim->prove window could otherwise evict a just-claimed program's cached
/// ELF (mtime unchanged since measurement), turning the claim into a prove-time fetch miss -> penalized
/// release. Pinned bytes stay bounded by max_concurrent in-flight lifecycles.
static ELF_PIN: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<B256, usize>>> =
    std::sync::OnceLock::new();

fn elf_pin_map() -> &'static std::sync::Mutex<std::collections::HashMap<B256, usize>> {
    ELF_PIN.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

fn elf_is_pinned(program_id: &B256) -> bool {
    elf_pin_map()
        .lock()
        .map(|m| m.contains_key(program_id))
        .unwrap_or(false)
}

/// RAII pin: increments the refcount for `program_id` and decrements it on drop. Hold one for the
/// lifetime of a lifecycle task so the program's ELF survives in the on-disk cache until prove.
#[must_use]
pub struct ElfPin(B256);

impl ElfPin {
    pub fn new(program_id: B256) -> Self {
        if let Ok(mut m) = elf_pin_map().lock() {
            *m.entry(program_id).or_insert(0) += 1;
        }
        ElfPin(program_id)
    }
}

impl Drop for ElfPin {
    fn drop(&mut self) {
        if let Ok(mut m) = elf_pin_map().lock() {
            if let Some(n) = m.get_mut(&self.0) {
                *n -= 1;
                if *n == 0 {
                    m.remove(&self.0);
                }
            }
        }
    }
}

/// Local ELF cache manager — stores downloaded ELF binaries at ~/.zkminer/elfs/.
#[derive(Clone)]
pub struct ElfCache {
    cache_dir: std::path::PathBuf,
}

impl Default for ElfCache {
    fn default() -> Self {
        Self::new()
    }
}

/// Where [`ElfCache::new`] keeps ELFs instead of `~/.zkminer/elfs`, when set (once, at startup).
static ELF_CACHE_DIR: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();

/// Keep this process's ELF cache in `dir`, apart from `~/.zkminer/elfs` (a watch-only run, which
/// must not prune or purge the cache a miner on the same host relies on). Call before any cache is
/// used; a second call is ignored.
pub fn set_elf_cache_dir(dir: std::path::PathBuf) {
    let _ = ELF_CACHE_DIR.set(dir);
}

impl ElfCache {
    pub fn new() -> Self {
        let cache_dir = ELF_CACHE_DIR.get().cloned().unwrap_or_else(|| {
            dirs::home_dir()
                .unwrap_or_else(|| std::path::PathBuf::from("."))
                .join(".zkminer")
                .join("elfs")
        });
        Self { cache_dir }
    }

    /// Get the cached ELF for a programId.
    ///
    /// `expected_content_hash`, when provided, is compared to `keccak256(elf)`
    /// and the cache entry is purged on mismatch. When `None`, the bytes are
    /// returned without integrity verification — appropriate when the caller
    /// does not have a trusted content hash (e.g., a backend where `programId`
    /// is a verifying key rather than the ELF hash, and the registry URI was
    /// not consulted yet).
    pub fn get(&self, program_id: &B256, expected_content_hash: Option<B256>) -> Option<Vec<u8>> {
        self.read(program_id, expected_content_hash, true)
    }

    /// [`Self::get`], except that bytes not matching `expected_content_hash` are a miss and stay
    /// cached: for a hash someone else can change at will (a registry `elf_hash`), where the bytes
    /// on disk were verified under the hash before and may be named again. A download that matches
    /// the new hash replaces them ([`Self::put`] writes atomically).
    pub fn get_keeping(&self, program_id: &B256, expected_content_hash: B256) -> Option<Vec<u8>> {
        self.read(program_id, Some(expected_content_hash), false)
    }

    fn read(
        &self,
        program_id: &B256,
        expected_content_hash: Option<B256>,
        purge_mismatch: bool,
    ) -> Option<Vec<u8>> {
        let path = self.cache_dir.join(format!("{}.elf", program_id));
        let bytes = std::fs::read(&path).ok()?;
        // Nothing caches an empty ELF: an empty entry is a torn write (a crash before writes were
        // atomic), and keeping it would fail every proof of the program, every session.
        if bytes.is_empty() {
            let _ = std::fs::remove_file(&path);
            return None;
        }
        if let Some(expected) = expected_content_hash {
            let actual_hash = alloy::primitives::keccak256(&bytes);
            if actual_hash != expected && !purge_mismatch {
                tracing::debug!(
                    "ELF cache miss for {}: cached {} is not the expected {} — kept",
                    program_id,
                    actual_hash,
                    expected,
                );
                return None;
            }
            if actual_hash != expected {
                tracing::warn!(
                    "ELF cache miss for {}: hash mismatch (got {}, expected {}) — deleting corrupt entry",
                    program_id, actual_hash, expected,
                );
                let _ = std::fs::remove_file(&path);
                return None;
            }
        }
        Some(bytes)
    }

    /// Whether an entry for `program_id` is on disk (no read, no hash).
    pub fn contains(&self, program_id: &B256) -> bool {
        self.cache_dir.join(format!("{}.elf", program_id)).is_file()
    }

    /// Store an ELF in the cache: written in full to a temporary file, synced, then renamed into
    /// place, so a crash or a concurrent reader never sees a partial entry (a read without an
    /// expected hash — a recovered lock's, a measurement's — takes the bytes as they are).
    pub fn put(&self, program_id: &B256, elf: &[u8]) -> Result<()> {
        use std::io::Write;
        use std::sync::atomic::{AtomicU64, Ordering};
        std::fs::create_dir_all(&self.cache_dir).context("Failed to create ELF cache directory")?;
        self.sweep_stale_temp(std::time::Duration::from_secs(3600));
        let path = self.cache_dir.join(format!("{}.elf", program_id));
        static TMP: AtomicU64 = AtomicU64::new(0);
        let tmp = self.cache_dir.join(format!(
            ".{}.{}.{}.tmp",
            program_id,
            std::process::id(),
            TMP.fetch_add(1, Ordering::Relaxed)
        ));
        let written = std::fs::File::create(&tmp)
            .and_then(|mut f| {
                f.write_all(elf)?;
                f.sync_all()
            })
            .and_then(|()| std::fs::rename(&tmp, &path));
        if let Err(e) = written {
            let _ = std::fs::remove_file(&tmp);
            return Err(e).context("Failed to write ELF to cache");
        }
        tracing::info!("Cached ELF for {} ({} bytes)", program_id, elf.len());
        // Bound total on-disk cache size. Without this, a submitter who registers many distinct
        // programs (each served from a URI near the 256 MiB cap) could fill the operator's disk —
        // and this cache is written even on the PRE-CLAIM measurement path, for jobs never claimed.
        self.prune_to_budget();
        Ok(())
    }

    /// Remove the temporary files of [`Self::put`]s that never finished (a process killed while
    /// writing one, which can be up to 256 MiB): `.<id>.<pid>.<n>.tmp` files untouched for `age`.
    /// Nothing else counts them, so they would stay for good. A put still writing one touches it
    /// far more often than `age`.
    fn sweep_stale_temp(&self, age: std::time::Duration) {
        let Ok(read) = std::fs::read_dir(&self.cache_dir) else {
            return;
        };
        for entry in read.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            if !(name.starts_with('.') && name.ends_with(".tmp")) {
                continue;
            }
            let stale = entry
                .metadata()
                .ok()
                .filter(|m| m.is_file())
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.elapsed().ok())
                .is_some_and(|elapsed| elapsed >= age);
            if stale {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }

    /// Where the cache keeps its files.
    pub fn cache_dir(&self) -> &std::path::Path {
        &self.cache_dir
    }

    /// How much more disk the cache may take before it is pruned: its budget less what its ELFs
    /// take now (an unbounded cache is counted at the default budget). For the disk the miner
    /// promises its own writers, beside a proof's segments and the page file's growth.
    pub fn headroom_bytes(&self) -> u64 {
        let budget = match Self::cache_budget_bytes() {
            0 => 4 * 1024 * 1024 * 1024,
            b => b,
        };
        let held = std::fs::read_dir(&self.cache_dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter(|e| e.path().extension().and_then(|x| x.to_str()) == Some("elf"))
            .filter_map(|e| e.metadata().ok())
            .fold(0u64, |sum, m| sum.saturating_add(m.len()));
        budget.saturating_sub(held)
    }

    /// Maximum total bytes kept in the on-disk ELF cache. Override with
    /// `ZKMINER_ELF_CACHE_MAX_BYTES` (0 = unbounded, the old behaviour).
    fn cache_budget_bytes() -> u64 {
        std::env::var("ZKMINER_ELF_CACHE_MAX_BYTES")
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(4 * 1024 * 1024 * 1024) // 4 GiB
    }

    /// Evict the least-recently-modified cached ELFs until the directory is under budget.
    fn prune_to_budget(&self) {
        self.prune_with_budget(Self::cache_budget_bytes());
    }

    fn prune_with_budget(&self, budget: u64) {
        if budget == 0 {
            return;
        }
        let read = match std::fs::read_dir(&self.cache_dir) {
            Ok(r) => r,
            Err(_) => return,
        };
        // (path, size, mtime) for each cached ELF.
        let mut entries: Vec<(std::path::PathBuf, u64, std::time::SystemTime)> = Vec::new();
        for ent in read.flatten() {
            let path = ent.path();
            if path.extension().and_then(|e| e.to_str()) != Some("elf") {
                continue;
            }
            if let Ok(md) = ent.metadata() {
                let mtime = md.modified().unwrap_or(std::time::UNIX_EPOCH);
                entries.push((path, md.len(), mtime));
            }
        }
        let mut total: u64 = entries.iter().map(|(_, sz, _)| *sz).sum();
        if total <= budget {
            return;
        }
        // Oldest first.
        entries.sort_by_key(|(_, _, mtime)| *mtime);
        for (path, sz, _) in entries {
            if total <= budget {
                break;
            }
            // Never evict an ELF whose program is pinned (a lifecycle task holds locked collateral on
            // it and will read the ELF at prove time). The filename is "<programId>.elf"; parse the
            // stem back to a B256 and skip if pinned. Pinned bytes are bounded by in-flight count, so
            // the cache may briefly exceed budget rather than evict a program we are about to prove.
            let pinned = path
                .file_stem()
                .and_then(|s| s.to_str())
                .and_then(|s| s.parse::<B256>().ok())
                .map(|pid| elf_is_pinned(&pid))
                .unwrap_or(false);
            if pinned {
                continue;
            }
            match std::fs::remove_file(&path) {
                Ok(()) => {
                    total = total.saturating_sub(sz);
                    tracing::info!(
                        "Evicted cached ELF {} ({sz} bytes) to stay under cache budget",
                        path.display()
                    );
                }
                Err(e) => tracing::warn!("Failed to evict cached ELF {}: {e}", path.display()),
            }
        }
    }

    /// Check if an ELF is cached.
    pub fn has(&self, program_id: &B256) -> bool {
        self.cache_dir.join(format!("{}.elf", program_id)).exists()
    }
}

/// The registry lists no storage URIs for a program: unregistered, or registered and not yet given a
/// URI. Says nothing about the program's future, unlike a URI that fails.
#[derive(Debug, Clone, Copy)]
pub struct NoStorageUris;

impl std::fmt::Display for NoStorageUris {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("No storage URIs available for this program")
    }
}
impl std::error::Error for NoStorageUris {}

/// No URI served bytes that hash to the expected `elf_hash`, and at least one served bytes that hash
/// to something else. `served` holds those other hashes, so a caller can tell a registry `elf_hash`
/// that changed before its new bytes were uploaded (the URIs still serve the old ones) from a URI
/// that serves anything.
#[derive(Debug, Clone)]
pub struct ElfHashMismatch {
    /// The whole-ELF keccak of each mismatching download, at most one per URI tried.
    pub served: Vec<B256>,
    message: String,
}

impl std::fmt::Display for ElfHashMismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}
impl std::error::Error for ElfHashMismatch {}

impl ElfHashMismatch {
    /// The error for downloads that served the bytes hashing to `served`, described by `message`.
    pub fn new(served: Vec<B256>, message: impl Into<String>) -> Self {
        Self {
            served,
            message: message.into(),
        }
    }
}

/// No URI served the ELF, and a `hemi-code` one could not be read because the operator's artifact
/// endpoint failed (transport, status, malformed answers, the time bound, another chain): that says
/// nothing about the program, so callers back off instead of counting it against the program (as
/// for a ProgramRegistry that cannot be read).
#[derive(Debug, Clone)]
pub struct ArtifactEndpointUnavailable(pub String);

impl std::fmt::Display for ArtifactEndpointUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for ArtifactEndpointUnavailable {}

/// A download before a claim was not made, or was stopped: the program's or the miner's download
/// allowance for the day is spent, or every source of the program failed lately and is not read
/// again yet ([`FetchLedger`]). It says nothing new about the program, so callers wait `retry_in`
/// instead of counting a failure against the program or its job.
#[derive(Debug, Clone)]
pub struct ElfFetchHeld {
    /// How long until a download of the program can do more than this one did.
    pub retry_in: Duration,
    why: &'static str,
}

impl ElfFetchHeld {
    /// The error for a download held for `retry_in`, for the reason `why`.
    pub fn new(retry_in: Duration, why: &'static str) -> Self {
        Self { retry_in, why }
    }
}

impl std::fmt::Display for ElfFetchHeld {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} (its sources are read again in {} min)",
            self.why,
            self.retry_in.as_secs().div_ceil(60)
        )
    }
}
impl std::error::Error for ElfFetchHeld {}

/// The window the download allowances count over.
const FETCH_WINDOW: Duration = Duration::from_secs(24 * 3600);
/// Bytes one program's sources may serve in [`FETCH_WINDOW`] to downloads made before a claim: four
/// ELFs of the largest size there is. A real program is downloaded once and then read from the
/// on-disk cache, and real guest ELFs are a few megabytes, so honest use is a hundredth of this.
pub const PROGRAM_DAILY_BYTES: u64 = 4 * MAX_ELF_BYTES;
/// The same for every program together.
pub const TOTAL_DAILY_BYTES: u64 = 64 * MAX_ELF_BYTES;
/// What each program may still download in [`FETCH_WINDOW`] once [`TOTAL_DAILY_BYTES`] is spent, so
/// that programs made to spend it do not keep an honest one from being read: more than twice the
/// size of the guests seen so far.
pub const PROGRAM_FLOOR_BYTES: u64 = 64 * 1024 * 1024;
/// Programs and, per program, sources remembered.
const LEDGER_PROGRAMS: usize = 8192;
const LEDGER_SOURCES: usize = 32;

/// How long a source is not read again after its `failures`-th failure in a row. One that served
/// a whole body that was another ELF, or one over the size cap, serves the same again until its
/// owner changes it: 10 minutes, doubling, up to a day. Any other failure (the transport, a
/// status, a body cut short, a read that outlasted its caller's time) may be the network's: one
/// minute, doubling, up to six hours. Doubling keeps the wait after an outage ends no longer than
/// the outage was, and each read of a source that stalls costs a measure slot a minute.
fn source_backoff(wrong_body: bool, failures: u32) -> Duration {
    let shift = failures.saturating_sub(1).min(9);
    if wrong_body {
        Duration::from_secs(600 << shift).min(FETCH_WINDOW)
    } else {
        Duration::from_secs(60 << shift).min(Duration::from_secs(6 * 3600))
    }
}

/// Bytes read within [`FETCH_WINDOW`].
#[derive(Debug, Default)]
struct Spent {
    /// (when, bytes), oldest first; reads within a minute of each other share an entry.
    reads: std::collections::VecDeque<(std::time::Instant, u64)>,
    bytes: u64,
}

impl Spent {
    fn prune(&mut self, now: std::time::Instant) {
        while let Some(&(at, n)) = self.reads.front() {
            if now.saturating_duration_since(at) < FETCH_WINDOW {
                break;
            }
            self.reads.pop_front();
            self.bytes = self.bytes.saturating_sub(n);
        }
    }

    fn add(&mut self, now: std::time::Instant, n: u64) {
        if n == 0 {
            return;
        }
        self.bytes = self.bytes.saturating_add(n);
        match self.reads.back_mut() {
            Some((at, sum)) if now.saturating_duration_since(*at) < Duration::from_secs(60) => {
                *sum = sum.saturating_add(n);
            }
            _ => self.reads.push_back((now, n)),
        }
    }

    /// How long until the oldest read leaves the window (zero with none).
    fn frees_in(&self, now: std::time::Instant) -> Duration {
        self.reads.front().map_or(Duration::ZERO, |(at, _)| {
            FETCH_WINDOW.saturating_sub(now.saturating_duration_since(*at))
        })
    }
}

/// What is remembered of one source of a program.
#[derive(Debug)]
struct SourceMemory {
    /// Failures in a row.
    failures: u32,
    /// Not read again before (after a failure).
    until: std::time::Instant,
    /// The keccak256 of the whole body it served last, when that was another ELF than expected.
    served: Option<B256>,
    /// The size of the body it last declared or served, never above the size cap (a source over
    /// the cap waits out its back-off like any other refusal): one larger than what the program
    /// may still read is not asked for.
    size: Option<u64>,
}

#[derive(Debug, Default)]
struct ProgramFetches {
    spent: Spent,
    sources: std::collections::HashMap<B256, SourceMemory>,
    touched: Option<std::time::Instant>,
}

#[derive(Debug, Default)]
struct LedgerState {
    programs: std::collections::HashMap<B256, ProgramFetches>,
    all: Spent,
}

/// What a source of a program is to a download now.
#[derive(Debug, PartialEq, Eq)]
enum SourceState {
    Read,
    /// It failed and is not read again for `retry_in`; `served` is the other ELF it served, if it
    /// served one.
    Skip {
        retry_in: Duration,
        served: Option<B256>,
    },
}

/// Bounds on what the downloads made before a claim cost: a requester lists a program's sources and
/// leaves jobs open, and the miner reads them for as long as it would claim those jobs. Unbounded,
/// eight sources of 248 MiB that never hash to the expected ELF were read three times every ten
/// minutes, most of a terabyte a day for each such program, each read in a measure slot.
///
/// - **An allowance per program and in all**, over a day: [`PROGRAM_DAILY_BYTES`] and
///   [`TOTAL_DAILY_BYTES`], counted in bytes read (whole bodies and ones cut short, verified or not:
///   bytes with no hash to hold them to are only known to be the program after a worker ran them).
///   A program keeps [`PROGRAM_FLOOR_BYTES`] of its own when the total is spent.
/// - **A memory per source**: one that failed is not read again for a time that grows with each
///   failure in a row ([`source_backoff`]); one that served another ELF is remembered with that
///   ELF's hash, which a later download reports without reading it again, and is read at once
///   when that hash becomes the expected one.
///
/// A held lock's downloads go through [`download_elf`], which none of this touches.
#[derive(Debug)]
pub struct FetchLedger {
    state: std::sync::Mutex<LedgerState>,
    program_bytes: u64,
    total_bytes: u64,
    floor_bytes: u64,
    /// Tests move the clock.
    #[cfg(test)]
    skew: std::sync::Mutex<Duration>,
}

impl Default for FetchLedger {
    fn default() -> Self {
        Self::with_allowances(PROGRAM_DAILY_BYTES, TOTAL_DAILY_BYTES, PROGRAM_FLOOR_BYTES)
    }
}

impl FetchLedger {
    /// A ledger allowing each program `program_bytes` and all of them `total_bytes` a day, and
    /// each `floor_bytes` once the total is spent.
    pub fn with_allowances(program_bytes: u64, total_bytes: u64, floor_bytes: u64) -> Self {
        FetchLedger {
            state: Default::default(),
            program_bytes,
            total_bytes,
            floor_bytes,
            #[cfg(test)]
            skew: Default::default(),
        }
    }

    /// The miner's own ledger (one per process).
    pub fn shared() -> &'static FetchLedger {
        static LEDGER: std::sync::OnceLock<FetchLedger> = std::sync::OnceLock::new();
        LEDGER.get_or_init(FetchLedger::default)
    }

    fn now(&self) -> std::time::Instant {
        #[cfg(test)]
        let skew = *self.skew.lock().unwrap();
        #[cfg(not(test))]
        let skew = Duration::ZERO;
        std::time::Instant::now() + skew
    }

    fn state(&self) -> std::sync::MutexGuard<'_, LedgerState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// `program`'s record, made if there is none: a full map first drops the programs that read
    /// nothing in the window and have no source backing off, then the one touched longest ago.
    fn program(
        state: &mut LedgerState,
        program: B256,
        now: std::time::Instant,
    ) -> &mut ProgramFetches {
        if !state.programs.contains_key(&program) && state.programs.len() >= LEDGER_PROGRAMS {
            state.programs.retain(|_, p| {
                p.spent.prune(now);
                p.spent.bytes > 0 || p.sources.values().any(|s| s.until > now)
            });
            if state.programs.len() >= LEDGER_PROGRAMS {
                let oldest = state
                    .programs
                    .iter()
                    .min_by_key(|(_, p)| p.touched)
                    .map(|(k, _)| *k);
                if let Some(k) = oldest {
                    state.programs.remove(&k);
                }
            }
        }
        let p = state.programs.entry(program).or_default();
        p.touched = Some(now);
        p
    }

    /// How many bytes a download of `program` may read now, or how long until it may read any.
    fn allowance(&self, program: B256) -> std::result::Result<u64, Duration> {
        let now = self.now();
        let mut state = self.state();
        state.all.prune(now);
        let total_left = self.total_bytes.saturating_sub(state.all.bytes);
        let total_frees = state.all.frees_in(now);
        let p = Self::program(&mut state, program, now);
        p.spent.prune(now);
        let own_left = self.program_bytes.saturating_sub(p.spent.bytes);
        let floor_left = self.floor_bytes.saturating_sub(p.spent.bytes);
        let left = own_left.min(total_left.max(floor_left));
        if left > 0 {
            return Ok(left);
        }
        // Its own allowance is spent: until its oldest read leaves the window. Else the total is,
        // and its floor with it: until the total's oldest read leaves, or its own does (which
        // gives it its floor back).
        let own_frees = p.spent.frees_in(now);
        let retry_in = if own_left == 0 || (p.spent.bytes > 0 && own_frees < total_frees) {
            own_frees
        } else {
            total_frees
        };
        Err(retry_in.max(Duration::from_secs(60)))
    }

    /// How long until `program` may read more than it may now: when its allowance is spent, as
    /// [`Self::allowance`] says; else when its oldest read (or, with none, the total's) leaves the
    /// window. For a body larger than what is left.
    fn more_room_in(&self, program: B256) -> Duration {
        if let Err(retry_in) = self.allowance(program) {
            return retry_in;
        }
        let now = self.now();
        let state = self.state();
        let own = state
            .programs
            .get(&program)
            .map_or(Duration::ZERO, |p| p.spent.frees_in(now));
        let frees = if own.is_zero() {
            state.all.frees_in(now)
        } else {
            own
        };
        frees.max(Duration::from_secs(60))
    }

    /// `bytes` were read from a source of `program`.
    fn charge(&self, program: B256, bytes: u64) {
        let now = self.now();
        let mut state = self.state();
        state.all.add(now, bytes);
        Self::program(&mut state, program, now)
            .spent
            .add(now, bytes);
    }

    /// Whether `source` of `program` is read by a download expecting `expected`.
    fn source_state(&self, program: B256, source: B256, expected: Option<B256>) -> SourceState {
        let now = self.now();
        let state = self.state();
        match state
            .programs
            .get(&program)
            .and_then(|p| p.sources.get(&source))
        {
            // What it served is what is wanted now (the registry names it again).
            Some(m) if m.served.is_some() && m.served == expected => SourceState::Read,
            Some(m) if m.until > now => SourceState::Skip {
                retry_in: m.until.saturating_duration_since(now),
                served: m.served,
            },
            _ => SourceState::Read,
        }
    }

    /// The size of the body `source` of `program` last declared or served, if any.
    fn source_size(&self, program: B256, source: B256) -> Option<u64> {
        self.state()
            .programs
            .get(&program)
            .and_then(|p| p.sources.get(&source))
            .and_then(|m| m.size)
    }

    /// `source`'s record in `p`, made if there is none.
    fn source(p: &mut ProgramFetches, source: B256, now: std::time::Instant) -> &mut SourceMemory {
        if !p.sources.contains_key(&source) && p.sources.len() >= LEDGER_SOURCES {
            // A registrant that keeps listing new sources: the one due soonest goes (the byte
            // allowance bounds what the forgotten ones can cost).
            let soonest = p
                .sources
                .iter()
                .min_by_key(|(_, m)| m.until)
                .map(|(k, _)| *k);
            if let Some(k) = soonest {
                p.sources.remove(&k);
            }
        }
        p.sources.entry(source).or_insert(SourceMemory {
            failures: 0,
            until: now,
            served: None,
            size: None,
        })
    }

    /// `source` of `program` declared, or served, a body of `size` bytes.
    fn note_size(&self, program: B256, source: B256, size: u64) {
        let now = self.now();
        let mut state = self.state();
        Self::source(Self::program(&mut state, program, now), source, now).size = Some(size);
    }

    /// A read of `source` of `program` failed; `served` is the hash of the whole body it served
    /// when that was another ELF than expected, `wrong_body` whether what it served will not
    /// change by itself (another ELF, another content than declared, one over the size cap).
    fn source_failed(&self, program: B256, source: B256, wrong_body: bool, served: Option<B256>) {
        let now = self.now();
        let mut state = self.state();
        let m = Self::source(Self::program(&mut state, program, now), source, now);
        m.failures = m.failures.saturating_add(1);
        m.until = now + source_backoff(wrong_body, m.failures);
        m.served = served;
    }

    /// `source` of `program` served the expected ELF: its failures are forgotten.
    fn source_ok(&self, program: B256, source: B256) {
        let now = self.now();
        if let Some(m) = self
            .state()
            .programs
            .get_mut(&program)
            .and_then(|p| p.sources.get_mut(&source))
        {
            m.failures = 0;
            m.until = now;
            m.served = None;
        }
    }

    #[cfg(test)]
    fn advance(&self, by: Duration) {
        *self.skew.lock().unwrap() += by;
    }
}

/// One read of a source by a download, for the ledger: what it came to, and the bytes it cost. A
/// read that is dropped before it came to anything (its caller's time budget ran out while it
/// waited on the source) is a failure of the source, as a time-out of its own is.
struct SourceRead<'a> {
    bound: Option<(&'a FetchLedger, B256)>,
    source: B256,
    settled: bool,
}

impl SourceRead<'_> {
    fn failed(&mut self, wrong_body: bool, served: Option<B256>) {
        self.settled = true;
        if let Some((ledger, program)) = self.bound {
            ledger.source_failed(program, self.source, wrong_body, served);
        }
    }

    fn ok(&mut self) {
        self.settled = true;
        if let Some((ledger, program)) = self.bound {
            ledger.source_ok(program, self.source);
        }
    }

    /// Ended for the allowance, not for anything the source did.
    fn not_judged(&mut self) {
        self.settled = true;
    }

    fn size(&self, bytes: u64) {
        if let Some((ledger, program)) = self.bound {
            ledger.note_size(program, self.source, bytes);
        }
    }

    fn charge(&self, bytes: u64) {
        if let Some((ledger, program)) = self.bound {
            ledger.charge(program, bytes);
        }
    }
}

impl Drop for SourceRead<'_> {
    fn drop(&mut self) {
        if !self.settled {
            self.failed(false, None);
        }
    }
}

/// A source's key in the ledger: its storage type and URI.
fn source_key(uri: &ResolvedURI) -> B256 {
    let mut bytes = Vec::with_capacity(uri.uri.len() + 1);
    bytes.push(uri.storage_type as u8);
    bytes.extend_from_slice(uri.uri.as_bytes());
    alloy::primitives::keccak256(&bytes)
}

/// Holds `actual`, the keccak256 of bytes a storage URI served, to `expected_hash` (the registry
/// `elf_hash`, or the risc0 measurement's) and the URI's `content_hash` (when not zero). `Err` says
/// why, and whether the bytes were another ELF than `expected_hash` names (they then count in
/// [`ElfHashMismatch::served`]).
fn check_elf_hash(
    actual: B256,
    expected_hash: Option<B256>,
    content_hash: B256,
    source: &str,
) -> std::result::Result<(), (&'static str, bool)> {
    if let Some(expected) = expected_hash {
        if actual != expected {
            tracing::warn!(
                "ELF hash mismatch from {}: expected {}, got {}",
                source,
                expected,
                actual
            );
            return Err(("ELF hash mismatch", true));
        }
    }
    if content_hash != B256::ZERO && actual != content_hash {
        tracing::warn!(
            "Content hash mismatch from {}: expected {}, got {}",
            source,
            content_hash,
            actual
        );
        return Err(("content hash mismatch", false));
    }
    Ok(())
}

/// Whether `uri` is a `hemi-code://` storage URI: of the Custom type, naming contract code on the
/// chain ([`crate::hemi_code`]).
fn is_hemi_code(uri: &ResolvedURI) -> bool {
    uri.storage_type == StorageKind::Custom
        && uri
            .uri
            .starts_with(zkminer_witness::locator::HEMI_CODE_PREFIX)
}

/// Why a `hemi-code://` storage URI served no ELF: what to report, the keccak256 of bytes that
/// were another ELF than the expected hash names, and whether the endpoint failed (not the program).
struct HemiCodeMiss {
    why: String,
    served: Option<B256>,
    endpoints: bool,
}

/// What one `hemi-code://` storage URI came to.
enum HemiCodeOutcome {
    Elf(Vec<u8>),
    /// Refused without a request: no reader, a malformed locator, another chain, or a manifest
    /// remembered as invalid or as another ELF. The next `hemi-code` URI may be read.
    Skipped(HemiCodeMiss),
    /// Read, and it served no ELF. No other `hemi-code` URI is read.
    Read(HemiCodeMiss),
}

/// Reads the `hemi-code://` storage URI `uri` through `fetcher`'s reader, and holds the bytes to the
/// same hashes as any download ([`check_elf_hash`]).
async fn read_hemi_code(
    fetcher: &ElfFetcher,
    uri: &ResolvedURI,
    expected_hash: Option<B256>,
) -> HemiCodeOutcome {
    let skipped = |why: String| {
        HemiCodeOutcome::Skipped(HemiCodeMiss {
            why,
            served: None,
            endpoints: false,
        })
    };
    // Submitter-controlled, like every storage URI.
    let shown = sanitize_log(&uri.uri);
    let Some(reader) = fetcher.hemi_code() else {
        static SAID: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        if !SAID.swap(true, std::sync::atomic::Ordering::Relaxed) {
            tracing::info!(
                "A program lists an ELF stored on the chain ({shown}): set [artifacts] rpc_url to \
                 read such sources. Its other sources are tried."
            );
        }
        return skipped("a hemi-code source, skipped: [artifacts] rpc_url is not set".into());
    };
    let locator = match zkminer_witness::locator::HemiCodeLocator::parse(&uri.uri) {
        Ok(l) => l,
        Err(e) => {
            tracing::warn!("Skipping storage URI {shown}: {e}");
            return skipped(format!("a malformed hemi-code locator ({e})"));
        }
    };
    if locator.chain_id != reader.chain_id() {
        tracing::warn!(
            "Skipping storage URI {shown}: it names chain {}, not chain {}",
            locator.chain_id,
            reader.chain_id()
        );
        return skipped("a hemi-code source on another chain".into());
    }
    let expected: Vec<B256> = expected_hash
        .into_iter()
        .chain((uri.content_hash != B256::ZERO).then_some(uri.content_hash))
        .collect();
    // Known, without a read, to be another ELF than the registry names.
    let served_from = |e: &crate::hemi_code::HemiCodeError| match e {
        crate::hemi_code::HemiCodeError::OtherElf { keccak, .. }
            if expected_hash.is_some_and(|h| h != *keccak) =>
        {
            Some(*keccak)
        }
        _ => None,
    };
    if let Some(e) = reader.refused_from_memory(locator.manifest, &expected) {
        tracing::info!("Skipping storage URI {shown}: {e}");
        return HemiCodeOutcome::Skipped(HemiCodeMiss {
            why: e.to_string(),
            served: served_from(&e),
            endpoints: false,
        });
    }
    tracing::info!("Reading ELF from {shown} through {}...", reader.host());
    match reader.read(locator.manifest, &expected).await {
        Ok(elf) => match check_elf_hash(elf.keccak, expected_hash, uri.content_hash, &shown) {
            Ok(()) => {
                tracing::info!("Read ELF: {} bytes", elf.bytes.len());
                HemiCodeOutcome::Elf(elf.bytes)
            }
            Err((why, other_elf)) => HemiCodeOutcome::Read(HemiCodeMiss {
                why: why.into(),
                served: other_elf.then_some(elf.keccak),
                endpoints: false,
            }),
        },
        Err(e) => {
            tracing::warn!("Failed to read ELF from {shown}: {e}");
            HemiCodeOutcome::Read(HemiCodeMiss {
                why: e.to_string(),
                served: served_from(&e),
                endpoints: e.is_endpoints(),
            })
        }
    }
}

/// Download an ELF binary from a list of storage URIs, through `fetcher`'s network guard.
/// Tries each URI in order until one succeeds; `hemi-code://` ones first, through `[artifacts]
/// rpc_url`: those refused without a request (a malformed locator, another chain, a manifest
/// remembered as invalid or as another ELF) are passed over, and at most one is read (one
/// manifest's chunk reads per program). When nothing served and that read failed for the
/// endpoint's own reasons, the error is [`ArtifactEndpointUnavailable`] (unless another URI served
/// another ELF: [`ElfHashMismatch`]).
pub async fn download_elf(
    fetcher: &ElfFetcher,
    uris: &[ResolvedURI],
    expected_hash: Option<B256>,
) -> Result<Vec<u8>> {
    download_elf_inner(fetcher, uris, expected_hash, None).await
}

/// [`download_elf`] for `program`, before a claim: within `ledger`'s allowances, and passing over
/// the sources it remembers as failed ([`FetchLedger`]). A source whose declared content hash is
/// not `expected_hash` is passed over without a request (it cannot serve the expected ELF). When
/// the allowance stopped it, or nothing was read because every source is waiting out a failure,
/// the error is [`ElfFetchHeld`].
pub async fn download_elf_bounded(
    fetcher: &ElfFetcher,
    ledger: &FetchLedger,
    program: B256,
    uris: &[ResolvedURI],
    expected_hash: Option<B256>,
) -> Result<Vec<u8>> {
    download_elf_inner(fetcher, uris, expected_hash, Some((ledger, program))).await
}

async fn download_elf_inner(
    fetcher: &ElfFetcher,
    uris: &[ResolvedURI],
    expected_hash: Option<B256>,
    bound: Option<(&FetchLedger, B256)>,
) -> Result<Vec<u8>> {
    if uris.is_empty() {
        return Err(NoStorageUris.into());
    }

    // Cap the number of submitter-listed URIs actually tried. download_elf is on the
    // pre-claim MEASURE path (bounded by a measure-fetch timeout at the caller) and the prove path;
    // without a cap a program advertising dozens of stalling URIs burns timeout × count, pinning a
    // scarce measure-budget slot (or a prove deadline). Real programs list one or a few mirrors.
    const MAX_ELF_URIS: usize = 8;
    if uris.len() > MAX_ELF_URIS {
        tracing::warn!(
            "program lists {} storage URIs; trying only the first {} (flood protection)",
            uris.len(),
            MAX_ELF_URIS
        );
    }

    // Why the last URI tried failed, for the final error (the per-URI warnings say more).
    let mut last_failure: Option<String> = None;
    // The hashes of the bytes served that were not `expected_hash` (see [`ElfHashMismatch`]).
    let mut served_mismatch: Vec<B256> = Vec::new();
    let tried = &uris[..uris.len().min(MAX_ELF_URIS)];
    // Why the artifact endpoint failed, when the hemi-code read failed for that.
    let mut endpoint_failed: Option<String> = None;
    // Under a ledger: how long until a source it passed over is read again (the soonest), whether
    // any source was asked at all, and how long until the allowance that stopped this download
    // frees.
    let mut passed_over: Option<Duration> = None;
    let mut asked = false;
    let mut allowance_spent: Option<Duration> = None;
    for uri_info in tried.iter().filter(|u| is_hemi_code(u)) {
        let (miss, read) = match read_hemi_code(fetcher, uri_info, expected_hash).await {
            HemiCodeOutcome::Elf(elf) => return Ok(elf),
            HemiCodeOutcome::Skipped(miss) => (miss, false),
            HemiCodeOutcome::Read(miss) => (miss, true),
        };
        served_mismatch.extend(miss.served);
        if miss.endpoints {
            endpoint_failed = Some(miss.why.clone());
        }
        last_failure = Some(miss.why);
        if read {
            break;
        }
    }
    for uri_info in tried.iter().filter(|u| !is_hemi_code(u)) {
        let url = match storage_url(uri_info) {
            Ok(Some(url)) => url,
            Ok(None) => {
                tracing::debug!(
                    "Skipping Custom storage URI: {}",
                    sanitize_log(&uri_info.uri)
                );
                continue;
            }
            Err(e) => {
                tracing::warn!("Skipping storage URI {}: {e}", sanitize_log(&uri_info.uri));
                last_failure = Some(e.to_string());
                continue;
            }
        };

        // The URL string is submitter-controlled (built from a registered URI); sanitize it in
        // every log line so embedded ANSI/OSC/CRLF cannot forge or corrupt operator console output.
        let url_log = sanitize_log(&url);
        let source = source_key(uri_info);
        // The most this body may be: the size cap, and under a ledger what the program has left.
        let mut body_cap = MAX_ELF_BYTES;
        if let Some((ledger, program)) = bound {
            // Its registrant declares it to hold other bytes than the expected ELF: whatever it
            // serves fails one of the two hashes, so nothing is read.
            if let Some(expected) = expected_hash {
                if uri_info.content_hash != B256::ZERO && uri_info.content_hash != expected {
                    tracing::debug!(
                        "Not reading {url_log}: its declared content hash {} is not the expected {expected}",
                        uri_info.content_hash
                    );
                    last_failure =
                        Some("its declared content hash is not the expected ELF's".into());
                    served_mismatch.push(uri_info.content_hash);
                    continue;
                }
            }
            if let SourceState::Skip { retry_in, served } =
                ledger.source_state(program, source, expected_hash)
            {
                tracing::debug!(
                    "Not reading {url_log}: it failed before and is read again in {}s",
                    retry_in.as_secs()
                );
                passed_over = Some(passed_over.map_or(retry_in, |p| p.min(retry_in)));
                served_mismatch.extend(served);
                last_failure = Some("it failed before and is not read again yet".into());
                continue;
            }
            match ledger.allowance(program) {
                Ok(left) => body_cap = body_cap.min(left),
                Err(retry_in) => {
                    allowance_spent = Some(retry_in);
                    break;
                }
            }
            // Known to be larger than what the program may still read today: not asked for.
            if ledger
                .source_size(program, source)
                .is_some_and(|size| size > body_cap)
            {
                last_failure = Some("over the program's download allowance".into());
                allowance_spent = Some(ledger.more_room_in(program));
                continue;
            }
        }
        // What this read of the source comes to, for the ledger (nothing without one).
        let mut read = SourceRead {
            bound,
            source,
            settled: false,
        };
        asked = true;
        tracing::info!("Downloading ELF from {}...", url_log);
        // Every hop is checked by the network guard, and connects only to an address it admitted.
        let fetched = fetcher
            .client
            .get_following_redirects(&url, MAX_ELF_REDIRECTS, elf_fetch_timeout())
            .await;
        match fetched {
            Ok(mut response) => {
                if !response.status().is_success() {
                    tracing::warn!("HTTP {} from {}", response.status(), url_log);
                    last_failure = Some(format!("HTTP {}", response.status()));
                    read.failed(false, None);
                    continue;
                }
                // Reject an over-cap body up front when the server declares its size.
                if let Some(len) = response.content_length() {
                    if len > MAX_ELF_BYTES {
                        tracing::warn!(
                            "ELF at {} declares {} bytes (> {} cap) — skipping",
                            url_log,
                            len,
                            MAX_ELF_BYTES
                        );
                        last_failure = Some("over the ELF size cap".into());
                        read.failed(true, None);
                        continue;
                    }
                    // Remembered only under the cap: a size above it is more than any allowance
                    // ever leaves, so the source would never be asked again; it waits out the
                    // back-off above instead, and is then read again.
                    read.size(len);
                    // More than the program may still read today: not started. The next source
                    // may be smaller.
                    if len > body_cap {
                        tracing::warn!(
                            "ELF at {} declares {} bytes, more than its program may still \
                             download today ({}) — not read",
                            url_log,
                            len,
                            body_cap
                        );
                        last_failure = Some("over the program's download allowance".into());
                        allowance_spent = bound.map(|(l, p)| l.more_room_in(p));
                        read.not_judged();
                        continue;
                    }
                }
                // Stream the body chunk-by-chunk, enforcing the cap as we go. A
                // server that omits Content-Length (or lies about it) can't force
                // an unbounded buffer: we bail the moment the running total crosses
                // the cap, so peak memory is bounded regardless of the declared size.
                let mut elf: Vec<u8> = Vec::new();
                let mut over_cap = false;
                let mut read_err: Option<String> = None;
                loop {
                    match response.chunk().await {
                        Ok(Some(chunk)) => {
                            // Every byte read counts, whatever becomes of the body (the chunk
                            // that passes the cap included), and as it is read: a caller whose
                            // time runs out drops this read where it waits.
                            read.charge(chunk.len() as u64);
                            if elf.len() as u64 + chunk.len() as u64 > body_cap {
                                over_cap = true;
                                break;
                            }
                            elf.extend_from_slice(&chunk);
                        }
                        Ok(None) => break,
                        Err(e) => {
                            read_err = Some(e.to_string());
                            break;
                        }
                    }
                }
                if !over_cap && read_err.is_none() {
                    read.size(elf.len() as u64);
                }
                if over_cap && body_cap < MAX_ELF_BYTES {
                    tracing::warn!(
                        "ELF from {} is more than its program may still download today — \
                         stopped after {} bytes",
                        url_log,
                        elf.len()
                    );
                    last_failure = Some("over the program's download allowance".into());
                    allowance_spent = bound.map(|(l, p)| l.more_room_in(p));
                    read.not_judged();
                    continue;
                }
                if over_cap {
                    tracing::warn!(
                        "ELF from {} exceeds {} cap mid-stream — skipping",
                        url_log,
                        MAX_ELF_BYTES
                    );
                    last_failure = Some("over the ELF size cap".into());
                    read.failed(true, None);
                    continue;
                }
                if let Some(e) = read_err {
                    tracing::warn!(
                        "Failed to read response from {}: {}",
                        url_log,
                        sanitize_log(&e)
                    );
                    last_failure = Some(format!("reading the body: {}", sanitize_log(&e)));
                    read.failed(false, None);
                    continue;
                }

                // Verify the whole-ELF keccak digest against the registry `elf_hash` and the
                // per-URI content_hash. keccak256 over up to MAX_ELF_BYTES is ~1-2s of non-yielding
                // CPU, so offload it to a blocking thread (the on-disk cache read/write paths already
                // do): a large-ELF or hash-mismatch flood on this download path must not pin the async
                // runtime's worker threads. Both checks hash the SAME bytes, so compute the digest once.
                if expected_hash.is_some() || uri_info.content_hash != B256::ZERO {
                    let elf_arc = std::sync::Arc::new(std::mem::take(&mut elf));
                    let for_hash = elf_arc.clone();
                    let actual = match tokio::task::spawn_blocking(move || {
                        alloy::primitives::keccak256(for_hash.as_slice())
                    })
                    .await
                    {
                        Ok(h) => h,
                        Err(e) => {
                            tracing::warn!("ELF hashing task failed for {}: {e}", url_log);
                            continue;
                        }
                    };
                    // The closure dropped its clone, so this Arc is now sole-owner: no 256 MiB copy.
                    elf = std::sync::Arc::try_unwrap(elf_arc).unwrap_or_else(|a| (*a).clone());
                    if let Err((why, other_elf)) =
                        check_elf_hash(actual, expected_hash, uri_info.content_hash, &url_log)
                    {
                        last_failure = Some(why.into());
                        if other_elf {
                            served_mismatch.push(actual);
                        }
                        read.failed(true, other_elf.then_some(actual));
                        continue;
                    }
                }

                read.ok();
                tracing::info!("Downloaded ELF: {} bytes", elf.len());
                return Ok(elf);
            }
            Err(e) => {
                let why = sanitize_log(&e.to_string());
                tracing::warn!("Failed to download from {}: {}", url_log, why);
                last_failure = Some(why);
                read.failed(false, None);
                continue;
            }
        }
    }

    // The allowance stopped it, or no source was asked because each is waiting out a failure:
    // nothing new is known of the program. (Not when the artifact endpoint failed: that is said
    // below, and is the endpoint's.)
    if let Some(retry_in) = allowance_spent {
        return Err(ElfFetchHeld {
            retry_in,
            why: "the download allowance of the program, or of all programs, is spent for now",
        }
        .into());
    }
    if let (false, Some(retry_in), None) = (asked, passed_over, &endpoint_failed) {
        return Err(ElfFetchHeld {
            retry_in,
            why: "every source of the program failed lately and is not read again yet",
        }
        .into());
    }

    let message = match last_failure {
        Some(why) => format!(
            "Failed to download ELF from any of {} URIs (last: {why})",
            uris.len()
        ),
        None => format!("Failed to download ELF from any of {} URIs", uris.len()),
    };
    if !served_mismatch.is_empty() {
        return Err(ElfHashMismatch::new(served_mismatch, message).into());
    }
    if let Some(why) = endpoint_failed {
        return Err(ArtifactEndpointUnavailable(format!(
            "{message}; the hemi-code source could not be read: {why}"
        ))
        .into());
    }
    bail!(message)
}

#[cfg(test)]
mod security_tests {
    use super::*;

    /// The cache's headroom is its budget less what its ELFs take (other files not counted).
    #[test]
    fn the_cache_headroom_is_its_budget_less_its_elfs() {
        let dir =
            std::env::temp_dir().join(format!("zkminer-elf-room-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cache = ElfCache {
            cache_dir: dir.clone(),
        };
        let budget = ElfCache::cache_budget_bytes();
        let budget = if budget == 0 { 4 << 30 } else { budget };
        assert_eq!(cache.headroom_bytes(), budget);
        std::fs::write(dir.join("a.elf"), vec![0u8; 3000]).unwrap();
        std::fs::write(dir.join("a.elf.tmp"), vec![0u8; 5000]).unwrap();
        assert_eq!(cache.headroom_bytes(), budget - 3000);
        assert_eq!(cache.cache_dir(), dir.as_path());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pinned_elfs_are_not_evicted_by_prune() {
        use std::io::Write;
        // Unique temp cache dir for this test.
        let dir = std::env::temp_dir().join(format!("zkminer-elf-pin-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cache = ElfCache {
            cache_dir: dir.clone(),
        };

        // Three 2 MiB ELFs (6 MiB total); pin two of them.
        let ids = [
            B256::repeat_byte(0x11),
            B256::repeat_byte(0x22),
            B256::repeat_byte(0x33),
        ];
        for id in &ids {
            let mut f = std::fs::File::create(dir.join(format!("{id}.elf"))).unwrap();
            f.write_all(&vec![0u8; 2 * 1024 * 1024]).unwrap();
        }
        let _p1 = ElfPin::new(ids[0]);
        let _p2 = ElfPin::new(ids[1]);
        assert!(elf_is_pinned(&ids[0]) && elf_is_pinned(&ids[1]) && !elf_is_pinned(&ids[2]));

        // Budget 3 MiB: prune must shed down toward it, but can only evict the single UNPINNED entry.
        cache.prune_with_budget(3 * 1024 * 1024);

        assert!(
            dir.join(format!("{}.elf", ids[0])).exists(),
            "pinned ELF #1 must survive"
        );
        assert!(
            dir.join(format!("{}.elf", ids[1])).exists(),
            "pinned ELF #2 must survive"
        );
        assert!(
            !dir.join(format!("{}.elf", ids[2])).exists(),
            "unpinned ELF must be evicted"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A put's temporary file left by a killed process is removed once stale; a fresh one (a put
    /// in progress) and the cached ELFs are kept.
    #[test]
    fn stale_put_temp_files_are_swept() {
        let dir = std::env::temp_dir().join(format!("zkminer-elf-tmp-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cache = ElfCache {
            cache_dir: dir.clone(),
        };
        let id = B256::repeat_byte(0x44);
        let old = dir.join(format!(".{id}.1234.0.tmp"));
        let fresh = dir.join(format!(".{id}.1234.1.tmp"));
        let elf = dir.join(format!("{id}.elf"));
        for p in [&old, &fresh, &elf] {
            std::fs::write(p, b"\x7fELF").unwrap();
        }
        let two_hours_ago = std::time::SystemTime::now() - std::time::Duration::from_secs(7200);
        std::fs::File::options()
            .write(true)
            .open(&old)
            .unwrap()
            .set_modified(two_hours_ago)
            .unwrap();
        cache.sweep_stale_temp(std::time::Duration::from_secs(3600));
        assert!(!old.exists(), "a stale temp file was kept");
        assert!(fresh.exists() && elf.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn elf_pin_refcount_releases_on_drop() {
        let id = B256::repeat_byte(0xab);
        assert!(!elf_is_pinned(&id));
        {
            let _a = ElfPin::new(id);
            let _b = ElfPin::new(id);
            assert!(elf_is_pinned(&id), "pinned while a guard is held");
        }
        assert!(!elf_is_pinned(&id), "unpinned once all guards drop");
    }

    // The integrity-hash purge the risc0 ELF-swap binding depends on: `fetch_or_download_elf` reads
    // the cache with the (co-resolved) verified keccak, so a cached entry whose bytes do NOT match the
    // expected hash must be dropped and reported as a miss (forcing a hash-enforced re-download), while
    // a matching entry is returned. keccak256 over the genuine bytes is deterministic from the program,
    // so this never purges a correct entry.
    #[test]
    fn a_cached_elf_is_written_whole_and_an_empty_one_is_a_miss() {
        let dir = std::env::temp_dir().join(format!(
            "zkminer-elf-atomic-test-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let cache = ElfCache {
            cache_dir: dir.clone(),
        };
        let id = B256::repeat_byte(0x5a);
        cache.put(&id, b"elf-bytes").unwrap();
        assert_eq!(cache.get(&id, None).as_deref(), Some(&b"elf-bytes"[..]));
        // Only the entry is left: no temporary file.
        let names: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, vec![std::ffi::OsString::from(format!("{id}.elf"))]);
        // A torn (empty) entry is a miss, and goes.
        std::fs::write(dir.join(format!("{id}.elf")), b"").unwrap();
        assert_eq!(cache.get(&id, None), None);
        assert!(!cache.contains(&id));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cache_get_purges_on_hash_mismatch_and_returns_on_match() {
        let dir = std::env::temp_dir().join(format!(
            "zkminer-elf-hash-test-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let cache = ElfCache {
            cache_dir: dir.clone(),
        };

        let id = B256::repeat_byte(0x7e);
        let bytes = b"the-genuine-risc0-elf-bytes".to_vec();
        let good = alloy::primitives::keccak256(&bytes);
        cache.put(&id, &bytes).unwrap();

        // No expected hash -> returned unverified.
        assert_eq!(cache.get(&id, None).as_deref(), Some(bytes.as_slice()));
        // Correct hash -> returned, entry kept.
        assert_eq!(
            cache.get(&id, Some(good)).as_deref(),
            Some(bytes.as_slice())
        );
        assert!(dir.join(format!("{id}.elf")).exists());

        // Wrong hash (a swapped ELF would land here) -> miss AND the corrupt/stale entry is purged,
        // so the next fetch cannot serve the mismatching bytes and must re-download under the hash.
        let wrong = B256::repeat_byte(0xff);
        assert_eq!(cache.get(&id, Some(wrong)), None, "mismatch must be a miss");
        assert!(
            !dir.join(format!("{id}.elf")).exists(),
            "mismatching entry must be purged"
        );
        assert_eq!(cache.get(&id, None), None, "entry is gone after the purge");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// RP1: a read against a registry `elf_hash` that moved is a miss, but the bytes verified under
    /// the earlier hash stay, so a change back to it does not download them again.
    #[test]
    fn cache_get_keeping_misses_on_a_mismatch_without_purging() {
        let dir = std::env::temp_dir().join(format!(
            "zkminer-elf-keep-test-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let cache = ElfCache {
            cache_dir: dir.clone(),
        };
        let id = B256::repeat_byte(0x7f);
        let bytes = b"the-sp1-elf-under-h1".to_vec();
        let h1 = alloy::primitives::keccak256(&bytes);
        let h2 = B256::repeat_byte(0xee);
        cache.put(&id, &bytes).unwrap();
        assert_eq!(cache.get_keeping(&id, h2), None, "a mismatch is a miss");
        assert!(
            dir.join(format!("{id}.elf")).exists(),
            "and the entry stays"
        );
        assert_eq!(
            cache.get_keeping(&id, h1).as_deref(),
            Some(bytes.as_slice())
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn clean_error_text_strips_escapes_and_cuts_urls() {
        let e =
            "rpc said \u{1b}]52;c;QUJD\u{7} at https://u:pw@rpc.example/v2/KEY?k=KEY2 (\u{202e}x)";
        let out = clean_error_text(e);
        assert!(!out.chars().any(|c| c.is_control()), "{out:?}");
        assert!(!out.contains('\u{202e}'), "{out:?}");
        assert!(!out.contains("KEY") && !out.contains("u:pw"), "{out}");
        assert!(out.contains("https://rpc.example/…"), "{out}");
        // A control char between a scheme and its `://` cannot hide the URL from the redaction.
        assert!(!clean_error_text("at https\u{1b}://h/KEY").contains("KEY"));
        assert_eq!(
            redact_urls("at http://[::1]:8545/KEY down"),
            "at http://[::1]:8545/… down"
        );
        assert_eq!(redact_urls("no url here :// odd"), "no url here :// odd");
        // A path that only looks like userinfo shows no host rather than the wrong one.
        assert_eq!(
            redact_urls("at https://attacker.example/x@trusted.example/y down"),
            "at https://…/… down"
        );
    }

    #[test]
    fn clean_error_lines_keeps_lines_and_strips_escapes() {
        let e = "top\nCaused by:\n    rpc \u{1b}]52;c;QUJD\u{7}\u{1b}[2J\r\u{2066}x\u{2029} at https\u{1b}://h/KEY";
        let out = clean_error_lines(e);
        assert!(!out.chars().any(|c| c.is_control() && c != '\n'), "{out:?}");
        assert!(!out.chars().any(is_log_unsafe_format), "{out:?}");
        assert!(!out.contains("KEY"), "{out}");
        assert_eq!(out.lines().count(), 3, "{out}");
        assert!(out.contains("https://h/…"), "{out}");
    }

    #[test]
    fn sanitize_log_strips_terminal_and_bidi_and_separators() {
        // CRLF / ESC (Cc) stripped, TAB and the printable ANSI payload kept.
        assert_eq!(super::sanitize_log("a\r\nb\x1b[31mc\td"), "ab[31mc\td");
        // Bidi overrides/isolates (Cf) and line/paragraph separators (Zl/Zp) stripped.
        for bad in [
            '\u{202E}',
            '\u{2066}',
            '\u{200F}',
            '\u{061C}',
            '\u{2028}',
            '\u{2029}',
            // Invisible: zero-width, joiners, the BOM, the soft hyphen, variation selectors and
            // tag characters draw as nothing.
            '\u{200B}',
            '\u{200D}',
            '\u{2060}',
            '\u{FEFF}',
            '\u{00AD}',
            '\u{FE0F}',
            '\u{E0041}',
            '\u{E007F}',
            '\u{E0100}',
            '\u{180B}',
            '\u{206A}',
            '\u{FFF9}',
            '\u{1BCA0}',
            '\u{1D173}',
            '\u{3164}',
        ] {
            let input = format!("safe{bad}text");
            let out = super::sanitize_log(&input);
            assert_eq!(out, "safetext", "{:?} must be stripped", bad);
        }
        // Ordinary unicode (non-format) is preserved.
        assert_eq!(super::sanitize_log("café-π"), "café-π");
    }

    #[test]
    fn cache_prune_enforces_byte_budget() {
        let dir =
            std::env::temp_dir().join(format!("zkminer-elfcache-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cache = ElfCache {
            cache_dir: dir.clone(),
        };

        // Three 1000-byte ELFs = 3000 bytes total.
        for name in ["a", "b", "c"] {
            std::fs::write(dir.join(format!("{name}.elf")), vec![0u8; 1000]).unwrap();
        }

        // A budget of 2500 must leave the directory at or under budget (one file evicted).
        cache.prune_with_budget(2500);
        let remaining: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|e| e.path().extension().and_then(|x| x.to_str()) == Some("elf"))
            .collect();
        let total: u64 = remaining.iter().map(|e| e.metadata().unwrap().len()).sum();
        assert!(
            total <= 2500,
            "cache not pruned under budget: {total} bytes"
        );
        assert_eq!(
            remaining.len(),
            2,
            "exactly one oldest ELF should be evicted"
        );

        // Budget 0 = unbounded: nothing is evicted.
        for name in ["a", "b", "c"] {
            std::fs::write(dir.join(format!("{name}.elf")), vec![0u8; 1000]).unwrap();
        }
        cache.prune_with_budget(0);
        let count = std::fs::read_dir(&dir).unwrap().flatten().count();
        assert_eq!(count, 3, "budget 0 must not evict");

        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// The ELF fetch through the network guard, against servers on 127.0.0.1: refused in public mode
/// however the local address is named or reached, served in developer mode. A public-mode fetch that
/// is served needs a public address, so those tests stage a lookup whose public answers then connect
/// to loopback (zkminer-netguard's `test-util` seam, which only test builds have).
#[cfg(test)]
mod fetch_tests {
    use super::*;
    use std::collections::HashMap;
    use std::net::IpAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use zkminer_netguard::{ClientOptions, Lookup, LookupFuture};

    const ELF: &[u8] = b"\x7fELF-guest-bytes";

    /// A server on 127.0.0.1 that answers every request with `reply(port)` and counts requests.
    struct Server {
        port: u16,
        hits: Arc<AtomicUsize>,
    }

    fn serve(reply: impl Fn(u16) -> Vec<u8> + Send + 'static) -> Server {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let hits = Arc::new(AtomicUsize::new(0));
        let counted = hits.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { return };
                let mut head = Vec::new();
                let mut buf = [0u8; 1024];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => head.extend_from_slice(&buf[..n]),
                    }
                }
                counted.fetch_add(1, Ordering::SeqCst);
                let _ = stream.write_all(&reply(port));
            }
        });
        Server { port, hits }
    }

    fn elf_server() -> Server {
        serve(|_| {
            let mut r = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                ELF.len()
            )
            .into_bytes();
            r.extend_from_slice(ELF);
            r
        })
    }

    fn redirect_server(to: String) -> Server {
        serve(move |_| {
            format!(
                "HTTP/1.1 302 Found\r\nLocation: {to}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
            .into_bytes()
        })
    }

    fn http(uri: String) -> ResolvedURI {
        ResolvedURI {
            storage_type: StorageKind::HTTP,
            uri,
            content_hash: B256::ZERO,
        }
    }

    fn hits(s: &Server) -> usize {
        s.hits.load(Ordering::SeqCst)
    }

    /// This host's real policy and the system resolver, as the miner runs.
    fn real(mode: NetMode) -> ElfFetcher {
        ElfFetcher::new(&NetPolicy::new(mode, Vec::new()).unwrap()).unwrap()
    }

    /// Whether a public-mode failure is the guard refusing for want of a router's time exceeded
    /// (a host whose network drops them, e.g. a hosted CI runner): the test cannot check what it
    /// is for there. It says so and passes; under `ZKMINER_CI_STRICT=1` it fails unless
    /// `ZKMINER_CI_ALLOW_SKIP` names `time-exceeded` (the netguard crate's rule).
    fn no_time_exceeded_here(err: &str) -> bool {
        if !err.contains("no router past") || !err.contains("silence is not taken as far") {
            return false;
        }
        // Only silence: every near-hop refusal in the text has probes that all went unanswered
        // (zkminer_netguard::nearhop::only_silence), and the text holds no other near-hop
        // refusal (one per "could not tell how near") and no address judged near ("on its own
        // network"), so a false-near regression or a misread time exceeded still fails.
        let marker = "silence is not taken as far (";
        let parts: Vec<&str> = err.split(marker).collect();
        let silent = parts[1..]
            .iter()
            .all(|counts| zkminer_netguard::nearhop::only_silence(&format!("{marker}{counts}")));
        if !silent
            || err.matches("could not tell how near").count() != parts.len() - 1
            || err.contains("on its own network")
        {
            return false;
        }
        let strict = std::env::var("ZKMINER_CI_STRICT").ok().as_deref() == Some("1");
        let allowed = std::env::var("ZKMINER_CI_ALLOW_SKIP")
            .unwrap_or_default()
            .split(',')
            .any(|t| t.trim() == "time-exceeded");
        if strict && !allowed {
            panic!(
                "SKIPPED under ZKMINER_CI_STRICT=1 (not in ZKMINER_CI_ALLOW_SKIP): [time-exceeded] no router's time exceeded reaches this host: {err}"
            );
        }
        eprintln!("SKIPPED: [time-exceeded] no router's time exceeded reaches this host: {err}");
        true
    }

    /// The skip takes a refusal whose probes all went unanswered, and no other: not a misread
    /// time exceeded, and not a name one of whose addresses was judged near.
    #[test]
    fn only_silent_refusals_skip_the_real_download_tests() {
        use zkminer_netguard::nearhop::{rule, Obs, ProbeOutcome, Verdict};
        use zkminer_netguard::Denied;
        let addr: std::net::SocketAddr = "1.1.1.1:443".parse().unwrap();
        let o = |ttl, outcome| Obs {
            ttl,
            outcome,
            local: None,
        };
        let refusal = |obs: &[Obs]| match rule(addr.ip(), 2, obs) {
            Verdict::NoEvidence(why) => Denied::NearCheckFailed { addr, hops: 2, why },
            v => panic!("{v:?}"),
        };
        let quiet = refusal(&[o(2, ProbeOutcome::TimedOut), o(3, ProbeOutcome::TimedOut)]);
        let misread = refusal(&[
            o(2, ProbeOutcome::TimedOut),
            o(3, ProbeOutcome::Unreachable),
        ]);
        let near = Denied::NearHop {
            addr,
            hops: 2,
            what: "it answered a probe of 1 hop".into(),
        };
        let name = |refused: Vec<Denied>| {
            Denied::NoAdmittedAddress {
                host: "example.org".into(),
                refused,
            }
            .to_string()
        };
        assert!(no_time_exceeded_here(&quiet.to_string()));
        assert!(no_time_exceeded_here(&name(vec![
            quiet.clone(),
            quiet.clone()
        ])));
        assert!(!no_time_exceeded_here(&misread.to_string()));
        assert!(!no_time_exceeded_here(&name(vec![quiet.clone(), near])));
        assert!(!no_time_exceeded_here(&name(vec![quiet, misread])));
    }

    /// A lookup that answers from a table.
    struct Staged(HashMap<&'static str, Vec<IpAddr>>);

    impl Lookup for Staged {
        fn lookup(&self, host: &str) -> LookupFuture {
            let r =
                self.0.get(host).cloned().ok_or_else(|| {
                    std::io::Error::new(std::io::ErrorKind::NotFound, "no such name")
                });
            Box::pin(async move { r })
        }
    }

    fn staged() -> Arc<Staged> {
        Arc::new(Staged(HashMap::from([
            ("elfs.example.com", vec!["93.184.216.34".parse().unwrap()]),
            ("rebind.example.com", vec!["127.0.0.1".parse().unwrap()]),
        ])))
    }

    /// Public mode over this host's real facts, names from [`staged`], and every admitted (public)
    /// address connected to on loopback (so the near-hop probe, which would find loopback near,
    /// is a fake that finds every address far; no probe goes to the staged public addresses).
    fn public_via_loopback() -> ElfFetcher {
        let policy = NetPolicy::new(NetMode::Public, Vec::new())
            .unwrap()
            .with_near_probe(zkminer_netguard::FixedProbe::far());
        let map: zkminer_netguard::ConnectMap = Arc::new(|_| IpAddr::from([127, 0, 0, 1]));
        let client = zkminer_netguard::guarded_client_for_test(
            &policy,
            staged(),
            map,
            ClientOptions::default(),
        )
        .unwrap();
        ElfFetcher::from_client(client)
    }

    #[tokio::test]
    async fn public_mode_refuses_local_storage_uris_without_connecting() {
        let server = elf_server();
        let fetcher = real(NetMode::Public);
        assert_eq!(fetcher.mode(), NetMode::Public);
        let p = server.port;
        for uri in [
            format!("http://127.0.0.1:{p}/guest.elf"),
            format!("http://localhost:{p}/guest.elf"),
            format!("http://LocalHost:{p}/guest.elf"),
            format!("http://localhost.:{p}/guest.elf"),
            format!("http://foo.localhost:{p}/guest.elf"),
            format!("http://[::1]:{p}/guest.elf"),
            format!("http://[::ffff:127.0.0.1]:{p}/guest.elf"),
            format!("http://2130706433:{p}/guest.elf"),
            format!("http://0x7f.0.0.1:{p}/guest.elf"),
            format!("http://127.1:{p}/guest.elf"),
            format!("http://user@127.0.0.1:{p}/guest.elf"),
            "http://169.254.169.254/latest/meta-data/".to_string(),
            "http://metadata.google.internal/computeMetadata/v1/".to_string(),
        ] {
            let e = download_elf(&fetcher, &[http(uri.clone())], None)
                .await
                .expect_err(&uri);
            assert!(
                format!("{e:#}").contains("refused by the network guard"),
                "{uri}: {e:#}"
            );
        }
        assert_eq!(hits(&server), 0, "a refused URI was connected to");
    }

    /// A redirect from one local URL to another: refused at the first hop when that is local, and at
    /// the redirect when the first hop is public, with the local target never connected to.
    #[tokio::test]
    async fn a_redirect_to_a_local_url_is_refused_in_public_mode() {
        let target = elf_server();
        let t = target.port;
        for to in [
            format!("http://127.0.0.1:{t}/guest.elf"),
            format!("http://localhost:{t}/guest.elf"),
            format!("http://[::1]:{t}/guest.elf"),
            format!("http://rebind.example.com:{t}/guest.elf"),
        ] {
            let first = redirect_server(to.clone());
            // A local first hop: nothing is connected to at all.
            let local = format!("http://127.0.0.1:{}/start", first.port);
            let e = download_elf(&real(NetMode::Public), &[http(local)], None)
                .await
                .unwrap_err();
            assert!(
                format!("{e:#}").contains("refused by the network guard"),
                "{e:#}"
            );
            assert_eq!(hits(&first), 0);
            // A public first hop that redirects to the local URL: the redirect is refused.
            let public = format!("http://elfs.example.com:{}/start", first.port);
            let e = download_elf(&public_via_loopback(), &[http(public)], None)
                .await
                .unwrap_err();
            assert!(
                format!("{e:#}").contains("refused by the network guard"),
                "{to}: {e:#}"
            );
            assert_eq!(hits(&first), 1, "{to}: the public hop was reached");
        }
        assert_eq!(hits(&target), 0, "a local redirect target was connected to");
    }

    /// DNS rebinding: a public-looking name whose answer is loopback.
    #[tokio::test]
    async fn a_name_that_resolves_to_loopback_is_refused() {
        let server = elf_server();
        let uri = format!("http://rebind.example.com:{}/guest.elf", server.port);
        let e = download_elf(&public_via_loopback(), &[http(uri)], None)
            .await
            .unwrap_err();
        assert!(
            format!("{e:#}").contains("resolves to no admitted address"),
            "{e:#}"
        );
        assert_eq!(hits(&server), 0);
    }

    /// The allowed case: a public store is fetched, and its bytes still checked against the hashes.
    #[tokio::test]
    async fn a_public_store_is_served_in_public_mode_and_hash_checked() {
        let server = elf_server();
        let uri = http(format!("http://elfs.example.com:{}/guest.elf", server.port));
        let fetcher = public_via_loopback();
        let good = alloy::primitives::keccak256(ELF);
        assert_eq!(
            download_elf(&fetcher, std::slice::from_ref(&uri), Some(good))
                .await
                .unwrap(),
            ELF
        );
        let e = download_elf(
            &fetcher,
            std::slice::from_ref(&uri),
            Some(B256::repeat_byte(1)),
        )
        .await
        .unwrap_err();
        assert!(format!("{e:#}").contains("ELF hash mismatch"), "{e:#}");
        // The hash of what was served instead is carried, for a caller to recognise old bytes.
        assert_eq!(
            e.downcast_ref::<ElfHashMismatch>()
                .map(|m| m.served.clone()),
            Some(vec![good])
        );
        let mut wrong_content = uri.clone();
        wrong_content.content_hash = B256::repeat_byte(2);
        let e = download_elf(&fetcher, &[wrong_content], None)
            .await
            .unwrap_err();
        assert!(format!("{e:#}").contains("content hash mismatch"), "{e:#}");
        assert!(e.downcast_ref::<ElfHashMismatch>().is_none());
        assert_eq!(hits(&server), 3);
    }

    #[tokio::test]
    async fn dev_mode_serves_local_storage_uris_and_their_redirects() {
        let server = elf_server();
        let fetcher = real(NetMode::DevPrivate);
        assert_eq!(fetcher.mode(), NetMode::DevPrivate);
        let p = server.port;
        for uri in [
            format!("http://127.0.0.1:{p}/guest.elf"),
            format!("http://localhost:{p}/guest.elf"),
        ] {
            assert_eq!(
                download_elf(&fetcher, &[http(uri.clone())], None)
                    .await
                    .unwrap_or_else(|e| panic!("{uri}: {e:#}")),
                ELF
            );
        }
        let first = redirect_server(format!("http://127.0.0.1:{p}/guest.elf"));
        let start = format!("http://127.0.0.1:{}/start", first.port);
        assert_eq!(
            download_elf(&fetcher, &[http(start)], None).await.unwrap(),
            ELF
        );
        assert_eq!((hits(&first), hits(&server)), (1, 3));
        // Developer mode turns off the destination checks only: other schemes stay refused.
        let e = download_elf(&fetcher, &[http("file:///etc/passwd".into())], None)
            .await
            .unwrap_err();
        assert!(
            format!("{e:#}").contains("refused by the network guard"),
            "{e:#}"
        );
    }

    /// A body of `n` bytes, declared or not (a server that names no length).
    fn body_server(n: usize, declare: bool) -> Server {
        serve(move |_| {
            let head = if declare {
                format!("HTTP/1.1 200 OK\r\nContent-Length: {n}\r\nConnection: close\r\n\r\n")
            } else {
                "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_string()
            };
            let mut r = head.into_bytes();
            r.extend(std::iter::repeat_n(b'x', n));
            r
        })
    }

    fn local(s: &Server) -> ResolvedURI {
        http(format!("http://127.0.0.1:{}/guest.elf", s.port))
    }

    fn held(e: &anyhow::Error) -> Duration {
        e.downcast_ref::<ElfFetchHeld>()
            .unwrap_or_else(|| panic!("not held: {e:#}"))
            .retry_in
    }

    /// A source that served another ELF is not read again until its back-off ends, and what it
    /// served is still reported; a download with nothing left to read is held, not failed. The
    /// back-off doubles, and ends at once when the registry names the bytes the source serves.
    #[tokio::test]
    async fn a_source_that_served_another_elf_is_not_read_again_until_its_back_off_ends() {
        let (wrong, good) = (elf_server(), body_server(40, true));
        let fetcher = real(NetMode::DevPrivate);
        let ledger = FetchLedger::default();
        let program = B256::repeat_byte(7);
        let served = alloy::primitives::keccak256(ELF);
        let expected = alloy::primitives::keccak256([b'x'; 40]);
        let get = |uris: Vec<ResolvedURI>, expected: B256| {
            let (fetcher, ledger) = (&fetcher, &ledger);
            async move { download_elf_bounded(fetcher, ledger, program, &uris, Some(expected)).await }
        };

        // Read once: another ELF.
        let e = get(vec![local(&wrong)], expected).await.unwrap_err();
        let m = e.downcast_ref::<ElfHashMismatch>().expect("another ELF");
        assert_eq!(m.served, vec![served]);
        assert_eq!(hits(&wrong), 1);
        // Asked again at once (the next strike, another job of the program): nothing is read.
        let e = get(vec![local(&wrong)], expected).await.unwrap_err();
        assert_eq!(held(&e), Duration::from_secs(600).min(held(&e)));
        assert!(held(&e) > Duration::from_secs(590), "{e:#}");
        assert_eq!(hits(&wrong), 1);
        // Another source of the program is read, and the first is not: the bytes come from the
        // second, and the first's are still reported if that fails too.
        assert_eq!(
            get(vec![local(&wrong), local(&good)], expected)
                .await
                .unwrap(),
            vec![b'x'; 40]
        );
        assert_eq!((hits(&wrong), hits(&good)), (1, 1));
        let e = get(vec![local(&wrong), local(&good)], B256::repeat_byte(9))
            .await
            .unwrap_err();
        let m = e.downcast_ref::<ElfHashMismatch>().expect("another ELF");
        assert_eq!(m.served, vec![served, expected]);
        assert_eq!((hits(&wrong), hits(&good)), (1, 2));
        // Its back-off over, it is read again, fails again, and waits twice as long.
        ledger.advance(Duration::from_secs(601));
        let e = get(vec![local(&wrong)], expected).await.unwrap_err();
        assert!(e.downcast_ref::<ElfHashMismatch>().is_some(), "{e:#}");
        assert_eq!(hits(&wrong), 2);
        let e = get(vec![local(&wrong)], expected).await.unwrap_err();
        assert!(held(&e) > Duration::from_secs(1190), "{e:#}");
        assert_eq!(hits(&wrong), 2);
        // The registry names what it serves (a change back): read at once, and forgotten.
        assert_eq!(get(vec![local(&wrong)], served).await.unwrap(), ELF);
        assert_eq!(hits(&wrong), 3);
        assert_eq!(get(vec![local(&wrong)], served).await.unwrap(), ELF);
        assert_eq!(hits(&wrong), 4);
        // A download that is not bounded reads every source every time, as before.
        for n in 5..7 {
            let e = download_elf(&fetcher, &[local(&wrong)], Some(expected))
                .await
                .unwrap_err();
            assert!(e.downcast_ref::<ElfHashMismatch>().is_some(), "{e:#}");
            assert_eq!(hits(&wrong), n);
        }
    }

    /// A source whose registrant declares other content than the expected ELF is never asked.
    #[tokio::test]
    async fn a_source_declared_to_hold_other_bytes_is_not_requested() {
        let server = elf_server();
        let fetcher = real(NetMode::DevPrivate);
        let ledger = FetchLedger::default();
        let declared = B256::repeat_byte(3);
        let uri = ResolvedURI {
            content_hash: declared,
            ..local(&server)
        };
        let e = download_elf_bounded(
            &fetcher,
            &ledger,
            B256::repeat_byte(7),
            std::slice::from_ref(&uri),
            Some(alloy::primitives::keccak256(ELF)),
        )
        .await
        .unwrap_err();
        let m = e
            .downcast_ref::<ElfHashMismatch>()
            .expect("reported as other bytes");
        assert_eq!(m.served, vec![declared]);
        assert_eq!(hits(&server), 0);
        // With no expected hash the declared one is all there is to hold the bytes to: asked.
        let e = download_elf_bounded(&fetcher, &ledger, B256::repeat_byte(7), &[uri], None)
            .await
            .unwrap_err();
        assert!(format!("{e:#}").contains("content hash mismatch"), "{e:#}");
        assert_eq!(hits(&server), 1);
    }

    /// A program's sources serve at most its allowance in a day, whole bodies or not, and the
    /// download is then held until its reads leave the window; other programs are not held.
    #[tokio::test]
    async fn a_program_downloads_at_most_its_allowance_in_a_day() {
        let fetcher = real(NetMode::DevPrivate);
        // 100 bytes a program, plenty in all.
        let ledger = FetchLedger::with_allowances(100, 10_000, 0);
        let (a, b) = (B256::repeat_byte(1), B256::repeat_byte(2));
        let wrong = B256::repeat_byte(9);
        let sources: Vec<Server> = (0..4).map(|_| body_server(40, true)).collect();
        let uris: Vec<ResolvedURI> = sources.iter().map(local).collect();
        // Two bodies of 40 are read (80); the third declares more than the 20 left and is not
        // read, nor is the fourth.
        let e = download_elf_bounded(&fetcher, &ledger, a, &uris, Some(wrong))
            .await
            .unwrap_err();
        let wait = held(&e);
        assert!(wait > Duration::from_secs(23 * 3600), "{e:#}");
        let read: Vec<usize> = sources.iter().map(hits).collect();
        // The declared length is read from the response's head: the request was made, no body.
        assert_eq!(read, vec![1, 1, 1, 1]);
        assert_eq!(ledger.state().programs[&a].spent.bytes, 80);
        // Their sizes are known now: asked again, the two too large for what is left get no
        // request at all (the two that served another ELF are waiting out their failure).
        let e = download_elf_bounded(&fetcher, &ledger, a, &uris, Some(wrong))
            .await
            .unwrap_err();
        assert!(held(&e) > Duration::from_secs(23 * 3600), "{e:#}");
        assert_eq!(
            sources.iter().map(hits).collect::<Vec<_>>(),
            vec![1, 1, 1, 1]
        );
        // A server that declares no length is cut off at what is left, and that is counted.
        let undeclared = body_server(4_000, false);
        let e = download_elf_bounded(&fetcher, &ledger, a, &[local(&undeclared)], Some(wrong))
            .await
            .unwrap_err();
        assert!(held(&e) > Duration::from_secs(23 * 3600), "{e:#}");
        assert!(ledger.state().programs[&a].spent.bytes >= 100);
        // Spent: nothing more is asked of any source of the program.
        let before = hits(&undeclared);
        let e = download_elf_bounded(&fetcher, &ledger, a, &[local(&undeclared)], Some(wrong))
            .await
            .unwrap_err();
        assert!(held(&e) > Duration::from_secs(23 * 3600), "{e:#}");
        assert_eq!(hits(&undeclared), before);
        // Another program has its own allowance.
        let fresh = body_server(40, true);
        assert_eq!(
            download_elf_bounded(&fetcher, &ledger, b, &[local(&fresh)], None)
                .await
                .unwrap()
                .len(),
            40
        );
        // A day on, the program's reads have left the window.
        ledger.advance(FETCH_WINDOW + Duration::from_secs(1));
        assert_eq!(
            download_elf_bounded(&fetcher, &ledger, a, &[local(&fresh)], None)
                .await
                .unwrap()
                .len(),
            40
        );
    }

    /// With the allowance of all programs spent, a program still reads its floor, and no more.
    #[tokio::test]
    async fn a_spent_total_leaves_each_program_its_floor() {
        let fetcher = real(NetMode::DevPrivate);
        // 100 a program, 60 in all, a floor of 50.
        let ledger = FetchLedger::with_allowances(100, 60, 50);
        let server = body_server(40, true);
        let get = |program: u8| {
            let (fetcher, ledger, uri) = (&fetcher, &ledger, local(&server));
            async move {
                download_elf_bounded(fetcher, ledger, B256::repeat_byte(program), &[uri], None)
                    .await
            }
        };
        // 40, then 40 more: the total (60) is passed by the second, which its 20 left and the
        // program's floor both allow.
        get(1).await.unwrap();
        get(2).await.unwrap();
        // The total is spent. A third program reads its floor (40 of 50) and then no more, and
        // the first two have theirs behind them.
        get(3).await.unwrap();
        for program in [1, 2, 3] {
            let e = get(program).await.unwrap_err();
            assert!(held(&e) > Duration::from_secs(23 * 3600), "{e:#}");
        }
        assert_eq!(
            hits(&server),
            3,
            "a body known to be over what is left is not asked for"
        );
        // Without a floor the third program would have been held at once.
        let ledger = FetchLedger::with_allowances(100, 80, 0);
        for program in [1, 2] {
            download_elf_bounded(
                &fetcher,
                &ledger,
                B256::repeat_byte(program),
                &[local(&server)],
                None,
            )
            .await
            .unwrap();
        }
        let e = download_elf_bounded(
            &fetcher,
            &ledger,
            B256::repeat_byte(3),
            &[local(&server)],
            None,
        )
        .await
        .unwrap_err();
        assert!(held(&e) > Duration::from_secs(23 * 3600), "{e:#}");
    }

    /// A source that once declares a body over the size cap waits out its back-off (10 minutes)
    /// and is then asked again, as any refused source is: the size it declared is not remembered,
    /// so it does not read as over the program's download allowance for the rest of the process.
    #[tokio::test]
    async fn a_source_that_declared_too_large_a_body_is_asked_again_after_its_back_off() {
        let fetcher = real(NetMode::DevPrivate);
        let ledger = FetchLedger::default();
        let program = B256::repeat_byte(5);
        let answered = Arc::new(AtomicUsize::new(0));
        let seen = answered.clone();
        // The first answer declares one byte over the cap (and sends no body); the next ones
        // serve 40 bytes.
        let server = serve(move |_| {
            if seen.fetch_add(1, Ordering::SeqCst) == 0 {
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    MAX_ELF_BYTES + 1
                )
                .into_bytes()
            } else {
                let mut r =
                    b"HTTP/1.1 200 OK\r\nContent-Length: 40\r\nConnection: close\r\n\r\n".to_vec();
                r.extend_from_slice(&[b'x'; 40]);
                r
            }
        });
        let uris = [local(&server)];
        let get = || download_elf_bounded(&fetcher, &ledger, program, &uris, None);
        let e = get().await.unwrap_err();
        assert!(format!("{e:#}").contains("over the ELF size cap"), "{e:#}");
        assert_eq!(hits(&server), 1);
        // Within its back-off it is not asked.
        let e = get().await.unwrap_err();
        assert!(held(&e) <= Duration::from_secs(600), "{e:#}");
        assert_eq!(hits(&server), 1);
        // Once it is over, the source is asked again, and what it serves now is read.
        ledger.advance(Duration::from_secs(601));
        assert_eq!(get().await.unwrap(), vec![b'x'; 40]);
        assert_eq!(hits(&server), 2);
    }

    /// A read its caller gave up on (the measure path's time budget) is a failure of the source
    /// like a time-out of its own, and the bytes it read are counted.
    #[tokio::test]
    async fn a_read_dropped_by_its_caller_is_remembered() {
        use std::io::{Read, Write};
        // Sends a head and 10 bytes of a body it says is 1,000 long, then stalls.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let mut held = Vec::new();
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { return };
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\nConnection: close\r\n\r\n0123456789",
                );
                let _ = stream.flush();
                held.push(stream);
            }
        });
        let fetcher = real(NetMode::DevPrivate);
        let ledger = FetchLedger::default();
        let program = B256::repeat_byte(7);
        let uri = http(format!("http://127.0.0.1:{port}/guest.elf"));
        let stalled = tokio::time::timeout(
            Duration::from_secs(3),
            download_elf_bounded(&fetcher, &ledger, program, std::slice::from_ref(&uri), None),
        )
        .await;
        assert!(stalled.is_err(), "the caller's budget ends it");
        assert_eq!(ledger.state().programs[&program].spent.bytes, 10);
        assert!(matches!(
            ledger.source_state(program, source_key(&uri), None),
            SourceState::Skip { served: None, .. }
        ));
        let e = download_elf_bounded(&fetcher, &ledger, program, &[uri], None)
            .await
            .unwrap_err();
        assert!(held(&e) <= Duration::from_secs(60), "{e:#}");
    }

    /// The back-offs: a minute doubling to six hours for a failure that may be the network's, ten
    /// minutes doubling to a day for a body that will not change by itself. A success forgets.
    #[test]
    fn a_source_backs_off_longer_with_each_failure_in_a_row() {
        let mins = |wrong, n| source_backoff(wrong, n).as_secs() / 60;
        assert_eq!(
            (1..=11).map(|n| mins(false, n)).collect::<Vec<_>>(),
            vec![1, 2, 4, 8, 16, 32, 64, 128, 256, 360, 360]
        );
        assert_eq!(
            (1..=10).map(|n| mins(true, n)).collect::<Vec<_>>(),
            vec![10, 20, 40, 80, 160, 320, 640, 1280, 1440, 1440]
        );
        assert_eq!(
            source_backoff(false, u32::MAX),
            Duration::from_secs(6 * 3600)
        );

        let ledger = FetchLedger::default();
        let (program, source) = (B256::repeat_byte(1), B256::repeat_byte(2));
        assert_eq!(
            ledger.source_state(program, source, None),
            SourceState::Read
        );
        ledger.source_failed(program, source, false, None);
        assert!(matches!(
            ledger.source_state(program, source, None),
            SourceState::Skip { served: None, .. }
        ));
        ledger.advance(Duration::from_secs(61));
        assert_eq!(
            ledger.source_state(program, source, None),
            SourceState::Read
        );
        ledger.source_failed(program, source, false, None);
        ledger.advance(Duration::from_secs(61));
        assert!(
            matches!(
                ledger.source_state(program, source, None),
                SourceState::Skip { .. }
            ),
            "the second failure in a row waits two minutes"
        );
        ledger.source_ok(program, source);
        assert_eq!(
            ledger.source_state(program, source, None),
            SourceState::Read
        );
        // Other programs' sources are their own, the same URI included.
        ledger.source_failed(program, source, true, Some(B256::repeat_byte(5)));
        assert_eq!(
            ledger.source_state(B256::repeat_byte(9), source, None),
            SourceState::Read
        );
    }

    /// The ledger stays bounded however many programs and sources a requester lists.
    #[test]
    fn the_ledger_is_bounded() {
        let ledger = FetchLedger::default();
        let id = |n: usize| B256::from(alloy::primitives::U256::from(n));
        for n in 0..LEDGER_PROGRAMS + 50 {
            ledger.source_failed(id(n), id(1), true, None);
        }
        assert!(ledger.state().programs.len() <= LEDGER_PROGRAMS);
        for n in 0..LEDGER_SOURCES + 50 {
            ledger.source_failed(id(0), id(n), true, None);
        }
        assert!(ledger.state().programs[&id(0)].sources.len() <= LEDGER_SOURCES);
        // A day's reads of one program are a bounded list too.
        for _ in 0..10_000 {
            ledger.charge(id(0), 1);
        }
        assert!(ledger.state().programs[&id(0)].spent.reads.len() <= 2);
        assert_eq!(ledger.state().programs[&id(0)].spent.bytes, 10_000);
    }

    #[test]
    fn content_ids_name_only_content_on_a_fixed_gateway() {
        let uri = |kind, s: &str| ResolvedURI {
            storage_type: kind,
            uri: s.into(),
            content_hash: B256::ZERO,
        };
        let cid = "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi";
        assert_eq!(
            storage_url(&uri(StorageKind::IPFS, cid)).unwrap().unwrap(),
            format!("https://ipfs.io/ipfs/{cid}")
        );
        assert_eq!(
            storage_url(&uri(StorageKind::IPFS, &format!("ipfs://{cid}/guest.elf")))
                .unwrap()
                .unwrap(),
            format!("https://ipfs.io/ipfs/{cid}/guest.elf")
        );
        let ar = "bNbA3TEQVL60xlgCcqdz4ZPHFZ711cZ3hmkpGttDt_U";
        assert_eq!(
            storage_url(&uri(StorageKind::Arweave, ar))
                .unwrap()
                .unwrap(),
            format!("https://arweave.net/{ar}")
        );
        for bad in [
            "@127.0.0.1/x",
            "x@localhost",
            "../../admin",
            "QmNotACid",
            "bafy?x=1",
            &format!("{cid}/../../x"),
            &format!("{cid}#x"),
            &format!("{cid}/a%2f.."),
        ] {
            assert!(
                storage_url(&uri(StorageKind::IPFS, bad)).is_err(),
                "ipfs {bad}"
            );
            assert!(
                storage_url(&uri(StorageKind::Arweave, bad)).is_err(),
                "arweave {bad}"
            );
        }
        assert_eq!(
            storage_url(&uri(StorageKind::Custom, "anything")).unwrap(),
            None
        );
        assert_eq!(
            storage_url(&uri(StorageKind::HTTP, "http://x/"))
                .unwrap()
                .as_deref(),
            Some("http://x/")
        );
    }

    #[tokio::test]
    async fn a_malformed_content_id_is_skipped_without_a_request() {
        let uri = ResolvedURI {
            storage_type: StorageKind::IPFS,
            uri: "@127.0.0.1:8080/x".into(),
            content_hash: B256::ZERO,
        };
        let e = download_elf(&real(NetMode::DevPrivate), &[uri], None)
            .await
            .unwrap_err();
        assert!(format!("{e:#}").contains("not an IPFS CID"), "{e:#}");
    }

    /// A real ELF from a public https URL, downloaded as the miner downloads one in public mode:
    /// the name resolved over DNS-over-HTTPS, every address vetted (the kernel's route with the
    /// port, the near-hop probe) right before the pinned connection.
    #[tokio::test]
    #[ignore = "needs the network"]
    async fn a_real_elf_downloads_in_public_mode() {
        let fetcher = real(NetMode::Public);
        let elf = match download_elf(
            &fetcher,
            &[http(
                "https://busybox.net/downloads/binaries/1.35.0-x86_64-linux-musl/busybox".into(),
            )],
            None,
        )
        .await
        {
            Ok(elf) => elf,
            Err(e) if no_time_exceeded_here(&format!("{e:#}")) => return,
            Err(e) => panic!("a public ELF downloads: {e:#}"),
        };
        assert_eq!(&elf[..4], b"\x7fELF");
        eprintln!("downloaded {} bytes of ELF in public mode", elf.len());
    }

    /// The stores the redirect handling was written for, for real, in public mode: neither redirect
    /// stays on the host asked for (Arweave to a subdomain of its own, GitHub to its asset host).
    #[tokio::test]
    #[ignore = "needs the network"]
    async fn real_stores_that_redirect_across_hosts_are_followed() {
        let fetcher = real(NetMode::Public);
        for url in [
            "https://arweave.net/bNbA3TEQVL60xlgCcqdz4ZPHFZ711cZ3hmkpGttDt_U",
            "https://github.com/risc0/risc0/releases/download/v1.0.0/cargo-risczero-x86_64-unknown-linux-gnu.tgz",
        ] {
            let response = match fetcher
                .client
                .get_following_redirects(url, MAX_ELF_REDIRECTS, Duration::from_secs(60))
                .await
            {
                Ok(response) => response,
                Err(e) if no_time_exceeded_here(&e.to_string()) => return,
                Err(e) => panic!("{url}: {e}"),
            };
            assert!(response.status().is_success(), "{url}: {}", response.status());
            assert_ne!(
                response.url().host_str(),
                reqwest::Url::parse(url).unwrap().host_str(),
                "{url} no longer redirects"
            );
        }
    }
}

/// `hemi-code://` storage URIs in [`download_elf`], against a stub node.
#[cfg(test)]
mod hemi_code_fetch_tests {
    use super::*;
    use crate::hemi_code::test_node::{publish, start, Node, SAFE};
    use crate::hemi_code::HemiCodeReader;
    use alloy::primitives::{keccak256, Address};
    use std::io::{Read, Write};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    const CHAIN: u64 = 743111;

    fn guest(seed: u8) -> Vec<u8> {
        let mut b = b"\x7fELF".to_vec();
        b.extend((0..5_000u32).map(|i| (i as u8).wrapping_mul(7).wrapping_add(seed)));
        b
    }

    fn hemi(manifest: Address, chain: u64) -> ResolvedURI {
        ResolvedURI {
            storage_type: StorageKind::Custom,
            uri: zkminer_witness::locator::HemiCodeLocator {
                chain_id: chain,
                manifest,
            }
            .to_uri(),
            content_hash: B256::ZERO,
        }
    }

    /// An HTTP server on loopback serving `body`, counting requests.
    fn http_server(body: Vec<u8>) -> (ResolvedURI, Arc<AtomicUsize>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let hits = Arc::new(AtomicUsize::new(0));
        let counted = hits.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { return };
                let mut head = Vec::new();
                let mut buf = [0u8; 1024];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => head.extend_from_slice(&buf[..n]),
                    }
                }
                counted.fetch_add(1, Ordering::SeqCst);
                let mut r = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                )
                .into_bytes();
                r.extend_from_slice(&body);
                let _ = stream.write_all(&r);
            }
        });
        let uri = ResolvedURI {
            storage_type: StorageKind::HTTP,
            uri: format!("http://127.0.0.1:{port}/guest.elf"),
            content_hash: B256::ZERO,
        };
        (uri, hits)
    }

    /// Developer mode (the HTTP servers are on loopback), reading hemi-code through `node`.
    async fn fetcher(node: &Arc<Mutex<Node>>) -> ElfFetcher {
        let policy = NetPolicy::new(NetMode::DevPrivate, Vec::new()).unwrap();
        let reader = HemiCodeReader::new(&start(node.clone()).await, CHAIN, 1000, 1 << 20).unwrap();
        ElfFetcher::new(&policy).unwrap().with_hemi_code(reader)
    }

    /// A hemi-code source is read before the URIs listed ahead of it, and the bytes are held to the
    /// registry hash and the URI's content hash like any download's.
    #[tokio::test]
    async fn a_hemi_code_source_is_read_first() {
        let node = Node::new(CHAIN);
        let elf = guest(1);
        let m = publish(&node, SAFE, "a", &elf, 2_000);
        let (http, hits) = http_server(guest(2));
        let f = fetcher(&node).await;
        let mut on_chain = hemi(m, CHAIN);
        on_chain.content_hash = keccak256(&elf);
        let got = download_elf(&f, &[http, on_chain], Some(keccak256(&elf)))
            .await
            .unwrap();
        assert_eq!(got, elf);
        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "the HTTP source was not needed"
        );
    }

    /// A hemi-code source that serves nothing leaves the program's other URIs to serve it.
    #[tokio::test]
    async fn the_other_sources_serve_when_hemi_code_does_not() {
        let node = Node::new(CHAIN);
        let elf = guest(3);
        let (http, hits) = http_server(elf.clone());
        let f = fetcher(&node).await;
        // Not published.
        let got = download_elf(&f, &[hemi(Address::repeat_byte(5), CHAIN), http], None)
            .await
            .unwrap();
        assert_eq!(got, elf);
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    /// Without `[artifacts] rpc_url` (or for another chain) a hemi-code source is skipped, and the
    /// error says why when nothing else served.
    #[tokio::test]
    async fn a_hemi_code_source_is_skipped_without_a_reader_or_on_another_chain() {
        let node = Node::new(CHAIN);
        let m = publish(&node, SAFE, "b", &guest(4), 2_000);
        let plain =
            ElfFetcher::new(&NetPolicy::new(NetMode::DevPrivate, Vec::new()).unwrap()).unwrap();
        let e = download_elf(&plain, &[hemi(m, CHAIN)], None)
            .await
            .unwrap_err();
        assert!(
            format!("{e:#}").contains("[artifacts] rpc_url is not set"),
            "{e:#}"
        );

        let f = fetcher(&node).await;
        let e = download_elf(&f, &[hemi(m, 43111)], None).await.unwrap_err();
        assert!(format!("{e:#}").contains("another chain"), "{e:#}");
        assert!(node.lock().unwrap().code_reads.is_empty());

        // Malformed: refused by the locator's byte-exact syntax, without a read.
        let mut bad = hemi(m, CHAIN);
        bad.uri = bad
            .uri
            .to_uppercase()
            .replace("HEMI-CODE://", "hemi-code://");
        let e = download_elf(&f, &[bad], None).await.unwrap_err();
        assert!(
            format!("{e:#}").contains("malformed hemi-code locator"),
            "{e:#}"
        );
        assert!(node.lock().unwrap().code_reads.is_empty());
    }

    /// Bytes of another ELF than the registry names count in [`ElfHashMismatch::served`], read or
    /// remembered. One hemi-code source is read per download; a manifest remembered as another ELF
    /// is passed over without a request, so the next one is read the next time.
    #[tokio::test]
    async fn another_elf_is_reported_as_served_and_one_manifest_is_read_per_download() {
        let node = Node::new(CHAIN);
        let (first, second) = (guest(6), guest(7));
        let m = publish(&node, SAFE, "c", &first, 2_000);
        let n = publish(&node, SAFE, "d", &second, 2_000);
        let f = fetcher(&node).await;
        let registry = B256::repeat_byte(0xee);
        let uris = [hemi(m, CHAIN), hemi(n, CHAIN)];
        let reads = || node.lock().unwrap().code_reads.clone();
        let served = |e: anyhow::Error| {
            e.downcast::<ElfHashMismatch>()
                .expect("a hash mismatch")
                .served
        };

        let e = download_elf(&f, &uris, Some(registry)).await.unwrap_err();
        assert_eq!(served(e), vec![keccak256(&first)]);
        assert!(!reads().contains(&n), "only the first manifest is read");
        assert_eq!(reads().len(), 4, "the manifest and its 3 chunks");

        let e = download_elf(&f, &uris, Some(registry)).await.unwrap_err();
        assert_eq!(served(e), vec![keccak256(&first), keccak256(&second)]);
        assert_eq!(
            reads().iter().filter(|a| **a == m).count(),
            1,
            "the first is not read again"
        );
        assert_eq!(reads().len(), 8);

        let e = download_elf(&f, &uris, Some(registry)).await.unwrap_err();
        assert_eq!(served(e), vec![keccak256(&first), keccak256(&second)]);
        assert_eq!(reads().len(), 8, "both refused from memory");
    }

    /// A malformed locator, or one for another chain, is passed over without a request, and the next
    /// hemi-code source is read.
    #[tokio::test]
    async fn a_malformed_or_foreign_locator_does_not_hide_the_next_one() {
        let node = Node::new(CHAIN);
        let elf = guest(8);
        let m = publish(&node, SAFE, "e", &elf, 2_000);
        let f = fetcher(&node).await;
        let mut bad = hemi(m, CHAIN);
        bad.uri.push('/');
        let got = download_elf(&f, &[bad, hemi(m, 43111), hemi(m, CHAIN)], None)
            .await
            .unwrap();
        assert_eq!(got, elf);
    }

    /// When the artifact endpoint fails and nothing else serves, the error says it is the
    /// endpoint's ([`ArtifactEndpointUnavailable`]), so the program is not counted against.
    #[tokio::test]
    async fn an_endpoint_failure_is_typed_as_the_endpoints() {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let reader = HemiCodeReader::new(
            &format!("http://127.0.0.1:{port}/v1/s3cr3t"),
            CHAIN,
            1000,
            1 << 20,
        )
        .unwrap();
        let policy = NetPolicy::new(NetMode::DevPrivate, Vec::new()).unwrap();
        let f = ElfFetcher::new(&policy).unwrap().with_hemi_code(reader);
        let (http, _) = http_server(b"not found".to_vec());
        let mut http = http;
        // Serves other bytes than its content hash: a failure of the program's, after the endpoint's.
        http.content_hash = B256::repeat_byte(3);
        let e = download_elf(&f, &[hemi(Address::repeat_byte(4), CHAIN), http], None)
            .await
            .unwrap_err();
        let msg = format!("{e:#}");
        assert!(
            e.downcast_ref::<ArtifactEndpointUnavailable>().is_some(),
            "{msg}"
        );
        assert!(
            msg.contains("127.0.0.1") && !msg.contains("s3cr3t"),
            "{msg}"
        );
        // A program-side failure of the hemi-code source is not the endpoint's.
        let node = Node::new(CHAIN);
        let e = download_elf(
            &fetcher(&node).await,
            &[hemi(Address::repeat_byte(4), CHAIN)],
            None,
        )
        .await
        .unwrap_err();
        assert!(
            e.downcast_ref::<ArtifactEndpointUnavailable>().is_none(),
            "{e:#}"
        );
        assert!(format!("{e:#}").contains("no manifest"), "{e:#}");
    }
}
