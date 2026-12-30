//! The `[witness]`, `[retention]` and `[broker]` sections (docs/witness-construction-jobs.md §19).
//!
//! These sections reject unknown keys. Endpoints, provider keys, the artifact endpoint and the
//! capability configurations live in the broker's own config file (`[broker] config`), which only the
//! broker reads: the miner never holds a provider key.

use std::path::PathBuf;

use alloy_primitives::Address;
use serde::{Deserialize, Serialize};
use zkminer_witness::envelope::{
    DEFAULT_MAX_WITNESS_BYTES, HARD_MAX_BUILDER_MEMORY_BYTES, HARD_MAX_BUILDER_SECONDS,
    HARD_MAX_WITNESS_BYTES, MAX_REQUEST_BYTES,
};

/// The most estimated DA bytes an operator may allow a fulfil (the lower no-stall equilibrium cap).
pub const MAX_FULFIL_DA_CAP_BYTES: u64 = 8_500;
/// The longest an exchange rate may be configured to stay valid.
pub const MAX_RATE_VALIDITY_SECS: i64 = 31 * 24 * 3600;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SandboxModeConfig {
    /// Namespaces, a separate uid and an nftables floor (needs `zkminer witness setup` as root).
    #[default]
    System,
    /// Landlock + seccomp + delegated cgroup under the miner's uid; no kernel egress floor.
    Rootless,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum BuilderPolicy {
    #[default]
    Any,
    /// Only builder ids signed in the builder registry (Phase 2).
    Attested,
}

/// Clamps for the builder-side limits a job declares (§7.1); the code's hard ceilings still apply.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct BuilderClamps {
    pub fuel: u64,
    pub memory_bytes: u64,
    pub seconds: u32,
    pub fetches: u32,
    pub fetch_bytes: u64,
    pub request_bytes: u32,
    pub response_bytes: u32,
}

impl Default for BuilderClamps {
    fn default() -> Self {
        Self {
            fuel: 20_000_000_000,
            memory_bytes: 512 << 20,
            seconds: 120,
            fetches: 1_024,
            fetch_bytes: 256 << 20,
            request_bytes: MAX_REQUEST_BYTES,
            response_bytes: 32 << 20,
        }
    }
}

/// Clamps for probation callers (§17.3; open admission only).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ProbationClamps {
    pub max_artifact_bytes: u64,
    pub seconds: u32,
}

impl Default for ProbationClamps {
    fn default() -> Self {
        Self {
            max_artifact_bytes: 1 << 20,
            seconds: 30,
        }
    }
}

/// Operator unit prices for the simulation cost in the reservation (§17.2), in HEMI.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnitPrices {
    pub cpu_second_hemi: f64,
    pub gib_hour_retained_hemi: f64,
    pub provider_overage_unit_hemi: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct WitnessConfig {
    pub enabled: bool,
    pub sandbox_mode: SandboxModeConfig,
    /// Allowlisted callers (the Phase-1 admission mode).
    pub callers: Vec<Address>,
    /// Serve non-allowlisted callers through the lanes of §17.3 (Phase 2; refused for now).
    pub open_admission: bool,
    pub builders: BuilderPolicy,
    pub max_witness_bytes: u64,
    /// Host maximum for `maxGuestCycles`; derived from the enabled cards when unset. One setting,
    /// read in the job's unit (docs/witness-construction-jobs.md §7.1): risc0's sized cycles, and
    /// SP1's proving-cost units for an `sp1.groth16.v1` job.
    pub max_guest_cycles: Option<u64>,
    pub builder_clamps: BuilderClamps,
    pub probation_clamps: ProbationClamps,
    pub fulfil_da_cap_bytes: u64,
    pub da_backlog_hold_bytes: u64,
    /// HEMI per ETH, operator-set; never read from an on-chain pool (§17.2).
    pub hemi_per_eth: Option<f64>,
    /// RFC 3339 expiry of `hemi_per_eth`, at most 31 days ahead. Both are read when the miner
    /// starts: a renewal takes a restart (no witness job is admitted once it has passed).
    pub hemi_per_eth_expires: Option<String>,
    pub k: f64,
    pub unit_prices: Option<UnitPrices>,
    pub credit_c: f64,
    pub copy_rate_threshold: f64,
    /// Non-secret; lets `artifact publish` refuse the prover key.
    pub prover_address: Option<Address>,
    /// The builder runner binary (default: `zkminer-witness-builder` next to the zkminer binary).
    pub builder_binary: Option<PathBuf>,
    /// The CPU risc0 worker used for the sandboxed execute (default: `zkminer-prove-risc0-cpu` next
    /// to the zkminer binary).
    pub execute_binary: Option<PathBuf>,
    /// Memory cap for one sandboxed execute (risc0's executor peaks at several GiB).
    pub execute_memory_bytes: u64,
    /// The SP1 worker used for the sandboxed execute of SP1 jobs (default: `zkminer-prove-sp1`
    /// next to the zkminer binary).
    pub sp1_execute_binary: Option<PathBuf>,
    /// Memory cap for one sandboxed SP1 execute: SP1's gas pass holds trace chunks of up to
    /// ~2 GiB each, a few at once, beside the guest's own memory.
    pub sp1_execute_memory_bytes: u64,
}

/// `[witness] sp1_execute_memory_bytes` by default.
pub const DEFAULT_SP1_EXECUTE_MEMORY_BYTES: u64 = 16 << 30;

impl Default for WitnessConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            sandbox_mode: SandboxModeConfig::System,
            callers: Vec::new(),
            open_admission: false,
            builders: BuilderPolicy::Any,
            max_witness_bytes: DEFAULT_MAX_WITNESS_BYTES,
            max_guest_cycles: None,
            builder_clamps: BuilderClamps::default(),
            probation_clamps: ProbationClamps::default(),
            fulfil_da_cap_bytes: 2_048,
            da_backlog_hold_bytes: 2_500_000,
            hemi_per_eth: None,
            hemi_per_eth_expires: None,
            k: 1.5,
            unit_prices: None,
            credit_c: 0.05,
            copy_rate_threshold: 0.5,
            prover_address: None,
            builder_binary: None,
            execute_binary: None,
            execute_memory_bytes: 10 << 30,
            sp1_execute_binary: None,
            sp1_execute_memory_bytes: DEFAULT_SP1_EXECUTE_MEMORY_BYTES,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetentionConfig {
    /// The store root (its own filesystem recommended); created by `zkminer witness init-store`.
    pub dir: PathBuf,
    /// The store's UUID, printed by `zkminer witness init-store`. Required: a store is never created
    /// implicitly, so an unmounted disk reads as unavailable rather than empty (§15.2).
    pub store_uuid: String,
    #[serde(default = "default_quota")]
    pub quota_bytes: u64,
    #[serde(default = "default_quota_inodes")]
    pub quota_inodes: u64,
    /// The most bytes one caller's cached bundles may hold in the store (§15.2), once the runtime
    /// passes it to the store. At least `witness.max_witness_bytes` + 1 MiB: a share smaller than
    /// one bundle (its `W` and the record's allowance) would refuse every bundle at publication,
    /// after its whole simulation.
    #[serde(default = "default_per_caller")]
    pub per_caller_bytes: u64,
    /// Free space kept on the store's filesystem, in percent of its size.
    #[serde(default = "default_free_floor_pct")]
    pub free_floor_pct: f64,
    /// Segment scratch for proving (non-tmpfs, distinct from the store and the lock journal).
    pub segment_dir: PathBuf,
    #[serde(default)]
    pub require_dedicated_mount: bool,
    #[serde(default)]
    pub allow_any_filesystem: bool,
}

fn default_quota() -> u64 {
    20 << 30
}
fn default_quota_inodes() -> u64 {
    1_000_000
}
fn default_per_caller() -> u64 {
    2 << 30
}
fn default_free_floor_pct() -> f64 {
    5.0
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrokerSection {
    /// The broker's config file: endpoints, roles, provider keys, the artifact endpoint, egress and
    /// DNS settings. Only the broker reads it.
    pub config: PathBuf,
    /// The broker binary (default: `zkminer-witness-broker` next to the zkminer binary).
    #[serde(default)]
    pub binary: Option<PathBuf>,
    #[serde(default = "default_broker_memory")]
    pub memory_bytes: u64,
}

fn default_broker_memory() -> u64 {
    1 << 30
}

/// Validation failures of the witness sections; every problem is reported, not just the first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessConfigErrors(pub Vec<String>);

impl std::fmt::Display for WitnessConfigErrors {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "invalid witness configuration: {}", self.0.join("; "))
    }
}

impl std::error::Error for WitnessConfigErrors {}

/// Whether one of the directories `a` and `b` is, or is inside, the other: as named (on Windows
/// ignoring case, as its file systems do) and, where both exist, with links resolved. `validate`
/// runs as serving starts, so that is checked on the directories then.
fn dirs_overlap(a: &std::path::Path, b: &std::path::Path) -> bool {
    let fold = |p: &std::path::Path| {
        if cfg!(windows) {
            PathBuf::from(p.to_string_lossy().to_lowercase())
        } else {
            p.to_path_buf()
        }
    };
    let nested = |a: &std::path::Path, b: &std::path::Path| {
        let (a, b) = (fold(a), fold(b));
        a.starts_with(&b) || b.starts_with(&a)
    };
    nested(a, b)
        || matches!(
            (std::fs::canonicalize(a), std::fs::canonicalize(b)),
            (Ok(a), Ok(b)) if nested(&a, &b)
        )
}

/// Checks the witness sections. Always checks ranges; when `enabled`, also requires everything
/// witness serving needs (§10.3: a retention store, a broker, an unexpired rate, unit prices).
/// `now_unix` is the current time in seconds.
pub fn validate(
    w: &WitnessConfig,
    retention: Option<&RetentionConfig>,
    broker: Option<&BrokerSection>,
    now_unix: i64,
) -> Result<(), WitnessConfigErrors> {
    let mut e = Vec::new();
    if w.max_witness_bytes == 0 || w.max_witness_bytes > HARD_MAX_WITNESS_BYTES {
        e.push(format!(
            "witness.max_witness_bytes must be in 1..={HARD_MAX_WITNESS_BYTES}"
        ));
    }
    let c = &w.builder_clamps;
    if c.memory_bytes > HARD_MAX_BUILDER_MEMORY_BYTES {
        e.push(format!("witness.builder_clamps.memory_bytes above the hard ceiling {HARD_MAX_BUILDER_MEMORY_BYTES}"));
    }
    if c.seconds > HARD_MAX_BUILDER_SECONDS {
        e.push(format!(
            "witness.builder_clamps.seconds above the hard ceiling {HARD_MAX_BUILDER_SECONDS}"
        ));
    }
    if c.request_bytes > MAX_REQUEST_BYTES {
        e.push(format!(
            "witness.builder_clamps.request_bytes above {MAX_REQUEST_BYTES}"
        ));
    }
    if w.fulfil_da_cap_bytes == 0 || w.fulfil_da_cap_bytes > MAX_FULFIL_DA_CAP_BYTES {
        e.push(format!(
            "witness.fulfil_da_cap_bytes must be in 1..={MAX_FULFIL_DA_CAP_BYTES}"
        ));
    }
    if !(w.k.is_finite() && w.k > 0.0) {
        e.push("witness.k must be positive".into());
    }
    if !(w.credit_c.is_finite() && w.credit_c > 0.0 && w.credit_c <= 1.0) {
        e.push("witness.credit_c must be in (0, 1]".into());
    }
    if !(w.copy_rate_threshold.is_finite() && (0.0..=1.0).contains(&w.copy_rate_threshold)) {
        e.push("witness.copy_rate_threshold must be in [0, 1]".into());
    }
    if w.open_admission {
        e.push(
            "witness.open_admission is not available in this release (allowlist mode only)".into(),
        );
    }
    if w.builders == BuilderPolicy::Attested {
        e.push("witness.builders = \"attested\" is not available in this release".into());
    }
    if let Some(r) = retention {
        if !(r.free_floor_pct.is_finite() && (0.0..100.0).contains(&r.free_floor_pct)) {
            e.push("retention.free_floor_pct must be in [0, 100)".into());
        }
        if r.per_caller_bytes > r.quota_bytes {
            e.push("retention.per_caller_bytes above retention.quota_bytes".into());
        }
        // One bundle: its `W` and the room its record is given (the store's
        // `BUNDLE_JSON_ALLOWANCE`, 1 MiB).
        let one_bundle = w.max_witness_bytes.saturating_add(1 << 20);
        if r.per_caller_bytes < one_bundle {
            e.push(format!(
                "retention.per_caller_bytes must be at least witness.max_witness_bytes + 1 MiB \
                 ({one_bundle}): a smaller share refuses every bundle"
            ));
        }
        if dirs_overlap(&r.segment_dir, &r.dir) {
            e.push("retention.segment_dir must be distinct from retention.dir".into());
        }
    }
    if w.enabled {
        if retention.is_none() {
            e.push("witness serving needs a [retention] section".into());
        }
        if broker.is_none() {
            e.push("witness serving needs a [broker] section".into());
        }
        if w.callers.is_empty() {
            e.push("witness.callers is empty: allowlist mode would serve no one".into());
        }
        if w.unit_prices.is_none() {
            e.push("witness serving needs witness.unit_prices".into());
        }
        if let Some(p) = &w.unit_prices {
            for (name, v) in [
                ("cpu_second_hemi", p.cpu_second_hemi),
                ("gib_hour_retained_hemi", p.gib_hour_retained_hemi),
                ("provider_overage_unit_hemi", p.provider_overage_unit_hemi),
            ] {
                if !(v.is_finite() && v >= 0.0) {
                    e.push(format!(
                        "witness.unit_prices.{name} must be a non-negative number"
                    ));
                }
            }
        }
        match (w.hemi_per_eth, w.hemi_per_eth_expires.as_deref()) {
            (Some(r), Some(exp)) => {
                if let Err(m) = rate_plausible(r) {
                    e.push(m);
                }
                match rate_expiry(exp) {
                    Ok(t) if t <= now_unix => {
                        e.push("witness.hemi_per_eth_expires has passed".into())
                    }
                    Ok(t) if t - now_unix > MAX_RATE_VALIDITY_SECS => {
                        e.push("witness.hemi_per_eth_expires is more than 31 days ahead".into())
                    }
                    Ok(_) => {}
                    Err(m) => e.push(m),
                }
            }
            _ => e.push(
                "witness serving needs witness.hemi_per_eth and witness.hemi_per_eth_expires"
                    .into(),
            ),
        }
    }
    if e.is_empty() {
        Ok(())
    } else {
        Err(WitnessConfigErrors(e))
    }
}

/// The plausible range of `hemi_per_eth` (HEMI one ETH buys): a rate outside it is refused, as a
/// scale typed wrong. The likely mistake is a thousands separator: TOML reads `30.000` (thirty
/// thousand as many locales write it) as 30.0, and every ETH cost would be valued 1,000x too low.
pub const HEMI_PER_ETH_MIN: f64 = 100.0;
pub const HEMI_PER_ETH_MAX: f64 = 100_000_000.0;

/// Whether `rate` is a plausible `hemi_per_eth` (see [`HEMI_PER_ETH_MIN`]); the error names the
/// key, the range and the likely mistake.
pub fn rate_plausible(rate: f64) -> Result<(), String> {
    if !(rate.is_finite() && rate > 0.0) {
        return Err(format!(
            "witness.hemi_per_eth must be a positive number of HEMI per ETH (got {rate})"
        ));
    }
    if !(HEMI_PER_ETH_MIN..=HEMI_PER_ETH_MAX).contains(&rate) {
        return Err(format!(
            "witness.hemi_per_eth = {rate} HEMI per ETH is outside the plausible 100 to \
             100,000,000 (how many HEMI one ETH buys). A thousands separator is read as a decimal \
             point (30.000 is thirty): write the number without one, e.g. 30000 or 30_000"
        ));
    }
    Ok(())
}

/// Parses `hemi_per_eth_expires` (RFC 3339) to unix seconds.
pub fn rate_expiry(s: &str) -> Result<i64, String> {
    chrono::DateTime::parse_from_rfc3339(s)
        .map(|t| t.timestamp())
        .map_err(|_| "witness.hemi_per_eth_expires is not an RFC 3339 timestamp".to_string())
}

/// The HEMI/ETH rate pair as the Keccak STARK ids price with it, whether witness serving is on or
/// not, checked when the miner starts (`now_unix`): `(rate, expiry)`, `None` when neither key is
/// set, and an error naming the key when only one is set, the rate is not plausible
/// ([`rate_plausible`]), the expiry is not an RFC 3339 timestamp, or it is more than
/// [`MAX_RATE_VALIDITY_SECS`] ahead. An expiry already passed is returned as it is: the claim gate
/// holds hash claims on it.
pub fn rate_pair(w: &WitnessConfig, now_unix: i64) -> Result<Option<(f64, i64)>, String> {
    match (w.hemi_per_eth, w.hemi_per_eth_expires.as_deref()) {
        (None, None) => Ok(None),
        (Some(_), None) => Err(
            "witness.hemi_per_eth is set without witness.hemi_per_eth_expires: set both (the \
             expiry an RFC 3339 timestamp at most 31 days ahead)"
                .into(),
        ),
        (None, Some(_)) => {
            Err("witness.hemi_per_eth_expires is set without witness.hemi_per_eth: set both".into())
        }
        (Some(rate), Some(exp)) => {
            rate_plausible(rate)?;
            let t = rate_expiry(exp).map_err(|_| {
                format!(
                    "witness.hemi_per_eth_expires = {exp:?} is not an RFC 3339 timestamp (a date \
                     and a time with its offset, e.g. \"2027-01-31T00:00:00Z\")"
                )
            })?;
            if t.saturating_sub(now_unix) > MAX_RATE_VALIDITY_SECS {
                return Err(format!(
                    "witness.hemi_per_eth_expires = {exp:?} is more than 31 days ahead: set the \
                     rate's expiry at most 31 days from now, and renew both before it passes"
                ));
            }
            Ok(Some((rate, t)))
        }
    }
}

/// One line per effective setting, for the startup log (§19). No secrets live in these sections.
pub fn effective_summary(
    w: &WitnessConfig,
    retention: Option<&RetentionConfig>,
    broker: Option<&BrokerSection>,
) -> String {
    let c = &w.builder_clamps;
    let mut s = format!(
        "witness: enabled={} sandbox_mode={:?} callers={} open_admission={} builders={:?} max_witness_bytes={} \
         max_guest_cycles={} clamps(fuel={} memory={} seconds={} fetches={} fetch_bytes={} request={} response={}) \
         fulfil_da_cap_bytes={} da_backlog_hold_bytes={} hemi_per_eth={} expires={} k={} credit_c={} \
         copy_rate_threshold={} execute_memory_bytes={} sp1_execute_memory_bytes={}",
        w.enabled,
        w.sandbox_mode,
        w.callers.len(),
        w.open_admission,
        w.builders,
        w.max_witness_bytes,
        w.max_guest_cycles.map_or("host-derived".to_string(), |v| v.to_string()),
        c.fuel,
        c.memory_bytes,
        c.seconds,
        c.fetches,
        c.fetch_bytes,
        c.request_bytes,
        c.response_bytes,
        w.fulfil_da_cap_bytes,
        w.da_backlog_hold_bytes,
        w.hemi_per_eth.map_or("unset".to_string(), |v| v.to_string()),
        w.hemi_per_eth_expires.as_deref().unwrap_or("unset"),
        w.k,
        w.credit_c,
        w.copy_rate_threshold,
        w.execute_memory_bytes,
        w.sp1_execute_memory_bytes,
    );
    if let Some(r) = retention {
        s.push_str(&format!(
            "; retention: dir={} store_uuid={} quota_bytes={} quota_inodes={} per_caller_bytes={} free_floor_pct={} \
             segment_dir={} require_dedicated_mount={} allow_any_filesystem={}",
            r.dir.display(),
            r.store_uuid,
            r.quota_bytes,
            r.quota_inodes,
            r.per_caller_bytes,
            r.free_floor_pct,
            r.segment_dir.display(),
            r.require_dedicated_mount,
            r.allow_any_filesystem
        ));
    }
    if let Some(b) = broker {
        s.push_str(&format!(
            "; broker: config={} memory_bytes={}",
            b.config.display(),
            b.memory_bytes
        ));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_800_000_000;

    fn enabled() -> (WitnessConfig, RetentionConfig, BrokerSection) {
        let w = WitnessConfig {
            enabled: true,
            callers: vec![Address::repeat_byte(1)],
            hemi_per_eth: Some(30_000.0),
            hemi_per_eth_expires: Some(
                chrono::DateTime::from_timestamp(NOW + 7 * 86_400, 0)
                    .unwrap()
                    .to_rfc3339(),
            ),
            unit_prices: Some(UnitPrices {
                cpu_second_hemi: 0.001,
                gib_hour_retained_hemi: 0.01,
                provider_overage_unit_hemi: 0.0001,
            }),
            ..Default::default()
        };
        let r = RetentionConfig {
            dir: "/srv/retention".into(),
            store_uuid: "00000000-0000-0000-0000-000000000000".into(),
            quota_bytes: default_quota(),
            quota_inodes: default_quota_inodes(),
            per_caller_bytes: default_per_caller(),
            free_floor_pct: 5.0,
            segment_dir: "/srv/segments".into(),
            require_dedicated_mount: false,
            allow_any_filesystem: false,
        };
        let b = BrokerSection {
            config: "/etc/zkminer/broker.toml".into(),
            binary: None,
            memory_bytes: 1 << 30,
        };
        (w, r, b)
    }

    #[test]
    fn defaults_are_disabled_and_valid() {
        let w = WitnessConfig::default();
        assert!(!w.enabled);
        assert_eq!(w.max_witness_bytes, 32 << 20);
        assert_eq!(validate(&w, None, None, NOW), Ok(()));
    }

    #[test]
    fn enabled_needs_everything() {
        let (w, r, b) = enabled();
        assert_eq!(validate(&w, Some(&r), Some(&b), NOW), Ok(()));
        let errs = validate(
            &WitnessConfig {
                enabled: true,
                ..Default::default()
            },
            None,
            None,
            NOW,
        )
        .unwrap_err();
        for needle in [
            "[retention]",
            "[broker]",
            "callers",
            "unit_prices",
            "hemi_per_eth",
        ] {
            assert!(
                errs.0.iter().any(|m| m.contains(needle)),
                "{needle}: {errs}"
            );
        }
    }

    #[test]
    fn rate_expiry_bounds() {
        let (mut w, r, b) = enabled();
        w.hemi_per_eth_expires = Some(
            chrono::DateTime::from_timestamp(NOW - 1, 0)
                .unwrap()
                .to_rfc3339(),
        );
        assert!(validate(&w, Some(&r), Some(&b), NOW)
            .unwrap_err()
            .to_string()
            .contains("passed"));
        w.hemi_per_eth_expires = Some(
            chrono::DateTime::from_timestamp(NOW + 32 * 86_400, 0)
                .unwrap()
                .to_rfc3339(),
        );
        assert!(validate(&w, Some(&r), Some(&b), NOW)
            .unwrap_err()
            .to_string()
            .contains("31 days"));
        w.hemi_per_eth_expires = Some("next tuesday".into());
        assert!(validate(&w, Some(&r), Some(&b), NOW)
            .unwrap_err()
            .to_string()
            .contains("RFC 3339"));
    }

    /// Thirty thousand written with a thousands separator, `30.000`, is the float 30.0 to TOML: a
    /// rate 1,000x too low, which made every ETH cost of a hash or witness job look 1,000x
    /// cheaper. A rate outside the plausible 100 to 100,000,000 is refused, saying why, for hash
    /// jobs and for witness serving.
    #[test]
    fn a_rate_written_with_a_thousands_separator_is_refused() {
        #[derive(serde::Deserialize)]
        struct Rate {
            hemi_per_eth: f64,
        }
        let typed: Rate = toml::from_str("hemi_per_eth = 30.000").unwrap();
        assert_eq!(typed.hemi_per_eth, 30.0);
        let exp = chrono::DateTime::from_timestamp(NOW + 86_400, 0)
            .unwrap()
            .to_rfc3339();
        let at = |rate: f64| WitnessConfig {
            hemi_per_eth: Some(rate),
            hemi_per_eth_expires: Some(exp.clone()),
            ..WitnessConfig::default()
        };
        let e = rate_pair(&at(typed.hemi_per_eth), NOW).unwrap_err();
        assert!(
            e.contains("outside the plausible 100 to 100,000,000") && e.contains("30000"),
            "{e}"
        );
        assert!(rate_pair(&at(30_000.0), NOW).is_ok());
        assert!(rate_pair(&at(HEMI_PER_ETH_MIN), NOW).is_ok());
        assert!(rate_pair(&at(HEMI_PER_ETH_MAX), NOW).is_ok());
        assert!(rate_pair(&at(HEMI_PER_ETH_MAX * 10.0), NOW).is_err());
        // Witness serving refuses it too.
        let (mut w, r, b) = enabled();
        w.hemi_per_eth = Some(30.0);
        let errs = validate(&w, Some(&r), Some(&b), NOW).unwrap_err();
        assert!(errs.to_string().contains("outside the plausible"), "{errs}");
    }

    /// The pair the Keccak STARK ids price with is checked whether witness serving is on or not:
    /// at most 31 days ahead, an expiry that does not parse named as such (not as "unset"), a rate
    /// without its expiry refused; a passed expiry is the gate's to hold on.
    #[test]
    fn the_rate_pair_is_checked_with_witness_serving_off() {
        let at = |secs: i64| {
            Some(
                chrono::DateTime::from_timestamp(NOW + secs, 0)
                    .unwrap()
                    .to_rfc3339(),
            )
        };
        let w = |rate: Option<f64>, exp: Option<String>| WitnessConfig {
            enabled: false,
            hemi_per_eth: rate,
            hemi_per_eth_expires: exp,
            ..WitnessConfig::default()
        };
        assert_eq!(rate_pair(&w(None, None), NOW), Ok(None));
        assert_eq!(
            rate_pair(&w(Some(30_000.0), at(86_400)), NOW),
            Ok(Some((30_000.0, NOW + 86_400)))
        );
        assert_eq!(
            rate_pair(&w(Some(30_000.0), at(-1)), NOW),
            Ok(Some((30_000.0, NOW - 1)))
        );
        let refused = |c: WitnessConfig, needle: &str| {
            let e = rate_pair(&c, NOW).unwrap_err();
            assert!(e.contains(needle), "{needle}: {e}");
        };
        refused(w(Some(30_000.0), at(60 * 86_400)), "more than 31 days");
        refused(
            w(Some(30_000.0), Some("2027-01-31".into())),
            "\"2027-01-31\" is not an RFC 3339 timestamp",
        );
        refused(
            w(Some(30_000.0), None),
            "without witness.hemi_per_eth_expires",
        );
        refused(w(None, at(86_400)), "without witness.hemi_per_eth");
        refused(w(Some(0.0), at(86_400)), "positive");
        refused(w(Some(f64::NAN), at(86_400)), "positive");
    }

    #[test]
    fn ranges_and_phase_2_options_are_refused() {
        let (mut w, mut r, b) = enabled();
        w.fulfil_da_cap_bytes = 9_000;
        w.max_witness_bytes = HARD_MAX_WITNESS_BYTES + 1;
        w.builder_clamps.seconds = 301;
        w.open_admission = true;
        w.builders = BuilderPolicy::Attested;
        r.segment_dir = "/srv/retention/segments".into();
        let errs = validate(&w, Some(&r), Some(&b), NOW).unwrap_err();
        assert_eq!(errs.0.len(), 6, "{errs}");
    }

    /// A caller's share must hold one whole bundle: `W` at `max_witness_bytes` and 1 MiB for its
    /// record.
    #[test]
    fn a_per_caller_share_below_one_bundle_is_refused() {
        let (w, mut r, b) = enabled();
        r.per_caller_bytes = w.max_witness_bytes + (1 << 20);
        validate(&w, Some(&r), Some(&b), NOW).unwrap();
        r.per_caller_bytes -= 1;
        let errs = validate(&w, Some(&r), Some(&b), NOW).unwrap_err();
        assert_eq!(errs.0.len(), 1, "{errs}");
        assert!(
            errs.to_string()
                .contains("per_caller_bytes must be at least"),
            "{errs}"
        );
    }

    /// `segment_dir` and `dir` overlap when one is or is inside the other: as named, ignoring case
    /// on Windows, and through a link where both exist.
    #[test]
    fn overlapping_store_and_segment_dirs_are_found() {
        use std::path::Path;
        assert!(dirs_overlap(Path::new("/srv/a"), Path::new("/srv/a/seg")));
        assert!(dirs_overlap(Path::new("/srv/a/seg"), Path::new("/srv/a")));
        assert!(!dirs_overlap(Path::new("/srv/a"), Path::new("/srv/ab")));
        assert_eq!(
            dirs_overlap(Path::new(r"C:\Store"), Path::new(r"c:\store\seg")),
            cfg!(windows)
        );
        let tmp = std::env::temp_dir().join(format!("zkminer-dirs-overlap-{}", std::process::id()));
        let store = tmp.join("store");
        std::fs::create_dir_all(&store).unwrap();
        // Another name of the store's directory: `..` through a sibling.
        std::fs::create_dir_all(tmp.join("other")).unwrap();
        let other = tmp.join("other").join("..").join("store");
        assert!(!store.starts_with(&other) && !other.starts_with(&store));
        let found = (
            dirs_overlap(&store, &other),
            dirs_overlap(&store, &tmp.join("other")),
        );
        let _ = std::fs::remove_dir_all(&tmp);
        assert_eq!(found, (true, false));
    }

    #[test]
    fn unknown_keys_are_rejected() {
        let ok: Result<WitnessConfig, _> =
            toml::from_str("enabled = false\nsandbox_mode = \"rootless\"\n");
        assert_eq!(ok.unwrap().sandbox_mode, SandboxModeConfig::Rootless);
        let bad: Result<WitnessConfig, _> = toml::from_str("enabled = false\nenable = true\n");
        assert!(bad.is_err());
        let bad: Result<WitnessConfig, _> = toml::from_str("[builder_clamps]\nfuels = 1\n");
        assert!(bad.is_err());
        let bad: Result<RetentionConfig, _> =
            toml::from_str("dir = \"/a\"\nstore_uuid = \"x\"\nsegment_dir = \"/b\"\nquota = 1\n");
        assert!(bad.is_err());
    }

    /// The SP1 execute worker's binary and memory cap are keys of their own, apart from the risc0
    /// worker's, with a default cap of their own.
    #[test]
    fn the_sp1_execute_worker_is_configured_on_its_own() {
        let d = WitnessConfig::default();
        assert_eq!(
            (d.sp1_execute_binary.as_deref(), d.sp1_execute_memory_bytes),
            (None, DEFAULT_SP1_EXECUTE_MEMORY_BYTES)
        );
        let w: WitnessConfig = toml::from_str(
            "execute_binary = \"/opt/zk/zkminer-prove-risc0-cpu\"\n\
             sp1_execute_binary = \"/opt/zk/zkminer-prove-sp1\"\n\
             sp1_execute_memory_bytes = 1234\n",
        )
        .unwrap();
        assert_eq!(
            w.sp1_execute_binary.as_deref(),
            Some(std::path::Path::new("/opt/zk/zkminer-prove-sp1"))
        );
        assert_eq!(w.sp1_execute_memory_bytes, 1234);
        assert_eq!(w.execute_memory_bytes, d.execute_memory_bytes);
        assert!(effective_summary(&w, None, None).contains("sp1_execute_memory_bytes=1234"));
    }

    #[test]
    fn summary_names_every_section() {
        let (w, r, b) = enabled();
        let s = effective_summary(&w, Some(&r), Some(&b));
        assert!(
            s.contains("enabled=true")
                && s.contains("retention: dir=/srv/retention")
                && s.contains("broker: config=")
        );
    }
}
