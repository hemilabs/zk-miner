//! `zkminer config show [--json]`: the config the miner would run with, each value with where it
//! comes from (the built-in default, the file, an environment variable, the built-in deployment),
//! the keys it does not read, the dangerous overrides set, and the deployment it would check
//! against.
//!
//! Nothing secret is printed: the key's settings are where it is kept (a variable's name, a file's
//! path), never the key; every URL is cut to its scheme and host (an RPC URL carries its API key in
//! the path, the query or the userinfo); and a key the miner does not read is named, never shown
//! with its value (a misplaced `private_key = …` would be one).

use anyhow::Result;
use serde::Serialize;
use std::path::Path;
use zkminer_config::{ConfigUse, ZkMinerConfig};

/// Where a value comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Source {
    /// The built-in default (the key is not in the file).
    Default,
    /// The config file.
    File,
    /// An environment variable that overrides the key (`ConfigOverride`).
    Env,
    /// Filled from the deployment built into this release (`[contracts]`).
    BuiltinDeployment,
}

impl Source {
    fn label(self) -> &'static str {
        match self {
            Source::Default => "default",
            Source::File => "file",
            Source::Env => "env",
            Source::BuiltinDeployment => "built-in deployment",
        }
    }
}

/// One value of the effective config.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub(crate) struct Entry {
    /// Dotted: `chain.rpc_url`.
    pub key: String,
    /// `null`: unset (the miner's built-in behaviour applies; see `note`).
    pub value: serde_json::Value,
    pub source: Source,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// A key the config has that no field reads.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub(crate) struct Issue {
    pub key: String,
    /// Why a retired key is no longer read; `None` for an unknown key.
    pub retired: Option<&'static str>,
    pub did_you_mean: Option<String>,
    /// The message the miner logs for it.
    pub message: String,
}

/// An environment variable overriding a config key.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub(crate) struct EnvOverride {
    pub variable: &'static str,
    pub key: &'static str,
    pub value: bool,
    /// The variable holds a value that is not a yes/no word, which still decides the key (the
    /// miner reads `ZKMINER_SP1_METAL` so: SP1 Metal off).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub unreadable: bool,
}

/// A dangerous override set.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub(crate) struct Dangerous {
    pub variable: &'static str,
    pub disables: &'static str,
    pub read_by_workers: bool,
}

/// The deployment the configured chain would be checked against, and how `[contracts]` stands.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub(crate) struct Deployment {
    /// The deployment built in for this chain, if any.
    pub known: Option<&'static str>,
    /// `builtin` (filled from it), `matches`, `differs`, `abandoned`, `invalid`, `trusted` (no
    /// deployment built in: the addresses are used as written) or `unset` (none built in and none
    /// written).
    pub verdict: &'static str,
    pub detail: String,
}

/// What `config show` reports.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub(crate) struct Report {
    /// The file read; `None` when there is none and the defaults apply.
    pub config_file: Option<String>,
    pub chain_id: u64,
    pub deployment: Deployment,
    pub values: Vec<Entry>,
    pub key_issues: Vec<Issue>,
    pub env_overrides: Vec<EnvOverride>,
    pub dangerous_overrides: Vec<Dangerous>,
}

/// The tables shown, in order.
const TABLES: &[&str] = &[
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

/// `value` with every string's URLs cut to scheme and host; whether anything was cut.
fn redact(value: toml::Value) -> (toml::Value, bool) {
    match value {
        toml::Value::String(s) => {
            let cut = super::simulate::redact_urls(&s);
            let changed = cut != s;
            (toml::Value::String(cut), changed)
        }
        toml::Value::Array(a) => {
            let mut any = false;
            let a = a
                .into_iter()
                .map(|v| {
                    let (v, c) = redact(v);
                    any |= c;
                    v
                })
                .collect();
            (toml::Value::Array(a), any)
        }
        toml::Value::Table(t) => {
            let mut any = false;
            let t = t
                .into_iter()
                .map(|(k, v)| {
                    let (v, c) = redact(v);
                    any |= c;
                    (k, v)
                })
                .collect();
            (toml::Value::Table(t), any)
        }
        other => (other, false),
    }
}

/// The deployment verdict for `config`.
fn deployment(config: &ZkMinerConfig) -> Deployment {
    use zkminer_chain::deployment as d;
    let c = &config.contracts;
    let known = d::known_deployment(config.chain.chain_id);
    let fields = [
        ("hemi_prove (router)", &c.hemi_prove),
        ("hemi_prove_staking", &c.hemi_prove_staking),
        ("hemi_prove_registry", &c.hemi_prove_registry),
        ("hemi_token", &c.hemi_token),
        ("program_registry", &c.program_registry),
    ];
    let mut parsed = Vec::new();
    let mut invalid = Vec::new();
    for (name, text) in fields {
        let text = text.trim();
        if text.is_empty() {
            // As the client reads it: an unset ProgramRegistry is the known deployment's.
            let fallback = (name == "program_registry")
                .then(|| known.map(|k| k.program_registry))
                .flatten();
            parsed.push((name, fallback.unwrap_or(alloy::primitives::Address::ZERO)));
        } else {
            match text.parse::<alloy::primitives::Address>() {
                Ok(a) => parsed.push((name, a)),
                Err(_) => invalid.push(format!("{name} {text:?} is not an address")),
            }
        }
    }
    let name = known.map(|k| k.name);
    if !invalid.is_empty() {
        return Deployment {
            known: name,
            verdict: "invalid",
            detail: format!("{}: `zkminer run` refuses it", invalid.join("; ")),
        };
    }
    if let Some(why) = d::abandoned_stack_refusal(config.chain.chain_id, &parsed) {
        return Deployment {
            known: name,
            verdict: "abandoned",
            detail: why,
        };
    }
    match known {
        Some(_) if c.from_builtin => Deployment {
            known: name,
            verdict: "builtin",
            detail: "[contracts] is filled from it (built in)".to_string(),
        },
        Some(k) => {
            let addrs: [alloy::primitives::Address; 5] = std::array::from_fn(|i| parsed[i].1);
            let mismatches = d::deployment_mismatches(k, addrs);
            if mismatches.is_empty() {
                Deployment {
                    known: name,
                    verdict: "matches",
                    detail: format!(
                        "[contracts] names {}; it can be deleted (it is filled from the built-in \
                         deployment)",
                        k.name
                    ),
                }
            } else {
                Deployment {
                    known: name,
                    verdict: "differs",
                    detail: d::mismatch_refusal(k, &mismatches),
                }
            }
        }
        None if c.is_unset() => Deployment {
            known: None,
            verdict: "unset",
            detail: format!(
                "no deployment is built in for chain {} and [contracts] is empty: fill it in \
                 before `zkminer run`",
                config.chain.chain_id
            ),
        },
        None => Deployment {
            known: None,
            verdict: "trusted",
            detail: format!(
                "no deployment is built in for chain {}: `zkminer run` uses [contracts] as written \
                 and checks the router's wiring and that each contract runs the audited code",
                config.chain.chain_id
            ),
        },
    }
}

/// The value an unset key has in effect, where the miner fills it in.
fn unset_note(config: &ZkMinerConfig, key: &str) -> Option<String> {
    match key {
        "chain.scan_from_block" => Some(
            zkminer_chain::deployment::known_deployment(config.chain.chain_id).map_or_else(
                || "unset: no floor on log scans".to_string(),
                |k| {
                    format!(
                        "unset: {} (the built-in deployment's first block)",
                        k.scan_from_block
                    )
                },
            ),
        ),
        _ => None,
    }
}

/// [`Report`] for `config` with `file` (the file's own text parsed, `None` when there is none)
/// and the environment `get` reads.
pub(crate) fn report(
    config: &ZkMinerConfig,
    file: Option<&toml::Table>,
    get: &dyn Fn(&str) -> Option<String>,
) -> Result<Report> {
    let mut effective = match toml::Value::try_from(config)? {
        toml::Value::Table(t) => t,
        _ => anyhow::bail!("the config did not serialize to a table"),
    };
    // Not written while they are the default, but they have a value all the same.
    if let Some(toml::Value::Table(p)) = effective.get_mut("prover") {
        let c = &config.prover;
        p.entry("skip_benchmark_gate")
            .or_insert(c.skip_benchmark_gate.into());
        p.entry("refuse_nonactive_programs")
            .or_insert(c.refuse_nonactive_programs.into());
        p.entry("status_line_secs")
            .or_insert(i64::try_from(c.status_line_secs).unwrap_or(i64::MAX).into());
    }
    let env = zkminer_config::env::active_config_overrides_with(get);
    let in_file = |table: &str, key: &str| {
        file.and_then(|f| f.get(table))
            .and_then(toml::Value::as_table)
            .is_some_and(|t| t.contains_key(key))
    };
    let mut values = Vec::new();
    for &table in TABLES {
        let shown = effective.get(table).and_then(toml::Value::as_table);
        // The tables with a hand-kept key list show every key, set or not; the others what they
        // hold (an absent optional table holds nothing).
        let mut keys: Vec<String> = zkminer_config::config::known_keys(Some(table))
            .into_iter()
            .map(str::to_string)
            .collect();
        if table == "contracts" && shown.is_none() && !config.contracts.from_builtin {
            keys.clear();
        }
        if keys.is_empty() {
            keys = shown
                .map(|t| t.keys().cloned().collect())
                .unwrap_or_default();
        }
        for key in keys {
            let dotted = format!("{table}.{key}");
            let raw = match (table, shown.and_then(|t| t.get(&key))) {
                ("contracts", None) if config.contracts.from_builtin => {
                    contract_value(config, &key).map(toml::Value::String)
                }
                (_, v) => v.cloned(),
            };
            let (mut value, mut note) = match raw {
                Some(v) => {
                    let (v, cut) = redact(v);
                    (
                        serde_json::to_value(&v)?,
                        cut.then(|| "path and query hidden: they may hold an API key".to_string()),
                    )
                }
                None => (serde_json::Value::Null, unset_note(config, &dotted)),
            };
            let mut source = if table == "contracts" && config.contracts.from_builtin {
                Source::BuiltinDeployment
            } else if in_file(table, &key) {
                Source::File
            } else {
                Source::Default
            };
            if let Some(a) = env.iter().find(|a| a.over.key == dotted) {
                let was = match &value {
                    serde_json::Value::Null => "the unset key".to_string(),
                    other => format!("the {} value {other}", source.label()),
                };
                let on = if a.value { "on" } else { "off" };
                note = Some(if a.unreadable {
                    format!(
                        "{} holds a value that is not a yes/no word, which the miner reads as \
                         {on}: it overrides {was}",
                        a.over.name
                    )
                } else {
                    format!("{}={on} overrides {was}", a.over.name)
                });
                value = serde_json::Value::Bool(a.value);
                source = Source::Env;
            }
            values.push(Entry {
                key: dotted,
                value,
                source,
                note,
            });
        }
    }
    let key_issues = config
        .key_issues()
        .into_iter()
        .map(|i| Issue {
            key: i.path.clone(),
            retired: i.retired,
            did_you_mean: i.did_you_mean.clone(),
            message: i.to_string(),
        })
        .collect();
    Ok(Report {
        config_file: config.source.as_ref().map(|p| p.display().to_string()),
        chain_id: config.chain.chain_id,
        deployment: deployment(config),
        values,
        key_issues,
        env_overrides: env
            .iter()
            .map(|a| EnvOverride {
                variable: a.over.name,
                key: a.over.key,
                value: a.value,
                unreadable: a.unreadable,
            })
            .collect(),
        dangerous_overrides: zkminer_config::env::active_dangerous_overrides_with(get)
            .into_iter()
            .map(|o| Dangerous {
                variable: o.name,
                disables: o.disables,
                read_by_workers: o.in_worker,
            })
            .collect(),
    })
}

/// A `[contracts]` field by key.
fn contract_value(config: &ZkMinerConfig, key: &str) -> Option<String> {
    let c = &config.contracts;
    Some(
        match key {
            "hemi_prove" => &c.hemi_prove,
            "hemi_prove_staking" => &c.hemi_prove_staking,
            "hemi_prove_registry" => &c.hemi_prove_registry,
            "hemi_token" => &c.hemi_token,
            "program_registry" => &c.program_registry,
            _ => return None,
        }
        .clone(),
    )
}

/// The report as text.
pub(crate) fn text(r: &Report) -> Vec<String> {
    let mut lines = vec![
        "zkminer config".to_string(),
        "══════════════════════════════════════════════════".to_string(),
        format!(
            "Config file:    {}",
            r.config_file
                .as_deref()
                .unwrap_or("none (the built-in defaults)")
        ),
        format!("Chain:          {}", r.chain_id),
        format!(
            "Deployment:     {} ({}): {}",
            r.deployment.known.unwrap_or("none built in"),
            r.deployment.verdict,
            r.deployment.detail
        ),
    ];
    let mut table = "";
    for e in &r.values {
        let (t, key) = e.key.split_once('.').unwrap_or(("", &e.key));
        if t != table {
            table = t;
            lines.push(String::new());
            lines.push(format!("[{t}]"));
        }
        let value = match &e.value {
            serde_json::Value::Null => "(unset)".to_string(),
            v => v.to_string(),
        };
        let mut line = format!("  {key:<28} {value}  [{}]", e.source.label());
        if let Some(n) = &e.note {
            line.push_str(&format!(" {n}"));
        }
        lines.push(line);
    }
    lines.push(String::new());
    if r.key_issues.is_empty() {
        lines.push("Unknown or retired keys: none".to_string());
    } else {
        lines.push(
            "Unknown or retired keys (the commands that touch the chain refuse unknown ones):"
                .to_string(),
        );
        lines.extend(r.key_issues.iter().map(|i| format!("  {}", i.message)));
    }
    if r.env_overrides.is_empty() {
        lines.push("Environment overrides of config keys: none".to_string());
    } else {
        lines.push("Environment overrides of config keys:".to_string());
        lines.extend(r.env_overrides.iter().map(|o| {
            format!(
                "  {}={} overrides {}{}",
                o.variable,
                if o.value { "on" } else { "off" },
                o.key,
                if o.unreadable {
                    " (its value is not a yes/no word, which the miner reads as off)"
                } else {
                    ""
                }
            )
        }));
    }
    if r.dangerous_overrides.is_empty() {
        lines.push("Dangerous overrides set: none".to_string());
    } else {
        lines.push("Dangerous overrides set (each turns a safety check OFF):".to_string());
        lines.extend(r.dangerous_overrides.iter().map(|o| {
            format!(
                "  {}: {}{}",
                o.variable,
                o.disables,
                if o.read_by_workers {
                    " (read by the prover workers)"
                } else {
                    ""
                }
            )
        }));
    }
    lines
}

pub fn run(config_path: Option<&Path>, json: bool) -> Result<()> {
    // Quiet: the key issues are part of the report, not log lines.
    let config = ZkMinerConfig::load_for(config_path, ConfigUse::Quiet)?;
    let file = match &config.source {
        Some(p) => Some(toml::from_str::<toml::Table>(&std::fs::read_to_string(p)?)?),
        None => None,
    };
    // A value that is not UTF-8 is read as the miner reads it (`discovery::sp1_metal_switch`):
    // lossily, so it is an unreadable value, not an unset one.
    let r = report(&config, file.as_ref(), &|name| {
        std::env::var_os(name).map(|v| v.to_string_lossy().into_owned())
    })?;
    if json {
        println!("{}", serde_json::to_string_pretty(&r)?);
    } else {
        for line in text(&r) {
            println!("{line}");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> (ZkMinerConfig, toml::Table) {
        let mut c: ZkMinerConfig = toml::from_str(text).unwrap();
        c.fill_builtin_contracts();
        c.source = Some("/tmp/config.toml".into());
        (c, toml::from_str(text).unwrap())
    }

    fn entry<'a>(r: &'a Report, key: &str) -> &'a Entry {
        r.values
            .iter()
            .find(|e| e.key == key)
            .unwrap_or_else(|| panic!("no {key}"))
    }

    /// Each value's source: the file, the default, the built-in deployment for an empty
    /// [contracts], an environment variable over the file; the deployment verdict.
    #[test]
    fn values_carry_their_source() {
        let (c, f) = parse(
            "[chain]\nchain_id = 743111\nrpc_url = \"https://testnet.rpc.hemi.network/rpc\"\n\
             [prover]\nmax_concurrent_proofs = 2\nrefuse_nonactive_programs = false\n",
        );
        let env =
            |name: &str| (name == "ZKMINER_REFUSE_NONACTIVE_PROGRAMS").then(|| "yes".to_string());
        let r = report(&c, Some(&f), &env).unwrap();
        assert_eq!(entry(&r, "chain.chain_id").source, Source::File);
        assert_eq!(entry(&r, "prover.max_concurrent_proofs").value, 2);
        assert_eq!(
            entry(&r, "prover.max_concurrent_proofs").source,
            Source::File
        );
        let d = entry(&r, "prover.deadline_safety_margin");
        assert_eq!((d.source, d.value.clone()), (Source::Default, 1.5.into()));
        let unset = entry(&r, "chain.scan_from_block");
        assert_eq!(unset.value, serde_json::Value::Null);
        assert!(
            unset.note.as_deref().unwrap().contains("7226094"),
            "{unset:?}"
        );
        let router = entry(&r, "contracts.hemi_prove");
        assert_eq!(router.source, Source::BuiltinDeployment);
        assert_eq!(router.value, "0xD931725db336B57dBB9A3123F2238A4FE3c6Ed58");
        let refuse = entry(&r, "prover.refuse_nonactive_programs");
        assert_eq!(
            (refuse.source, refuse.value.clone()),
            (Source::Env, true.into())
        );
        assert!(
            refuse.note.as_deref().unwrap().contains("file value false"),
            "{refuse:?}"
        );
        assert_eq!(r.env_overrides.len(), 1);
        assert_eq!(r.deployment.verdict, "builtin");
        // Every [prover] key is listed, set or not.
        for key in zkminer_config::config::known_keys(Some("prover")) {
            entry(&r, &format!("prover.{key}"));
        }
        let text = text(&r).join("\n");
        assert!(
            text.contains("[contracts]") && text.contains("built-in deployment"),
            "{text}"
        );
    }

    /// Nothing secret: the key's settings are names and paths, a URL loses its path, query and
    /// userinfo, and an unknown key (a misplaced key, say) is named without its value.
    #[test]
    fn secrets_are_never_shown() {
        let secret = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d";
        let (c, f) = parse(&format!(
            "private_key = \"{secret}\"\n\
             [chain]\nchain_id = 743111\nrpc_url = \"https://user:pw@rpc.example.com/v2/APIKEY123?k=SECRET9\"\n\
             [wallet]\nkey_source = \"file\"\nkey_file_path = \"/home/m/.zkminer/key\"\npassword = \"{secret}\"\n\
             [artifacts]\nrpc_url = \"https://hemi.example.org/v1/OTHERKEY\"\n"
        ));
        let dangerous = |name: &str| (name == "ZKMINER_SKIP_CODE_PINS").then(|| "1".to_string());
        let r = report(&c, Some(&f), &dangerous).unwrap();
        let out = format!(
            "{}\n{}",
            text(&r).join("\n"),
            serde_json::to_string(&r).unwrap()
        );
        for hidden in [secret, "APIKEY123", "SECRET9", "user:pw", "OTHERKEY"] {
            assert!(!out.contains(hidden), "{hidden} shown:\n{out}");
        }
        assert!(out.contains("rpc.example.com"), "{out}");
        assert!(out.contains("/home/m/.zkminer/key"), "{out}");
        let rpc = entry(&r, "chain.rpc_url");
        assert!(rpc.note.as_deref().unwrap().contains("API key"), "{rpc:?}");
        let keys: Vec<_> = r.key_issues.iter().map(|i| i.key.as_str()).collect();
        assert_eq!(keys, ["private_key", "wallet.password"]);
        assert_eq!(r.dangerous_overrides.len(), 1);
        assert!(out.contains("ZKMINER_SKIP_CODE_PINS"), "{out}");
    }

    /// The deployment verdicts: the live addresses written out, another stack's, an abandoned one,
    /// and a chain with none built in.
    #[test]
    fn the_deployment_verdict() {
        let k = &zkminer_chain::deployment::HEMI_TESTNET_743111;
        let contracts = |router: &str| {
            format!(
                "[chain]\nchain_id = 743111\n[contracts]\nhemi_prove = \"{router}\"\n\
                 hemi_prove_staking = \"{}\"\nhemi_prove_registry = \"{}\"\nhemi_token = \"{}\"\n\
                 program_registry = \"{}\"\n",
                k.staking, k.registry, k.token, k.program_registry
            )
        };
        let verdict = |text: &str| {
            let (c, f) = parse(text);
            report(&c, Some(&f), &|_| None).unwrap().deployment
        };
        assert_eq!(
            verdict(&contracts(&k.router.to_string())).verdict,
            "matches"
        );
        let other = verdict(&contracts("0x0000000000000000000000000000000000000001"));
        assert_eq!(other.verdict, "differs");
        assert!(other.detail.contains("delete [contracts]"), "{other:?}");
        let dead = verdict(&contracts("0xE1a492Dc6D57fCC2B6deb5B64087E69666cA470e"));
        assert_eq!(dead.verdict, "abandoned");
        assert_eq!(verdict(&contracts("nope")).verdict, "invalid");
        assert_eq!(verdict("[chain]\nchain_id = 43111\n").verdict, "unset");
        let mut trusted = contracts("0x0000000000000000000000000000000000000001");
        trusted = trusted.replace("743111", "43111");
        assert_eq!(verdict(&trusted).verdict, "trusted");
    }

    /// The JSON shape a script reads.
    #[test]
    fn the_json_shape() {
        let (c, f) = parse("[chain]\nchain_id = 743111\n");
        let v = serde_json::to_value(report(&c, Some(&f), &|_| None).unwrap()).unwrap();
        for key in [
            "config_file",
            "chain_id",
            "deployment",
            "values",
            "key_issues",
            "env_overrides",
            "dangerous_overrides",
        ] {
            assert!(v.get(key).is_some(), "{key}: {v}");
        }
        let first = &v["values"][0];
        assert_eq!(first["key"], "chain.rpc_url");
        assert_eq!(first["source"], "default");
        assert_eq!(v["deployment"]["verdict"], "builtin");
    }

    /// An unreadable ZKMINER_SP1_METAL is shown as the miner reads it: Metal off, from the
    /// environment, whatever the file says; and it is listed among the overrides.
    #[test]
    fn an_unreadable_sp1_metal_shows_metal_off() {
        let (c, f) = parse(
            "[chain]\nchain_id = 743111\nrpc_url = \"https://testnet.rpc.hemi.network/rpc\"\n\
             [prover]\nsp1_metal = true\n",
        );
        let env = |name: &str| (name == "ZKMINER_SP1_METAL").then(|| "enable".to_string());
        let r = report(&c, Some(&f), &env).unwrap();
        let m = entry(&r, "prover.sp1_metal");
        assert_eq!((m.source, m.value.clone()), (Source::Env, false.into()));
        assert!(
            m.note.as_deref().unwrap().contains("not a yes/no word"),
            "{m:?}"
        );
        assert_eq!(r.env_overrides.len(), 1);
        assert!(r.env_overrides[0].unreadable && !r.env_overrides[0].value);
        let shown = text(&r).join("\n");
        assert!(
            shown.contains("ZKMINER_SP1_METAL=off overrides prover.sp1_metal (its value"),
            "{shown}"
        );
        // The miner's own reading of the same value agrees.
        let miner = zkminer_prover_protocol::Sp1MetalSwitch::resolve(
            Some("enable"),
            Some(true),
            None,
            None,
        );
        assert!(!miner.enabled);
    }
}
