//! Boolean `ZKMINER_*` environment flags, read one way, and the overrides that switch a safety
//! check off.
//!
//! A flag is on for `1`, `true`, `yes` or `on` and off for `0`, `false`, `no` or `off` (any case,
//! surrounding spaces ignored). Any other value is warned about and the flag keeps its default: a
//! check is never turned off by a value nobody can read, and `ZKMINER_ALLOW_BROKEN_GPU=0` means off.
//!
//! The prover workers, which do not depend on this crate, read their flags with the same rules
//! (`zkminer_prover_protocol::env_flag`); a test in zkminer-cli keeps the two in step.

/// `value` as a flag: `Some(true)` for 1/true/yes/on, `Some(false)` for 0/false/no/off, `None`
/// for anything else.
pub fn parse_flag(value: &str) -> Option<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

/// The flag `name` from the process environment: `default` when unset; when set to a value
/// [`parse_flag`] cannot read, a WARN and `default`.
pub fn flag(name: &str, default: bool) -> bool {
    flag_from(name, std::env::var(name).ok().as_deref(), default)
}

/// [`flag`] for a value already read (`None`: unset), for a caller with its own view of the
/// environment (a test's).
pub fn flag_from(name: &str, value: Option<&str>, default: bool) -> bool {
    let Some(v) = value else {
        return default;
    };
    match parse_flag(v) {
        Some(b) => b,
        None => {
            tracing::warn!(
                "{name}={v:?} is not a yes/no value (1/true/yes/on or 0/false/no/off): ignored, so \
                 it stays {}",
                if default { "on" } else { "off" }
            );
            default
        }
    }
}

/// An environment variable that turns off a check protecting the operator's collateral or host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DangerousOverride {
    /// The variable (a flag: see [`flag`]).
    pub name: &'static str,
    /// What setting it turns off.
    pub disables: &'static str,
    /// Read by the prover workers rather than the miner (they WARN for it themselves).
    pub in_worker: bool,
}

/// Every dangerous override: what the README lists, `zkminer doctor` reports, and the miner WARNs
/// about at start for each one set.
pub const DANGEROUS_OVERRIDES: &[DangerousOverride] = &[
    DangerousOverride {
        name: "ZKMINER_SKIP_CODE_PINS",
        disables: "the audited-code checks of the router, Staking, Registry, their facets and the \
                   risc0 and SP1 adapters and verifiers",
        in_worker: false,
    },
    DangerousOverride {
        name: "ZKMINER_ALLOW_UNKNOWN_DEPLOYMENT",
        disables: "the check that [contracts] are the known deployment's addresses",
        in_worker: false,
    },
    DangerousOverride {
        name: "ZKMINER_SKIP_RISC0_RECEIPT_PREFLIGHT",
        disables: "the check, before risc0 claims, that the chain's verifier accepts this build's \
                   receipts",
        in_worker: false,
    },
    DangerousOverride {
        name: "ZKMINER_RISC0_SELECTOR_OVERRIDE_UNSAFE",
        disables: "the refusal of a [prover] risc0_groth16_selector that is not the linked risc0's",
        in_worker: false,
    },
    DangerousOverride {
        name: "ZKMINER_ALLOW_BROKEN_GPU",
        disables: "the refusal of GPU and prover combinations known to crash or make bad proofs",
        in_worker: false,
    },
    DangerousOverride {
        name: "ZKMINER_DANGEROUSLY_ALLOW_PRIVILEGED_ACCOUNT",
        disables: "the refusal to mine as a Windows service or administrator account, or with \
                   privileges that could not be removed",
        in_worker: false,
    },
    DangerousOverride {
        name: "ZKMINER_RISC0_SKIP_PROGRAM_ID_CHECK",
        disables: "the risc0 worker's check that an ELF's image id is the job's program id",
        in_worker: true,
    },
    DangerousOverride {
        name: "ZKMINER_SP1_SKIP_PROGRAM_ID_CHECK",
        disables: "the SP1 worker's check that an ELF's verifying key hash is the job's program id",
        in_worker: true,
    },
];

/// An environment variable that, when set to a yes/no value, overrides a config key (and wins over
/// the file). `zkminer config show` reports each one set as the key's source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfigOverride {
    /// The variable (a flag: see [`flag`]).
    pub name: &'static str,
    /// The key it overrides, dotted (`prover.refuse_nonactive_programs`).
    pub key: &'static str,
    /// What a set, non-blank value that is not a yes/no word gives the key: `None` keeps the
    /// file's or the default value (the [`flag`] rule); `Some(v)` makes it `v`, for a variable
    /// whose reader does that (`ZKMINER_SP1_METAL`: `Sp1MetalSwitch::resolve` turns SP1 Metal
    /// off for a value it cannot read, whatever the config says).
    pub unreadable: Option<bool>,
}

/// Every environment variable that overrides a config value.
pub const CONFIG_OVERRIDES: &[ConfigOverride] = &[
    ConfigOverride {
        name: "ZKMINER_REFUSE_NONACTIVE_PROGRAMS",
        key: "prover.refuse_nonactive_programs",
        unreadable: None,
    },
    ConfigOverride {
        name: "ZKMINER_SP1_METAL",
        key: "prover.sp1_metal",
        unreadable: Some(false),
    },
];

/// A config override in effect ([`active_config_overrides_with`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActiveConfigOverride {
    pub over: &'static ConfigOverride,
    /// The value it gives its key.
    pub value: bool,
    /// Whether that value comes from a value that is not a yes/no word
    /// ([`ConfigOverride::unreadable`]).
    pub unreadable: bool,
}

/// The config overrides in effect in the environment `get` reads: each set to a readable yes/no
/// value, and each whose unreadable value still decides its key ([`ConfigOverride::unreadable`]).
pub fn active_config_overrides_with(
    get: impl Fn(&str) -> Option<String>,
) -> Vec<ActiveConfigOverride> {
    CONFIG_OVERRIDES
        .iter()
        .filter_map(|o| {
            let raw = get(o.name)?;
            match parse_flag(&raw) {
                Some(value) => Some(ActiveConfigOverride {
                    over: o,
                    value,
                    unreadable: false,
                }),
                None if !raw.trim().is_empty() => o.unreadable.map(|value| ActiveConfigOverride {
                    over: o,
                    value,
                    unreadable: true,
                }),
                None => None,
            }
        })
        .collect()
}

/// The dangerous overrides set (on) in the process environment.
pub fn active_dangerous_overrides() -> Vec<&'static DangerousOverride> {
    active_dangerous_overrides_with(|name| std::env::var(name).ok())
}

/// [`active_dangerous_overrides`] over the environment `get` reads.
pub fn active_dangerous_overrides_with(
    get: impl Fn(&str) -> Option<String>,
) -> Vec<&'static DangerousOverride> {
    DANGEROUS_OVERRIDES
        .iter()
        .filter(|o| flag_from(o.name, get(o.name).as_deref(), false))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_read_yes_and_no_words_and_keep_the_default_otherwise() {
        for v in ["1", "true", "TRUE", " yes ", "On"] {
            assert_eq!(parse_flag(v), Some(true), "{v}");
            assert!(flag_from("X", Some(v), false), "{v}");
        }
        for v in ["0", "false", "No", "OFF "] {
            assert_eq!(parse_flag(v), Some(false), "{v}");
            assert!(!flag_from("X", Some(v), true), "{v}");
        }
        for v in ["", "2", "enable", "y"] {
            assert_eq!(parse_flag(v), None, "{v}");
            assert!(!flag_from("X", Some(v), false), "{v}");
            assert!(flag_from("X", Some(v), true), "{v}");
        }
        assert!(flag_from("X", None, true));
        assert!(!flag_from("X", None, false));
    }

    #[test]
    fn active_overrides_are_the_ones_set_on() {
        let env = |name: &str| match name {
            "ZKMINER_SKIP_CODE_PINS" => Some("1".to_string()),
            "ZKMINER_ALLOW_BROKEN_GPU" => Some("0".to_string()),
            "ZKMINER_SP1_SKIP_PROGRAM_ID_CHECK" => Some("yes".to_string()),
            "ZKMINER_ALLOW_UNKNOWN_DEPLOYMENT" => Some("maybe".to_string()),
            _ => None,
        };
        let names: Vec<_> = active_dangerous_overrides_with(env)
            .iter()
            .map(|o| o.name)
            .collect();
        assert_eq!(
            names,
            [
                "ZKMINER_SKIP_CODE_PINS",
                "ZKMINER_SP1_SKIP_PROGRAM_ID_CHECK"
            ]
        );
        let mut seen = std::collections::HashSet::new();
        assert!(DANGEROUS_OVERRIDES.iter().all(|o| seen.insert(o.name)));
    }

    /// A value that is not a yes/no word keeps the key's value, except for a variable whose reader
    /// decides on it anyway (ZKMINER_SP1_METAL: off); a blank value is unset.
    #[test]
    fn unreadable_overrides_follow_their_readers() {
        let active = |refuse: &str, metal: &str| {
            let (refuse, metal) = (refuse.to_string(), metal.to_string());
            active_config_overrides_with(move |name| match name {
                "ZKMINER_REFUSE_NONACTIVE_PROGRAMS" => Some(refuse.clone()),
                "ZKMINER_SP1_METAL" => Some(metal.clone()),
                _ => None,
            })
            .into_iter()
            .map(|a| (a.over.name, a.value, a.unreadable))
            .collect::<Vec<_>>()
        };
        assert_eq!(active("maybe", "y"), [("ZKMINER_SP1_METAL", false, true)]);
        assert_eq!(
            active("yes", "\u{fffd}"),
            [
                ("ZKMINER_REFUSE_NONACTIVE_PROGRAMS", true, false),
                ("ZKMINER_SP1_METAL", false, true)
            ]
        );
        assert_eq!(active("", " "), []);
        assert_eq!(
            active("no", "on"),
            [
                ("ZKMINER_REFUSE_NONACTIVE_PROGRAMS", false, false),
                ("ZKMINER_SP1_METAL", true, false)
            ]
        );
    }
}
