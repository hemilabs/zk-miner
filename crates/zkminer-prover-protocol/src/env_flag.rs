//! The prover workers' copy of `zkminer_config::env`'s flag rules (the workers do not depend on
//! zkminer-config): on for 1/true/yes/on, off for 0/false/no/off, any other value keeps the
//! default with a warning. A test in zkminer-cli keeps the two in step.

/// `value` as a flag: `Some(true)` for 1/true/yes/on, `Some(false)` for 0/false/no/off (any case,
/// spaces ignored), `None` for anything else.
pub fn parse_flag(value: &str) -> Option<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

/// The flag `name` from the environment, and the warning to log when it is set to a value
/// [`parse_flag`] cannot read (it then keeps `default`).
pub fn flag(name: &str, default: bool) -> (bool, Option<String>) {
    let Ok(v) = std::env::var(name) else {
        return (default, None);
    };
    match parse_flag(&v) {
        Some(b) => (b, None),
        None => (
            default,
            Some(format!(
                "{name}={v:?} is not a yes/no value (1/true/yes/on or 0/false/no/off): ignored, so \
                 it stays {}",
                if default { "on" } else { "off" }
            )),
        ),
    }
}

/// The dangerous overrides the workers read (name, what it turns off): the same entries as
/// `zkminer_config::env::DANGEROUS_OVERRIDES` marked `in_worker`.
pub const WORKER_OVERRIDES: &[(&str, &str)] = &[
    (
        "ZKMINER_RISC0_SKIP_PROGRAM_ID_CHECK",
        "the risc0 worker's check that an ELF's image id is the job's program id",
    ),
    (
        "ZKMINER_SP1_SKIP_PROGRAM_ID_CHECK",
        "the SP1 worker's check that an ELF's verifying key hash is the job's program id",
    ),
];

/// What a worker logs at start for `name` (one of [`WORKER_OVERRIDES`]) when it is on, and the
/// unreadable-value warning when there is one.
pub fn override_warnings(name: &str) -> Vec<String> {
    let (on, unreadable) = flag(name, false);
    let mut out: Vec<String> = unreadable.into_iter().collect();
    if on {
        let disables = WORKER_OVERRIDES
            .iter()
            .find(|(n, _)| *n == name)
            .map_or("a safety check", |(_, d)| *d);
        out.push(format!(
            "{name} is set: {disables} is OFF. Unset it once you no longer need it"
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn flags_read_yes_and_no_words() {
        for (v, want) in [
            ("1", Some(true)),
            (" TRUE", Some(true)),
            ("on", Some(true)),
            ("0", Some(false)),
            ("No", Some(false)),
            ("2", None),
            ("", None),
        ] {
            assert_eq!(super::parse_flag(v), want, "{v:?}");
        }
    }
}
