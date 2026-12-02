//! `zkminer sp1-metal status` (SP1 Metal port KS1D, kit U1): whether this miner, started from this
//! shell with this config, proves SP1 on the Apple GPU, and why. It resolves the switch exactly as
//! `zkminer run` and `zkminer benchmark` do (`ZKMINER_SP1_METAL`, else `[prover] sp1_metal`, else
//! the M5 Max and RAM default) and only reads: the environment, the config file and two `sysctl`
//! values. It starts no worker, opens no connection and writes nothing, so the kit's `install.sh`
//! can ask the just-installed miner instead of copying the rule into shell.

use anyhow::Result;
use std::path::Path;
use zkminer_config::ZkMinerConfig;
use zkminer_prover_protocol::{Sp1MetalSource, Sp1MetalSwitch};

/// The first line of the status (`format=…`): names this layout, and is what the kit checker looks
/// for in a `zkminer` binary (`scripts/ci/check-macos-kit.py`, KS1D).
pub const STATUS_FORMAT: &str = "zkminer-sp1-metal-status-v1";

/// Prints the switch as `key=value` lines (see [`report`]).
pub fn status(config_path: Option<&Path>) -> Result<()> {
    let config = ZkMinerConfig::load(config_path)?;
    zkminer_prover::discovery::set_sp1_metal_config(config.prover.sp1_metal);
    let switch = zkminer_prover::discovery::sp1_metal_switch();
    // What this Mac's default alone would give: neither the environment nor the config.
    let default = Sp1MetalSwitch::resolve(
        None,
        None,
        zkminer_prover::discovery::sp1_metal_host_ram(),
        zkminer_prover::discovery::sp1_metal_chip().as_deref(),
    );
    print!("{}", report(cfg!(target_os = "macos"), &switch, &default));
    Ok(())
}

/// The status as five `key=value` lines, each value on one line:
/// - `format=`[`STATUS_FORMAT`];
/// - `state=on|off`: whether the miner gives SP1 a slot on the Apple GPU;
/// - `source=env|invalid-env|config|default|platform`: what decided it (`platform`: not macOS,
///   where there is no SP1 on Metal);
/// - `default=on|off`: what this Mac's default alone would give (the chip and RAM rule);
/// - `reason=…`: the miner's own reason line (`Sp1MetalSwitch::describe`, as `zkminer run` logs
///   it and `zkminer benchmark` prints it).
pub fn report(macos: bool, switch: &Sp1MetalSwitch, default: &Sp1MetalSwitch) -> String {
    let on_off = |b: bool| if b { "on" } else { "off" };
    if !macos {
        return format!(
            "format={STATUS_FORMAT}\nstate=off\nsource=platform\ndefault=off\n\
             reason=SP1 on Metal runs on macOS only\n"
        );
    }
    let source = match switch.source {
        Sp1MetalSource::Env => "env",
        Sp1MetalSource::InvalidEnv => "invalid-env",
        Sp1MetalSource::Config => "config",
        Sp1MetalSource::Default { .. } => "default",
    };
    format!(
        "format={STATUS_FORMAT}\nstate={}\nsource={source}\ndefault={}\nreason={}\n",
        on_off(switch.enabled),
        on_off(default.enabled),
        switch.describe().replace('\n', " ")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const GIB: u64 = 1024 * 1024 * 1024;

    fn lines(r: &str) -> Vec<(&str, &str)> {
        r.lines().map(|l| l.split_once('=').unwrap()).collect()
    }

    #[test]
    fn the_status_names_state_source_default_and_the_miners_reason() {
        let ram = Some(36 * GIB);
        let max = Some("Apple M5 Max");
        let pro = Some("Apple M5 Pro");
        let on_here = Sp1MetalSwitch::resolve(None, None, ram, max);
        let off_here = Sp1MetalSwitch::resolve(None, None, ram, pro);
        let cases = [
            // (env, config, chip, state, source, default)
            (None, None, max, "on", "default", &on_here),
            (None, None, pro, "off", "default", &off_here),
            (None, Some(false), max, "off", "config", &on_here),
            (None, Some(true), pro, "on", "config", &off_here),
            (Some("0"), Some(true), max, "off", "env", &on_here),
            (Some("1"), Some(false), pro, "on", "env", &off_here),
            (Some("maybe"), None, max, "off", "invalid-env", &on_here),
        ];
        for (env, config, chip, state, source, default) in cases {
            let switch = Sp1MetalSwitch::resolve(env, config, ram, chip);
            let r = report(true, &switch, default);
            let want_default = if default.enabled { "on" } else { "off" };
            assert_eq!(
                lines(&r),
                vec![
                    ("format", STATUS_FORMAT),
                    ("state", state),
                    ("source", source),
                    ("default", want_default),
                    ("reason", switch.describe().as_str()),
                ],
                "{env:?} {config:?} {chip:?}"
            );
        }
    }

    #[test]
    fn off_macos_the_status_is_off_for_the_platform() {
        let s = Sp1MetalSwitch::resolve(Some("1"), None, None, None);
        assert_eq!(
            report(false, &s, &s),
            "format=zkminer-sp1-metal-status-v1\nstate=off\nsource=platform\ndefault=off\n\
             reason=SP1 on Metal runs on macOS only\n"
        );
    }
}
