//! W10-DOC: what a fresh install sees from `zkminer init` and its first `zkminer run`.
//!
//! - `init` must name the command for every step it lists (it used to say "Stake it (via the Wallet
//!   screen)" although `zkminer stake` exists), and must not call a mainnet config a testnet one.
//! - The first `zkminer run` (TUI mode) on a fresh `HOME` printed "Error reading the log
//!   directory/files: No such file or directory" before its real error (the macOS 26 VM check of the
//!   first release candidate), because `~/.zkminer/logs` did not exist yet.
//!
//! Each test runs the built CLI with its own `HOME` and no key in the environment, so nothing of the
//! user's `~/.zkminer` is read or written and nothing reaches the network: `run` stops at the missing
//! key, before it connects to the chain.

// Windows resolves the home directory through the known-folder API, not `HOME`, so these runs
// would read and write the real `~/.zkminer` (its config, logs and miner.lock.holder).
#![cfg(unix)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

fn fresh_home(tag: &str) -> PathBuf {
    let home = std::env::temp_dir().join(format!(
        "zkminer-first-run-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&home).unwrap();
    home
}

fn zkminer(home: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_zkminer"))
        .args(args)
        .current_dir(home)
        .env("HOME", home)
        .env_remove("ZKMINER_PRIVATE_KEY")
        .stdin(Stdio::null())
        .output()
        .expect("run zkminer")
}

fn text(out: &Output) -> (String, String) {
    (
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn init_names_the_stake_command() {
    let home = fresh_home("init");
    let out = zkminer(&home, &["init"]);
    let (stdout, stderr) = text(&out);
    assert!(out.status.success(), "init failed:\n{stdout}\n{stderr}");
    // A short file: the network and key, no frozen defaults, no [contracts] on testnet (it is
    // filled from the built-in deployment when read).
    let written = std::fs::read_to_string(home.join(".zkminer/config.toml")).unwrap();
    assert!(written.contains("chain_id = 743111"), "{written}");
    assert!(!written.contains("\n[contracts]"), "{written}");
    assert!(!written.contains("min_profit_threshold"), "{written}");
    for step in [
        "set ZKMINER_PRIVATE_KEY",
        "HemiProve team",
        "zkminer stake 100",
        "zkminer status",
        "zkminer run",
    ] {
        assert!(
            stdout.contains(step),
            "init does not say {step:?}:\n{stdout}"
        );
    }
    assert!(!stdout.contains("Wallet screen"), "{stdout}");
    // A second init keeps the config (an update needs none).
    let again = zkminer(&home, &["init"]);
    let (stdout2, _) = text(&again);
    assert!(again.status.success());
    assert!(stdout2.contains("already exists"), "{stdout2}");
    let _ = std::fs::remove_dir_all(&home);
}

/// `status` without a readable key (and without `--address`) stops before the chain, saying it can
/// read any prover by address instead.
#[test]
fn status_without_a_key_names_the_address_flag() {
    let home = fresh_home("status");
    assert!(zkminer(&home, &["init"]).status.success());
    let out = zkminer(&home, &["status"]);
    let (stdout, stderr) = text(&out);
    assert!(
        !out.status.success(),
        "status without a key succeeded:\n{stdout}\n{stderr}"
    );
    assert!(
        stderr.contains("zkminer status --address 0x"),
        "no --address hint:\n{stderr}"
    );
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn init_mainnet_is_not_called_testnet() {
    let home = fresh_home("mainnet");
    let out = zkminer(&home, &["init", "--network", "mainnet"]);
    let (stdout, stderr) = text(&out);
    assert!(out.status.success(), "init failed:\n{stdout}\n{stderr}");
    assert!(!stdout.contains("Testnet"), "{stdout}");
    assert!(stdout.contains("43111"), "{stdout}");
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn first_run_has_no_log_directory_error() {
    let home = fresh_home("run");
    assert!(zkminer(&home, &["init"]).status.success());
    assert!(!home.join(".zkminer/logs").exists());
    // TUI mode (no --headless): the mode that logs to ~/.zkminer/logs. Without a key it stops before
    // the chain is contacted.
    let out = zkminer(&home, &["run"]);
    let (stdout, stderr) = text(&out);
    assert!(
        !out.status.success(),
        "run without a key succeeded:\n{stdout}\n{stderr}"
    );
    assert!(
        !stderr.contains("Error reading the log directory"),
        "the first run printed the log-directory error:\n{stderr}"
    );
    assert!(
        stderr.contains("ZKMINER_PRIVATE_KEY"),
        "not the key error:\n{stderr}"
    );
    assert!(home.join(".zkminer/logs").is_dir());
    let _ = std::fs::remove_dir_all(&home);
}

/// No implicit network: without a config, the chain commands stop and name `zkminer init`; a
/// `--config` path that does not exist is an error for any command; a misspelt key stops `status`.
#[test]
fn a_missing_or_misspelt_config_stops_chain_commands() {
    let home = fresh_home("noconfig");
    for args in [
        &["status"][..],
        &["stake", "1", "--dry-run"],
        &["withdraw", "--dry-run"],
    ] {
        let out = zkminer(&home, args);
        let (stdout, stderr) = text(&out);
        assert!(
            !out.status.success(),
            "{args:?} succeeded:\n{stdout}\n{stderr}"
        );
        assert!(
            stderr.contains("no config at") && stderr.contains("zkminer init"),
            "{args:?}:\n{stderr}"
        );
    }
    // `artifact publish` takes its chain settings from flags: no config file is needed (it stops at
    // its input here, a file that does not exist), but a misspelt key stops it (below).
    let publish: &[&str] = &[
        "artifact",
        "publish",
        "no-such.wasm",
        "--kind",
        "builder",
        "--rpc-url",
        "http://127.0.0.1:1",
        "--chain-id",
        "31337",
        "--keystore",
        "no-such.json",
        "--yes",
    ];
    let out = zkminer(&home, publish);
    let (_, stderr) = text(&out);
    assert!(!out.status.success(), "{stderr}");
    assert!(!stderr.contains("no config at"), "{stderr}");
    let out = zkminer(&home, &["-c", "nope.toml", "benchmark", "--json"]);
    let (_, stderr) = text(&out);
    assert!(
        !out.status.success() && stderr.contains("nope.toml"),
        "{stderr}"
    );
    assert!(zkminer(&home, &["init"]).status.success());
    let config = home.join(".zkminer/config.toml");
    let mut text_cfg = std::fs::read_to_string(&config).unwrap();
    text_cfg = text_cfg.replacen("[chain]\n", "[chain]\nchainid = 5\n", 1);
    std::fs::write(&config, text_cfg).unwrap();
    // `artifact publish` runs on Linux and Windows only: elsewhere it refuses before any config.
    let misspelt: &[&[&str]] = if cfg!(any(target_os = "linux", windows)) {
        &[&["status"], publish]
    } else {
        &[&["status"]]
    };
    for args in misspelt {
        let out = zkminer(&home, args);
        let (_, stderr) = text(&out);
        assert!(
            stderr.contains("unknown key [chain] chainid (did you mean chain_id?)"),
            "{args:?}: {stderr}"
        );
    }
    if !cfg!(any(target_os = "linux", windows)) {
        let out = zkminer(&home, publish);
        let (_, stderr) = text(&out);
        assert!(
            !out.status.success() && stderr.contains("runs on Linux and Windows only"),
            "{stderr}"
        );
    }
    let _ = std::fs::remove_dir_all(&home);
}
