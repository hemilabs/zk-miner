use alloy::primitives::Address;
use anyhow::Result;
use std::path::Path;
use zkminer_config::wallet::{KeyFile, Zeroizing};
use zkminer_config::ZkMinerConfig;

/// The live Hemi testnet deployment (743111, 2026-11-16). Every older 743111 stack is abandoned;
/// `zkminer run` claims nothing on a config that names one (and pages).
use zkminer_chain::deployment::HEMI_TESTNET_743111 as TESTNET;
/// 743111's per-job collateral floor (`MIN_COLLATERAL_AMOUNT`, 100 HEMI), for the staking advice
/// `init` prints offline (`status` and `stake --dry-run` read it from the chain).
const TESTNET_MIN_COLLATERAL_WEI: u128 = 100 * 1_000_000_000_000_000_000;
const TESTNET_RPC: &str = "https://testnet.rpc.hemi.network/rpc";
use zkminer_chain::staking::TESTNET_CHAIN_ID;
const MAINNET_CHAIN_ID: u64 = 43111;
const MAINNET_RPC: &str = "https://rpc.hemi.network";

/// The key options `init` was given.
#[derive(Debug, Clone, Copy, Default)]
pub struct KeyRequest<'a> {
    /// `--generate-key`.
    pub generate_key: bool,
    /// `--import-env-key`.
    pub import_env_key: bool,
    /// `--key-source`.
    pub key_source: Option<&'a str>,
    /// `--key-env-var`.
    pub key_env_var: Option<&'a str>,
}

/// Where `init` takes the miner's key from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyPlan {
    /// The variable (`key_source = "env"`).
    Env,
    /// A key file beside the config: a new key, or the key file already there, kept.
    Generate,
    /// The variable's value (from this process or the registry) copied into a key file beside the
    /// config, which then points at it.
    Import,
    /// `--force` over a config with no key option: the config's key settings are kept (a network
    /// change is not a key change).
    KeepExisting,
}

/// What `init` does about the key, given its options, whether it rewrites an existing config, and
/// where a key already given as the variable is (`env_key`: the place, and its address when it
/// could be read). Asked for with `--generate-key`, `--key-source file` or `--import-env-key`; by
/// default on Windows, where a key kept in the environment ends up where Low-integrity workers can
/// read it (a `setx` copy in the registry, PowerShell's command history), a key file. But on
/// Windows a key already given as the variable is never silently replaced by a new one (review 7
/// WR-1): `init` refuses and names both ways on, `--import-env-key` to keep that key and
/// `--generate-key` to leave it behind.
fn key_plan_on(
    windows: bool,
    req: KeyRequest,
    rewrites_config: bool,
    env_key: Option<(&str, Option<Address>)>,
) -> Result<KeyPlan> {
    if req.import_env_key {
        if req.generate_key || req.key_source.is_some() {
            anyhow::bail!(
                "--import-env-key makes the key file from the variable: it goes with neither \
                 --generate-key nor --key-source"
            );
        }
        return Ok(KeyPlan::Import);
    }
    match req.key_source {
        Some("env") if req.generate_key => {
            anyhow::bail!("--generate-key makes a key file: it cannot go with --key-source env")
        }
        Some("env") => return Ok(KeyPlan::Env),
        Some("file") => return Ok(KeyPlan::Generate),
        Some(other) => anyhow::bail!("unknown key source '{other}': use 'file' or 'env'"),
        None => {}
    }
    if req.generate_key {
        return Ok(KeyPlan::Generate);
    }
    if rewrites_config {
        return Ok(KeyPlan::KeepExisting);
    }
    if !windows {
        return Ok(KeyPlan::Env);
    }
    if let Some((place, address)) = env_key {
        let address = address.map_or_else(
            || "its address could not be read here".to_string(),
            |a| format!("address {a}"),
        );
        let var_flag = req
            .key_env_var
            .map(|v| format!(" --key-env-var {v}"))
            .unwrap_or_default();
        anyhow::bail!(
            "a key is already given as {place} ({address}). To keep it (its stake and payouts): \
             `zkminer init --import-env-key{var_flag}` copies it into a key file only you can read. \
             To make a new key and leave that address behind: `zkminer init --generate-key` \
             (what is staked or paid to it stays with it). To keep using the variable: \
             `zkminer init --key-source env` (only for a variable set in the miner's own \
             process, such as the shell that starts it: a copy kept with setx stops Low workers \
             from starting, and other users or processes read one kept there or in a service's \
             environment; a service needs the key file)"
        );
    }
    Ok(KeyPlan::Generate)
}

/// Where the key's variable `var` is already set: this process's environment, else (Windows) the
/// first copy kept in the registry; and its address, when the value can be read. The value is
/// read into memory zeroed on drop, and only its address is kept.
fn existing_env_key(var: &str) -> Option<(String, Option<Address>)> {
    if let Some((place, value)) = read_env_key(var) {
        let address = zkminer_config::wallet::address_of_key(&value).ok();
        return Some((place, address));
    }
    #[cfg(windows)]
    if let Some(copy) = zkminer_config::wallet_win::persisted_key_env_copies(var)
        .into_iter()
        .next()
    {
        return Some((copy.location, None));
    }
    None
}

/// The value of the key's variable `var` and where it was found: this process's environment, else
/// (Windows) the first readable copy in the registry (the user's, the machine's, then a service's
/// environment). Never logged.
fn read_env_key(var: &str) -> Option<(String, Zeroizing<String>)> {
    if let Some(v) = std::env::var_os(var) {
        let v = Zeroizing::new(v.to_string_lossy().into_owned());
        if !v.trim().is_empty() {
            return Some((format!("{var} in this process's environment"), v));
        }
    }
    #[cfg(windows)]
    if let Some(found) = zkminer_config::wallet_win::persisted_key_env_values(var)
        .into_iter()
        .find(|(_, v)| !v.trim().is_empty())
    {
        return Some(found);
    }
    None
}

/// A key file `init` keeps but did not write (`path`, of `address`): another account may have put
/// it there for the miner to adopt (in a folder other accounts may add files to, its ACL made to
/// look private), and whatever the miner stakes and earns would then go to that account's key. Said
/// plainly, with its owner and creation time, and used only when the operator types `yes` on a
/// terminal (`terminal`, `answer`); with no terminal to ask on it is refused.
fn confirm_kept_key(
    path: &Path,
    address: Address,
    terminal: bool,
    answer: impl FnOnce() -> Option<String>,
) -> Result<()> {
    println!(
        "A key file is already at {} ({}): this init did not write it.",
        path.display(),
        origin(path)
    );
    println!("Its address is {address:?}. Whatever this miner stakes and earns goes to that key:");
    println!("use it only if it is yours.");
    let refused = || {
        anyhow::anyhow!(
            "{} is not used as the key: it was not written by this init and was not confirmed. If it \
             is yours, run `zkminer init` again in a terminal and type yes; if not, move it away and \
             run `zkminer init` to make a new key",
            path.display()
        )
    };
    if !terminal {
        return Err(refused());
    }
    print!("Type yes to use it as this miner's key: ");
    let _ = std::io::Write::flush(&mut std::io::stdout());
    match answer() {
        Some(a) if a.trim().eq_ignore_ascii_case("yes") => Ok(()),
        _ => Err(refused()),
    }
}

/// Refuse to put a key file in a folder a sync client uploads (review 7 HT-1).
fn refuse_cloud_folder(key_path: &Path) -> Result<()> {
    if let Some(folder) = zkminer_config::wallet::cloud_synced_folder(key_path) {
        anyhow::bail!(
            "{} would be inside {folder}, which a sync client uploads (and keeps old versions of): \
             a key file there leaves this PC. Keep the config and its key outside it: the default \
             ~/.zkminer, or `zkminer -c <a path outside it> init`",
            key_path.display()
        );
    }
    Ok(())
}

/// The chain and router a config names (the router unknown when it names none yet, as a fresh
/// mainnet config).
fn deployment_of(config: &ZkMinerConfig) -> (u64, Option<Address>) {
    (
        config.chain.chain_id,
        config.contracts.hemi_prove.trim().parse::<Address>().ok(),
    )
}

/// Whether two deployments are one: the same chain, and the same router where both are known.
fn same_deployment(a: (u64, Option<Address>), b: (u64, Option<Address>)) -> bool {
    a.0 == b.0 && (a.1.is_none() || b.1.is_none() || a.1 == b.1)
}

/// Why `init` must not write `new` for this home: its job journal (`journal`) holds locks, still
/// live at `now` (unix seconds), of another deployment, which only a miner configured for that one
/// drives. `old`: the config being rewritten, when it could be read; an entry that records no
/// deployment is taken as its (and as unknown without it). `None` when `init` keeps the home on its
/// deployment, or nothing live is held by another.
fn network_switch_refusal(
    old: Option<&ZkMinerConfig>,
    new: &ZkMinerConfig,
    journal: &std::result::Result<crate::journal::JobJournal, String>,
    now: u64,
) -> Option<String> {
    let new_dep = deployment_of(new);
    let old_dep = old.map(deployment_of);
    if old_dep.is_some_and(|d| same_deployment(d, new_dep)) {
        return None;
    }
    let path = crate::journal::JobJournal::default_path();
    let target = format!(
        "chain {}{}",
        new_dep.0,
        new_dep
            .1
            .map(|r| format!(", router {r}"))
            .unwrap_or_default()
    );
    let held = match journal {
        Ok(j) => {
            let elsewhere = |recorded: Option<(u64, Address)>| match recorded
                .map(|(c, r)| (c, Some(r)))
                .or(old_dep)
            {
                Some(d) => !same_deployment(d, new_dep),
                None => true,
            };
            let live: Vec<u64> = j
                .iter()
                .filter(|e| e.live_at(now) && elsewhere(e.deployment()))
                .map(|e| e.lock_deadline)
                .collect();
            let unread = if elsewhere(None) { j.unparsed.len() } else { 0 };
            if live.is_empty() && unread == 0 {
                return None;
            }
            let first = live
                .iter()
                .filter(|d| **d != 0)
                .min()
                .map(|d| format!(", the first cutoff {}", zkminer_chain::exit::fmt_unix(*d)))
                .unwrap_or_default();
            format!(
                "holds {} lock(s) of another deployment than the one this config would name \
                 ({target}){first}",
                live.len() + unread
            )
        }
        Err(why) => format!(
            "cannot be read ({why}), so it may hold locks of a deployment other than the one this \
             config would name ({target})"
        ),
    };
    Some(format!(
        "this home's job journal {} {held}. Only a miner with that deployment's config drives \
         them: a config for another network now leaves each to be slashed there at its deadline. \
         Let them settle first (`zkminer stop` and wait; `zkminer status --locks` lists them), or \
         give the new network a home of its own (another account, or on Linux another HOME). To \
         write it anyway, accepting that, add --leave-held-locks",
        path.display()
    ))
}

pub fn run(
    config_path: Option<&Path>,
    force: bool,
    network: &str,
    req: KeyRequest,
    leave_held_locks: bool,
) -> Result<()> {
    // Windows: no key or config in a profile Windows deletes or resets at sign-out; a roaming one
    // is said before a key is made in it.
    #[cfg(windows)]
    if let Some(flags) = zkminer_config::wallet::profile_type() {
        let home = dirs::home_dir().unwrap_or_default();
        match zkminer_config::wallet::profile_verdict(flags, &home) {
            Err(why) => anyhow::bail!("{why}"),
            Ok(Some(warning)) => eprintln!("Warning: {warning}"),
            Ok(None) => {}
        }
    }
    let path = config_path
        .map(|p| p.to_path_buf())
        .unwrap_or_else(ZkMinerConfig::default_path);
    let exists = path.exists();

    // `--import-env-key` over an existing config without `--force` changes only its key settings.
    let import_only = exists && !force && req.import_env_key;
    if exists && !force && !import_only {
        println!("Config file already exists at {}", path.display());
        println!("Use --force to overwrite (it keeps the config's key settings), or");
        println!("--import-env-key to copy a key given as a variable into a key file.");
        return Ok(());
    }
    // The config being rewritten, for its key settings.
    let existing = if exists {
        match ZkMinerConfig::load(Some(&path)) {
            Ok(c) => Some(c),
            Err(e) if import_only => return Err(e),
            Err(e) => {
                if req.generate_key || req.import_env_key || req.key_source.is_some() {
                    None
                } else {
                    anyhow::bail!(
                        "{e:#}: its key settings cannot be kept. Give --generate-key, \
                         --import-env-key or --key-source to say where the key comes from"
                    );
                }
            }
        }
    } else {
        None
    };
    let key_env_var = req
        .key_env_var
        .map(str::to_string)
        .or_else(|| existing.as_ref().map(|c| c.wallet.key_env_var.clone()))
        .unwrap_or_else(|| zkminer_config::config::WalletConfig::default().key_env_var);
    let env_key = existing_env_key(&key_env_var);
    let plan = key_plan_on(
        cfg!(windows),
        req,
        existing.is_some() && !import_only,
        env_key.as_ref().map(|(p, a)| (p.as_str(), *a)),
    )?;

    let mut config = if import_only {
        existing.clone().unwrap_or_default()
    } else {
        let mut config = ZkMinerConfig::default();
        apply_network(&mut config, network)?;
        config
    };
    // Never off a deployment whose locks the journal still holds, unless told (before anything is
    // written: a key file included).
    if !import_only {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        if let Some(why) = network_switch_refusal(
            existing.as_ref(),
            &config,
            &crate::journal::JobJournal::peek_checked(),
            now,
        ) {
            if !leave_held_locks {
                anyhow::bail!("{why}");
            }
            println!("WARNING: {why}. --leave-held-locks was given: writing it anyway.");
        }
    }
    // `--force` rewrites the file for the network and keeps the tuning the old one had.
    let carried = match &existing {
        Some(old) if !import_only => config.carry_tuning_from(old),
        _ => Vec::new(),
    };
    config.wallet.key_env_var = key_env_var.clone();

    // The key lives beside the config, readable by this user only (see `generate_key_file`).
    // Absolute, so `zkminer run -c <this config>` finds it from any directory.
    let key_path = std::path::absolute(
        path.parent()
            .map(|d| d.join("key"))
            .unwrap_or_else(|| std::path::PathBuf::from("key")),
    )?;
    let mut imported_from = None;
    let key = match plan {
        KeyPlan::Env => {
            config.wallet.key_source = "env".to_string();
            None
        }
        KeyPlan::KeepExisting => {
            if let Some(old) = &existing {
                config.wallet = old.wallet.clone();
                if req.key_env_var.is_some() {
                    config.wallet.key_env_var = key_env_var.clone();
                }
            }
            None
        }
        KeyPlan::Generate => {
            refuse_cloud_folder(&key_path)?;
            let made = zkminer_config::wallet::generate_key_file(&key_path)?;
            if let KeyFile::Kept(address) = made {
                // Another account may have put it there for the miner to adopt (a folder others
                // may add files to): never taken without the operator's word.
                confirm_kept_key(
                    &key_path,
                    address,
                    std::io::IsTerminal::is_terminal(&std::io::stdin()),
                    || {
                        let mut line = String::new();
                        std::io::stdin().read_line(&mut line).ok().map(|_| line)
                    },
                )?;
            }
            config.wallet.key_source = "file".to_string();
            config.wallet.key_file_path = Some(key_path.to_string_lossy().into_owned());
            Some(made)
        }
        KeyPlan::Import => {
            refuse_cloud_folder(&key_path)?;
            let Some((place, value)) = read_env_key(&key_env_var) else {
                anyhow::bail!(
                    "{key_env_var} is set neither in this process's environment nor in the \
                     registry (the user's, the machine's or a service's environment) that this \
                     account can read: nothing to import. Run this as the miner's account, or name \
                     the variable with --key-env-var"
                );
            };
            let made = zkminer_config::wallet::import_key_file(&key_path, &value)?;
            config.wallet.key_source = "file".to_string();
            config.wallet.key_file_path = Some(key_path.to_string_lossy().into_owned());
            // Its copies outlive the import: the miner keeps looking for them by this name.
            config.wallet.imported_key_env_var = Some(key_env_var.clone());
            imported_from = Some(place);
            Some(made)
        }
    };

    // What this config no longer uses (a key given as the variable, the key file of the config
    // rewritten), by address where known: its stake and payouts stay with it.
    let mut left_behind = Vec::new();
    if let Some(made) = key {
        if let Some((place, address)) = &env_key {
            if *address != Some(made.address()) && plan != KeyPlan::Import {
                left_behind.push(match address {
                    Some(a) => format!("{place} ({a})"),
                    None => place.clone(),
                });
            }
        }
        if let Some(old) = existing.as_ref().map(|c| &c.wallet) {
            let old_file = old
                .key_file_path
                .as_deref()
                .filter(|_| old.key_source == "file");
            if let Some(old_file) = old_file.filter(|f| Path::new(f) != key_path) {
                left_behind.push(format!("the key file {old_file}"));
            }
        }
    }

    // Short: the network, the key settings and what differs from the defaults.
    config.save_template(Some(&path))?;
    // Windows: labelled closed to Low-integrity workers now, as the miner's start labels them, so
    // that `zkminer doctor` finds them so and a miner already running beside them never has a
    // worker that could read them.
    #[cfg(windows)]
    if let Err(why) = zkminer_prover::windows_sandbox::label_written_secrets(
        &config.wallet,
        &crate::journal::JobJournal::default_path(),
        &path,
    ) {
        eprintln!(
            "Warning: {why}. The miner tries again when it starts, and starts no worker until it \
             can."
        );
    }

    if import_only {
        println!("Config file at {} now uses the key file.", path.display());
    } else {
        println!("Config file created at {}", path.display());
        if !carried.is_empty() {
            println!("Kept from the old config: {}", carried.join(", "));
        }
        println!();
        for line in summary(network) {
            println!("{line}");
        }
    }
    for what in &left_behind {
        println!();
        println!("NOTE: this config no longer uses {what}. Whatever is staked or paid");
        println!("      to that address stays with it: keep that key until it is moved.");
    }
    println!();
    println!("Next steps:");
    match key {
        Some(KeyFile::Created(a)) => {
            println!("  1. A new key was saved to {}.", key_path.display());
            println!("     Its address is {a}");
            for line in zkminer_config::wallet::KEY_BACKUP_ADVICE {
                println!("     {line}");
            }
            println!("     Use it only for mining, and fund it with only what the miner needs.");
        }
        Some(made @ (KeyFile::Imported(a) | KeyFile::Kept(a))) if imported_from.is_some() => {
            let place = imported_from.as_deref().unwrap_or_default();
            if matches!(made, KeyFile::Kept(_)) {
                println!("  1. {} already held this key (kept).", key_path.display());
            } else {
                println!("  1. The key was copied into {}.", key_path.display());
            }
            println!("     It holds {a}, the same address as {place}.");
            #[cfg(windows)]
            let copies: Vec<(String, bool)> =
                zkminer_config::wallet_win::persisted_key_env_copies(&key_env_var)
                    .into_iter()
                    .map(|c| (c.location, c.machine_wide))
                    .collect();
            #[cfg(not(windows))]
            let copies: Vec<(String, bool)> = Vec::new();
            let in_process = std::env::var_os(&key_env_var).is_some();
            for line in import_followup(&key_env_var, &copies, in_process) {
                println!("     {line}");
            }
            for line in zkminer_config::wallet::KEY_BACKUP_ADVICE {
                println!("     {line}");
            }
        }
        Some(KeyFile::Kept(a)) | Some(KeyFile::Imported(a)) => {
            println!(
                "  1. Using the key already in {} (kept, never",
                key_path.display()
            );
            println!("     overwritten). Its address is {a}");
            println!(
                "     This init did not make it ({}): make sure it is yours.",
                origin(&key_path)
            );
        }
        None if config.wallet.key_source == "file" => {
            println!(
                "  1. The miner keeps using the key file {}.",
                config.wallet.key_file_path.as_deref().unwrap_or("(unset)")
            );
        }
        None => {
            println!("  1. Give the miner its key, either:");
            println!(
                "       zkminer init --force --generate-key --network {network}   (a new key in a"
            );
            println!("       private file; this rewrites the config)");
            println!("     or set {key_env_var} in the miner's environment.");
            #[cfg(not(windows))]
            println!(
                "     Type the key at a prompt rather than on a command line your shell saves to its history."
            );
            #[cfg(windows)]
            {
                println!("     Never type or paste it into PowerShell: with script block logging");
                println!("     on (a common policy) it is kept in an event log every account that");
                println!("     signs in here can read. Prefer the key file.");
                println!("     Not with setx or in a service's environment (NSSM's");
                println!("     AppEnvironmentExtra): other users or processes read it there,");
                println!("     and with a setx copy no prover worker starts. A service needs");
                println!("     the key file (the default without --key-source env).");
            }
        }
    }
    if import_only {
        return Ok(());
    }
    let address_hint = key.map(|m| address_hint(m.address())).unwrap_or_default();
    for line in funding_steps(network, &address_hint) {
        println!("{line}");
    }
    println!("  4. Check everything:  zkminer status");
    println!("  5. Start mining:      zkminer run   (it benchmarks your GPUs first)");
    println!("  Check it first:       zkminer doctor");
    println!("  Later, to leave:      zkminer stop (let its jobs settle), zkminer unstake --all,");
    println!("                        then zkminer withdraw 7 days on");

    Ok(())
}

/// What `init --import-env-key` says after copying the key out of the variable `var`: check the
/// address first, then delete every copy of the variable, each a full copy of the key (`copies`:
/// where the registry keeps one, and whether every user of the PC reads it; `in_process`: this
/// shell has it too), with the one command that deletes each; that the miner refuses its Low
/// workers while a copy in the user's own environment exists; and that the key is to be rotated.
/// Nothing is deleted here: the address must be checked against the stake first.
fn import_followup(var: &str, copies: &[(String, bool)], in_process: bool) -> Vec<String> {
    let mut lines = vec![
        "Check that `zkminer status` shows this address, the one your stake and".to_string(),
        format!("payouts belong to. Only then delete every copy of {var}: each is a full"),
        "copy of the key:".to_string(),
    ];
    for (place, _) in copies {
        lines.push(format!("  - {place}: {}", key_env_delete_step(var, place)));
    }
    if in_process {
        lines.push(format!(
            "  - this shell's environment: in PowerShell `Remove-Item Env:{var}`, in cmd `set {var}=`;"
        ));
        lines.push(
            "    and remove it from what sets it (a profile script, a service's environment)"
                .to_string(),
        );
    }
    if copies.is_empty() && !in_process {
        lines.push(format!(
            "  - {}",
            key_env_delete_step(var, "the place it was set")
        ));
    }
    if copies.iter().any(|(_, machine_wide)| !machine_wide) {
        lines.push(
            "While the copy in your user environment exists, `zkminer run` starts no prover"
                .to_string(),
        );
        lines.push(
            "worker (a Low-integrity worker could read it) and `zkminer doctor` fails.".to_string(),
        );
    }
    if copies.iter().any(|(_, machine_wide)| *machine_wide) {
        lines.push(
            "Every user of this PC can read a machine-wide or service copy until then.".into(),
        );
    }
    lines.push("Those copies were readable to more than the miner: plan to rotate the key".into());
    lines.push("(unstake --all, withdraw 7 days on, move the funds to a new key).".into());
    lines
}

fn key_env_delete_step(var: &str, place: &str) -> String {
    zkminer_config::wallet::key_env_delete_step(var, place)
}

/// What `init` prints after writing the config: the network it targets (on testnet the built-in
/// deployment; on mainnet, that none is built in and `[contracts]` must be filled in, which `run`
/// then checks for wiring and audited code: `ChainClient::verify_deployment`).
fn summary(network: &str) -> Vec<String> {
    if network != "testnet" {
        return vec![
            format!("Hemi mainnet (chain ID {MAINNET_CHAIN_ID}) has no HemiProve deployment yet:"),
            "  fill in [contracts] in the config before running. With no deployment built in,"
                .to_string(),
            "  `zkminer run` trusts those addresses, and checks the router's wiring and that"
                .to_string(),
            "  every contract it calls runs the audited code.".to_string(),
        ];
    }
    vec![
        format!("Pre-configured for Hemi Testnet (chain ID {TESTNET_CHAIN_ID})"),
        format!("  RPC:     {TESTNET_RPC}"),
        format!("  Router:  {}", TESTNET.router),
        format!("  Token:   {} (tHEMI — owner-minted)", TESTNET.token),
    ]
}

/// The funding address as the steps show it: EIP-55 checksummed (`Address`'s `Display`), the one
/// form a wallet can check a hand-copied address against; its `Debug` is all lowercase.
fn address_hint(address: Address) -> String {
    format!(" ({address})")
}

/// Next steps 2 and 3: funding the key's address and staking. Every step names the command that
/// does it (W10-DOC). On testnet tHEMI is minted only by its owner, and the first claim can come
/// one block after the first stake.
fn funding_steps(network: &str, address_hint: &str) -> Vec<String> {
    // What one GPU, and each GPU after the second, needs staked at the testnet floor, by the miner's
    // own caps (`collateral::stake_for_slots_under`, at the default fractions).
    let (job, stake) = super::run::collateral::advice_policies(
        super::run::collateral::DEFAULT_STAKE_FRACTION,
        TESTNET_MIN_COLLATERAL_WEI,
    );
    let for_n = |n| {
        super::run::collateral::stake_for_slots_under(n, TESTNET_MIN_COLLATERAL_WEI, job, stake)
    };
    let hemi = |wei: u128| {
        super::stake::fmt_hemi(wei)
            .trim_end_matches(".000")
            .to_string()
    };
    let (one, two, per_more) = (for_n(1), for_n(2), for_n(3).saturating_sub(for_n(2)));
    let mut lines = if network == "testnet" {
        vec![
            format!("  2. Send testnet ETH (gas) and tHEMI to the address{address_hint}. tHEMI is"),
            "     minted only by its owner: ask the HemiProve team. A claim usually locks the"
                .to_string(),
            format!(
                "     {} tHEMI floor, and the jobs held at once may lock at most half the stake: stake",
                hemi(TESTNET_MIN_COLLATERAL_WEI)
            ),
            format!(
                "     {} for one GPU, {} for two and {} more for each GPU after that.",
                hemi(one),
                hemi(two),
                hemi(per_more)
            ),
        ]
    } else {
        vec![format!(
            "  2. Send ETH (gas) and HEMI to the address{address_hint}."
        )]
    };
    lines.push(format!(
        "  3. Stake it:          zkminer stake {}   (one GPU; `zkminer status` shows more)",
        hemi(one)
    ));
    if network == "testnet" {
        lines.push(
            "                        (the first claim can come one block after the first stake)"
                .to_string(),
        );
    }
    lines
}

fn apply_network(config: &mut ZkMinerConfig, network: &str) -> Result<()> {
    match network {
        "testnet" => {
            config.chain.rpc_url = TESTNET_RPC.to_string();
            config.chain.chain_id = TESTNET_CHAIN_ID;
            // No [contracts] and no scan_from_block in the file: both come from the built-in
            // deployment at load, so the file follows the release when the deployment changes.
            config.fill_builtin_contracts();
        }
        "mainnet" => {
            config.chain.rpc_url = MAINNET_RPC.to_string();
            config.chain.chain_id = MAINNET_CHAIN_ID;
            // Mainnet addresses must be filled in by the user.
        }
        other => {
            anyhow::bail!("Unknown network '{other}' — use 'testnet' or 'mainnet'");
        }
    }
    Ok(())
}

/// When a key file kept by `init` was made, and (Windows) by whom, for the operator to check.
fn origin(path: &Path) -> String {
    let created = std::fs::metadata(path)
        .and_then(|m| m.created())
        .map(|t| {
            chrono::DateTime::<chrono::Local>::from(t)
                .format("created %Y-%m-%d %H:%M")
                .to_string()
        })
        .unwrap_or_else(|_| "creation time unknown".to_string());
    #[cfg(windows)]
    {
        let owner =
            zkminer_config::wallet::file_owner_sid(path).unwrap_or_else(|| "unknown".to_string());
        format!("{created}, owner {owner}")
    }
    #[cfg(not(windows))]
    created
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The address the funding steps name is the checksummed one, which a wallet can check a
    /// copied address against, not the lowercase `Debug` form it accepts unchecked.
    #[test]
    fn the_funding_address_is_shown_checksummed() {
        let a: Address = "0x52908400098527886e0f7030069857d2e4169ee7"
            .parse()
            .unwrap();
        let hint = address_hint(a);
        assert_eq!(hint, " (0x52908400098527886E0F7030069857D2E4169EE7)");
        assert!(funding_steps("testnet", &hint)
            .iter()
            .any(|l| l.contains(&a.to_checksum(None))));
    }

    fn req(generate_key: bool, key_source: Option<&str>) -> KeyRequest<'_> {
        KeyRequest {
            generate_key,
            key_source,
            ..KeyRequest::default()
        }
    }

    /// Windows makes a key file unless the variable is asked for; elsewhere the variable stays the
    /// default. A key file cannot be generated for an `env` key.
    #[test]
    fn windows_defaults_to_a_key_file() {
        let plan = |w, r, rewrites| key_plan_on(w, r, rewrites, None);
        assert_eq!(
            plan(true, req(false, None), false).unwrap(),
            KeyPlan::Generate
        );
        assert_eq!(
            plan(true, req(false, Some("env")), false).unwrap(),
            KeyPlan::Env
        );
        assert_eq!(plan(false, req(false, None), false).unwrap(), KeyPlan::Env);
        assert_eq!(
            plan(false, req(true, None), false).unwrap(),
            KeyPlan::Generate
        );
        assert_eq!(
            plan(false, req(false, Some("file")), false).unwrap(),
            KeyPlan::Generate
        );
        assert!(plan(true, req(true, Some("env")), false).is_err());
        assert!(plan(false, req(false, Some("vault")), false).is_err());
    }

    /// WR-1: on Windows a key already given as the variable is never replaced by a new one without
    /// asking: `init` refuses, naming the address and both ways on. `--generate-key` (explicit)
    /// and `--import-env-key` go ahead; elsewhere the variable stays the default anyway.
    #[test]
    fn a_key_given_as_the_variable_is_not_silently_replaced() {
        let a: Address = "0x00000000000000000000000000000000000000aa"
            .parse()
            .unwrap();
        let env = Some(("ZKMINER_PRIVATE_KEY in this process's environment", Some(a)));
        let refused = key_plan_on(true, req(false, None), false, env)
            .unwrap_err()
            .to_string();
        assert!(
            refused.contains("--import-env-key")
                && refused.contains("--generate-key")
                && refused.contains(&a.to_checksum(None)),
            "{refused}"
        );
        let unknown = key_plan_on(true, req(false, None), false, Some((r"HKLM\x (K)", None)))
            .unwrap_err()
            .to_string();
        assert!(unknown.contains(r"HKLM\x (K)"), "{unknown}");
        assert_eq!(
            key_plan_on(true, req(true, None), false, env).unwrap(),
            KeyPlan::Generate
        );
        let import = KeyRequest {
            import_env_key: true,
            ..KeyRequest::default()
        };
        assert_eq!(
            key_plan_on(true, import, false, env).unwrap(),
            KeyPlan::Import
        );
        assert_eq!(
            key_plan_on(false, req(false, None), false, env).unwrap(),
            KeyPlan::Env
        );
        // Import goes with no other key option.
        let both = KeyRequest {
            import_env_key: true,
            generate_key: true,
            ..KeyRequest::default()
        };
        assert!(key_plan_on(true, both, false, env).is_err());
        let with_source = KeyRequest {
            import_env_key: true,
            key_source: Some("file"),
            ..KeyRequest::default()
        };
        assert!(key_plan_on(true, with_source, false, None).is_err());
    }

    /// `init --force` over a config keeps its key settings (it changes the network, not the key)
    /// unless a key option is given.
    #[test]
    fn force_keeps_the_configs_key_unless_asked() {
        let a: Address = "0x00000000000000000000000000000000000000aa"
            .parse()
            .unwrap();
        let env = Some(("X", Some(a)));
        for windows in [true, false] {
            assert_eq!(
                key_plan_on(windows, req(false, None), true, env).unwrap(),
                KeyPlan::KeepExisting
            );
            assert_eq!(
                key_plan_on(windows, req(false, None), true, None).unwrap(),
                KeyPlan::KeepExisting
            );
            assert_eq!(
                key_plan_on(windows, req(true, None), true, env).unwrap(),
                KeyPlan::Generate
            );
            assert_eq!(
                key_plan_on(windows, req(false, Some("env")), true, None).unwrap(),
                KeyPlan::Env
            );
        }
    }

    /// W5-OP-3: `init` does not point a home at another deployment while its journal holds live
    /// locks of the one it leaves (or of one it cannot tell, or when it cannot be read), unless
    /// told; the same network, nothing live, or locks recorded for the new deployment go ahead.
    #[test]
    fn init_refuses_to_leave_a_deployment_whose_locks_the_journal_holds() {
        use crate::journal::JobJournal;
        use alloy::primitives::B256;
        let config = |network| {
            let mut c = ZkMinerConfig::default();
            apply_network(&mut c, network).unwrap();
            c
        };
        let (testnet, mainnet) = (config("testnet"), config("mainnet"));
        let now = 1_900_000_000;
        let mut j = JobJournal::default();
        j.record_claim_intent(B256::repeat_byte(1), now + 3_600, None);
        let held = Ok(j.clone());
        let why = network_switch_refusal(Some(&testnet), &mainnet, &held, now).expect("refused");
        assert!(
            why.contains("1 lock(s)")
                && why.contains("chain 43111")
                && why.contains("--leave-held-locks"),
            "{why}"
        );
        assert!(network_switch_refusal(Some(&testnet), &testnet, &held, now).is_none());
        assert!(network_switch_refusal(Some(&mainnet), &mainnet, &held, now).is_none());
        let empty = Ok(JobJournal::default());
        assert!(network_switch_refusal(Some(&testnet), &mainnet, &empty, now).is_none());
        let mut past = JobJournal::default();
        past.record_claim_intent(B256::repeat_byte(2), now - 10, None);
        assert!(network_switch_refusal(Some(&testnet), &mainnet, &Ok(past), now).is_none());
        let unreadable = Err("access denied".to_string());
        assert!(network_switch_refusal(Some(&testnet), &mainnet, &unreadable, now).is_some());
        // No config to compare (a fresh init): an entry that records the new deployment is fine;
        // one of another, or one that records none, is not.
        assert!(network_switch_refusal(None, &mainnet, &held, now).is_some());
        let e = j.entries.values_mut().next().unwrap();
        e.chain_id = Some(43111);
        e.router = Some(Address::repeat_byte(9));
        assert!(network_switch_refusal(None, &mainnet, &Ok(j.clone()), now).is_none());
        assert!(network_switch_refusal(None, &testnet, &Ok(j), now).is_some());
        // An entry that cannot be read counts as one of the deployment left.
        let mut unread = JobJournal::default();
        unread.unparsed.insert("x".into(), serde_json::Value::Null);
        assert!(network_switch_refusal(Some(&testnet), &mainnet, &Ok(unread), now).is_some());
    }

    /// A key file init did not write is used only on the operator's `yes` at a terminal; with no
    /// terminal, or any other answer, it is refused, naming the way on.
    #[test]
    fn a_key_file_init_did_not_write_is_used_only_when_confirmed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key");
        std::fs::write(&path, b"x").unwrap();
        let a = Address::repeat_byte(0xaa);
        assert!(confirm_kept_key(&path, a, true, || Some("yes\n".into())).is_ok());
        assert!(confirm_kept_key(&path, a, true, || Some(" YES ".into())).is_ok());
        for answer in [Some("y\n".to_string()), Some(String::new()), None] {
            let e = confirm_kept_key(&path, a, true, || answer.clone()).unwrap_err();
            assert!(e.to_string().contains("move it away"), "{e}");
        }
        let never = || -> Option<String> { panic!("no terminal: nothing is asked") };
        let e = confirm_kept_key(&path, a, false, never).unwrap_err();
        assert!(e.to_string().contains("in a terminal"), "{e}");
    }

    /// After an import: check the address first, then delete every copy of the variable, each a
    /// full copy of the key, with the command for each place; a copy in the user's environment
    /// keeps `run` from starting workers until it is gone; rotate.
    #[test]
    fn an_import_says_how_to_delete_every_copy_and_why() {
        let copies = [
            (r"HKCU\Environment (PK)".to_string(), false),
            (
                r"HKLM\SYSTEM\CurrentControlSet\Services\zk\Parameters (AppEnvironmentExtra)"
                    .to_string(),
                true,
            ),
        ];
        let text = import_followup("PK", &copies, true).join("\n");
        let at = |needle: &str| {
            text.find(needle)
                .unwrap_or_else(|| panic!("no {needle:?} in {text}"))
        };
        assert!(
            at("zkminer status") < at("delete every copy of PK"),
            "{text}"
        );
        assert!(text.contains("full\ncopy of the key"), "{text}");
        assert!(
            text.contains("SetEnvironmentVariable('PK', $null, 'User')"),
            "{text}"
        );
        assert!(text.contains("nssm edit"), "{text}");
        assert!(text.contains("Remove-Item Env:PK"), "{text}");
        assert!(text.contains("starts no prover"), "{text}");
        assert!(text.contains("Every user of this PC"), "{text}");
        assert!(text.contains("rotate"), "{text}");
        // Only in this process's environment (or nowhere this account can see): where to look.
        let text = import_followup("PK", &[], false).join("\n");
        assert!(
            text.contains("wherever it is set") && !text.contains("starts no prover"),
            "{text}"
        );
    }

    #[test]
    fn testnet_steps_name_the_commands() {
        let text = [summary("testnet"), funding_steps("testnet", " (0xabc)")]
            .concat()
            .join("\n");
        assert!(text.contains("HemiProve team"), "{text}");
        // The stake for one GPU at the 100 tHEMI floor, then 400 for two and 200 per GPU more.
        assert!(text.contains("zkminer stake 100 "), "{text}");
        assert!(
            text.contains("100 for one GPU, 400 for two and 200 more for each GPU"),
            "{text}"
        );
        assert!(text.contains("one block after the first stake"), "{text}");
        assert!(text.contains("(0xabc)"), "{text}");
        assert!(!text.contains("Wallet screen"), "{text}");
        assert!(text.contains(&TESTNET.router.to_string()), "{text}");
        assert!(text.contains(&TESTNET.token.to_string()), "{text}");
    }

    #[test]
    fn mainnet_is_not_described_as_testnet() {
        let text = [summary("mainnet"), funding_steps("mainnet", "")]
            .concat()
            .join("\n");
        assert!(!text.contains("Testnet"), "{text}");
        assert!(!text.contains("tHEMI"), "{text}");
        assert!(text.contains("43111"), "{text}");
        assert!(text.contains("[contracts]"), "{text}");
        assert!(text.contains("audited code"), "{text}");
        // `run` does not need an opt-in on a chain with no known deployment, and the miner never
        // suggests turning the code pins off.
        assert!(!text.contains("ALLOW_UNKNOWN_DEPLOYMENT"), "{text}");
        assert!(!text.contains("SKIP_CODE_PINS"), "{text}");
    }
}
