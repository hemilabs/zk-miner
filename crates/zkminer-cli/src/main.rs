use anyhow::Result;
use clap::{Parser, Subcommand};
use tracing_subscriber::EnvFilter;

#[cfg(windows)]
mod backtrace_lock;
mod commands;
mod console;
mod journal;
mod logging;

// risc0's test hooks (verifier trace, fault injection, the verifier model's ablation knobs) must
// be off in every zk-miner build.
const _: () = assert!(!risc0_zkvm::TEST_HOOKS, "a risc0 test hook is enabled");
const _: () = assert!(
    !risc0_evm_model::TEST_HOOKS,
    "a risc0-evm-model test hook is enabled"
);

/// Forwards each WARN/ERROR event whose message starts with `PAGE` to the dashboard's log (see
/// `commands::run::note_page`).
struct PageToDashboard;

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for PageToDashboard {
    fn on_event(&self, event: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        if *event.metadata().level() > tracing::Level::WARN {
            return;
        }
        struct Message(Option<String>);
        impl tracing::field::Visit for Message {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                if field.name() == "message" {
                    self.0 = Some(format!("{value:?}"));
                }
            }
        }
        let mut m = Message(None);
        event.record(&mut m);
        if let Some(msg) = m.0.filter(|s| s.starts_with("PAGE")) {
            commands::run::note_page(msg);
        }
    }
}

#[derive(Parser)]
#[command(
    name = "zkminer",
    version,
    about = "ZK Miner — HemiProve proving marketplace client"
)]
struct Cli {
    /// Path to config file (default: ~/.zkminer/config.toml)
    #[arg(long, short, global = true)]
    config: Option<String>,

    /// Verbosity level (-v debug, -vv more, -vvv trace)
    #[arg(long, short, action = clap::ArgAction::Count, global = true)]
    verbose: u8,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Show prover status (held locks, recent pages, balance, stake, stats). Exits 2 while a page
    /// is unacknowledged, locks are held with no miner running to drive them, or the slash latch is
    /// tripped (no new claims until it is cleared).
    Status {
        /// Acknowledge the pages shown (`~/.zkminer/logs/pages.log`): they no longer make the
        /// exit code 2
        #[arg(long)]
        ack: bool,
        /// List every lock in the job journal: job id, lock deadline and state
        #[arg(long)]
        locks: bool,
        /// Read the chain as this prover address instead of the configured key's (no key needed;
        /// nothing is signed)
        #[arg(long)]
        address: Option<alloy::primitives::Address>,
        /// Print what status shows as one JSON document (same exit code)
        #[arg(long)]
        json: bool,
    },
    /// Inspect the config
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
    },
    /// Add collateral so more GPU slots can be funded (approve + stake, in HEMI)
    Stake {
        /// Amount in HEMI (e.g. `500`, or `4.25`). NOT wei.
        amount: String,
        /// Print what would happen and send nothing
        #[arg(long)]
        dry_run: bool,
        /// Stake even though this account has transactions in flight (the miner is
        /// running). Risks displacing a pending fulfillJob and getting it slashed.
        #[arg(long)]
        force: bool,
        /// Skip the confirmation prompt
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// Request stake back out (it can be withdrawn 7 days later with `zkminer withdraw`), or
    /// cancel a pending request
    #[command(group(clap::ArgGroup::new("what").required(true).args(["amount", "all", "cancel"])))]
    Unstake {
        /// Amount in HEMI (e.g. `100`, or `4.25`). NOT wei.
        amount: Option<String>,
        /// Request all free stake (stake locked in jobs stays until they settle)
        #[arg(long)]
        all: bool,
        /// Cancel the pending request, counting it back as stake
        #[arg(long)]
        cancel: bool,
        /// Check it against the contract and send nothing
        #[arg(long)]
        dry_run: bool,
        /// Send even though the miner may be running with this key. Risks displacing a pending
        /// fulfillJob and getting it slashed.
        #[arg(long)]
        force: bool,
        /// Skip the confirmation prompt
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// Withdraw a matured unstake and any payouts the router holds for this account
    Withdraw {
        /// Check it against the contract and send nothing
        #[arg(long)]
        dry_run: bool,
        /// Send even though the miner may be running with this key. Risks displacing a pending
        /// fulfillJob and getting it slashed.
        #[arg(long)]
        force: bool,
        /// Skip the confirmation prompt
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// Check whether this miner will claim and prove jobs, and if not, why not: config, key, chain,
    /// gas, stake, and card by card what this host can prove. Sends nothing, starts no worker.
    Doctor,
    /// Stop the miner running under this home directory (from another terminal, a script or a
    /// service manager). By default it drains: no new claims, and it exits once the proofs in
    /// flight are fulfilled.
    #[command(group(clap::ArgGroup::new("mode").args(["keep_locks", "abandon", "force_exit"])))]
    Stop {
        /// Exit within minutes without releasing (exit code 75, so `Restart=on-failure` starts
        /// it again); the next start finishes the jobs held. A lock too close to its deadline
        /// for a restart to save it is released first. For restarts and upgrades.
        #[arg(long)]
        keep_locks: bool,
        /// Release every job held now (each pays its release penalty, 5% of its collateral by default), then exit
        #[arg(long)]
        abandon: bool,
        /// Exit at once, releasing nothing (exit code 130: a service is not restarted; start
        /// it again by the time it prints, ~15 min before the earliest lock's cutoff)
        #[arg(long)]
        force_exit: bool,
        /// Wait until the miner has exited, then say what it left held
        #[arg(long)]
        wait: bool,
        /// With --wait: give up waiting after this many seconds (the miner keeps stopping)
        #[arg(long, requires = "wait", value_name = "SECS")]
        timeout: Option<u64>,
    },
    /// Allow new claims again after the slash latch stopped them. After a slash (or a stake fall
    /// nothing of this miner's explains) the miner takes no new work, across restarts, until this
    /// is run; held locks are driven throughout. Prints what tripped it first.
    ResumeClaims {
        /// Skip the confirmation prompt
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// Run benchmarks to measure proving performance
    Benchmark {
        /// Output results as JSON instead of a formatted table
        #[arg(long)]
        json: bool,
        /// Additionally prove at each segment size (po2) on each card whose VRAM is known
        /// (NVIDIA) and save the results: a card then proves risc0 jobs at the fastest
        /// size that fit with a step of headroom, never below 20 if 20 proved. Costs one
        /// extra proof per po2 step per GPU. Run it with the miner stopped.
        #[arg(long)]
        calibrate: bool,
    },
    /// Start the miner
    Run {
        /// Run in headless mode (no TUI, log to console). Chosen automatically when stdout is not a
        /// terminal (a service, `nohup`, or a container started without `-t`).
        #[arg(long)]
        headless: bool,
        /// Run in mock mode (simulated marketplace, no chain/wallet needed)
        #[arg(long)]
        mock: bool,
        /// Watch the live market without taking part: run every check up to the claim, log what
        /// would be claimed, and sign and send nothing. Implies --headless.
        #[arg(long, conflicts_with = "mock")]
        watch_only: bool,
        /// The prover address to watch as (default: the configured key's address; the key itself
        /// is never used)
        #[arg(long, requires = "watch_only")]
        address: Option<alloy::primitives::Address>,
        /// Windows, when `run` refuses its account with locks held: release them all at once,
        /// rather than each near its cutoff (which leaves time to restart the miner as the right
        /// account and prove them)
        #[arg(long, conflicts_with_all = ["mock", "watch_only"])]
        release_held: bool,
        /// Start although the job journal's locks belong to another address than the configured
        /// key's (the key changed), giving them up: each is slashed at its deadline unless a miner
        /// with that key drives it. Without it such a start is refused (PAGE: KEY-CHANGED)
        #[arg(long, conflicts_with_all = ["mock", "watch_only"])]
        forget_foreign_locks: bool,
        /// Take up every lock of this key that recovery finds, also those the job journal does not
        /// record. Without it such locks are left alone (PAGE: SECOND-SENDER) when they were claimed
        /// while this miner ran, when another miner was seen on the key, or when the journal was
        /// written on another machine (a cloned VM or disk). Use it only when no other miner uses
        /// this key: two miners on one key release and prove each other's locks
        #[arg(long, conflicts_with_all = ["mock", "watch_only"])]
        adopt: bool,
    },
    /// Measure jobs as the miner sizes them before a claim, whatever their state, and print one JSON
    /// line per job: cycles, or why not. Signs and sends nothing; starts measure workers only.
    ///
    /// With --descriptor, simulate a witness-construction job that is not on chain through the
    /// miner's own pre-claim pipeline (sandboxed builder and execute, binding check) and print one
    /// JSON report; --adversarial then attacks its witness and host inputs. Linux: needs a delegated
    /// cgroup (run it under `systemd-run --user --scope -p Delegate=yes`). Windows: nothing to set up
    /// (the AppContainer sandbox).
    Simulate {
        /// A job to measure (repeatable).
        #[arg(long = "job", value_name = "JOB_ID")]
        jobs: Vec<alloy::primitives::B256>,
        /// A witness-job descriptor file (JSON, or TOML by its extension), as `zkminer witness
        /// envelope encode --descriptor-out` writes it.
        #[arg(long, conflicts_with_all = ["jobs", "stdin"])]
        descriptor: Option<std::path::PathBuf>,
        /// The builder artifact (WASM) instead of fetching it by the envelope's builderURIs; it must
        /// hash to the builderId.
        #[arg(long, requires = "descriptor", conflicts_with_all = ["jobs", "stdin"])]
        builder: Option<std::path::PathBuf>,
        /// The guest ELF instead of reading it from the ProgramRegistry; its image id must be the
        /// programId.
        #[arg(long, requires = "descriptor", conflicts_with_all = ["jobs", "stdin"])]
        elf: Option<std::path::PathBuf>,
        /// The prover address in the journal prefix (default: [witness] prover_address, else zero). A
        /// prefix job is reproduced exactly only with the real jobId and prover.
        #[arg(long, requires = "descriptor", conflicts_with_all = ["jobs", "stdin"])]
        prover: Option<alloy::primitives::Address>,
        /// The risc0 keccak po2 (`RISC0_KECCAK_PO2` of the provers).
        #[arg(long, default_value_t = 17, requires = "descriptor", conflicts_with_all = ["jobs", "stdin"])]
        keccak_po2: u8,
        /// The broker's configuration: the requester's own endpoints (default: [broker] config).
        #[arg(long, requires = "descriptor", conflicts_with_all = ["jobs", "stdin"])]
        broker_config: Option<std::path::PathBuf>,
        /// Write the witness report here instead of stdout.
        #[arg(long, requires = "descriptor", conflicts_with_all = ["jobs", "stdin"])]
        out: Option<std::path::PathBuf>,
        /// Attack the witness: re-execution under two sys_rand seeds (the public rule's and a random
        /// one), two po2s and two keccak po2s, a differential run against two evm-rpc providers,
        /// then structured and generic mutations of W, each with a share of the time left. Exits
        /// non-zero unless the verdict is `pass`.
        #[arg(long, requires = "descriptor", conflicts_with_all = ["jobs", "stdin"])]
        adversarial: bool,
        /// The adversarial run's bound, in seconds.
        #[arg(long, default_value_t = commands::simulate_witness::DEFAULT_ADVERSARIAL_SECS, requires = "adversarial")]
        adversarial_secs: u64,
        /// Byte flips at sampled offsets of W.
        #[arg(long, default_value_t = commands::simulate_witness::DEFAULT_FLIPS, requires = "adversarial")]
        flips: usize,
        /// The most mutations executed: the scheme's structured ones first, then the generic ones
        /// (0 runs none, and the verdict is `incomplete`).
        #[arg(long, default_value_t = commands::simulate_witness::MAX_MUTATIONS, requires = "adversarial")]
        max_mutations: usize,
        /// The scheme id whose structured mutations apply (default: the journal header's first word).
        #[arg(long, requires = "adversarial")]
        scheme: Option<u64>,
        /// The two `[[evm_rpc]]` aliases of the broker configuration for the differential run
        /// (default: the first two serving the job's chain; with fewer than two the verdict is at
        /// best `incomplete`).
        #[arg(long, value_delimiter = ',', requires = "adversarial")]
        providers: Option<Vec<String>>,
        /// The largest W --adversarial attacks, in bytes: it runs in this process, unsandboxed, and
        /// its peak memory is about 4 × |W| for the generic mutations and up to about 32 × |W| for a
        /// scheme-1 W of many small trie nodes.
        #[arg(long, default_value_t = commands::simulate_witness::DEFAULT_ADVERSARIAL_MAX_W_BYTES, requires = "adversarial")]
        adversarial_max_w_bytes: u64,
        /// With --descriptor, this host's maxGuestCycles maximum (over [witness] max_guest_cycles). A
        /// miner with neither derives its own from its cards and proving timeout, which simulate
        /// cannot: without one, the job is judged against 2^34 and that check is listed as not done.
        #[arg(long, requires = "descriptor", conflicts_with_all = ["jobs", "stdin"])]
        max_guest_cycles: Option<u64>,
        /// With --descriptor, the journal header's length in bytes, which the binding must pin whole
        /// (a scheme-1 W declares it; give it for a W of another layout, or --adversarial fails).
        /// At least 1: a header starts with its scheme word.
        #[arg(long, requires = "descriptor", conflicts_with_all = ["jobs", "stdin"], value_parser = header_bytes_arg)]
        header_bytes: Option<usize>,
        /// Then read requests from stdin until EOF, one per line: a job id, or
        /// {"jobId": "0x…", "submitTx": "0x…", "publicValues": "0x…", "singleRun": true} (the submitting
        /// tx saves the descriptor's log scan; the fulfil's public values let the report say whether
        /// the measured journal is the proven one; `singleRun` measures a risc0 job once at `--po2`).
        #[arg(long)]
        stdin: bool,
        /// The risc0 segment size run first, reported on a tie, and the only one for `singleRun`.
        /// Otherwise a risc0 job runs at all seven sizes and the lowest figure is reported. With
        /// --descriptor, the sizes to execute at and to judge maxGuestCycles at, as a miner whose
        /// cards prove at them does: one (`20`), a range (`16..22`, every size) or a list (`16,20`).
        /// Default: the sizes this configuration's cards prove at (its benchmark cache and
        /// prover.risc0_job_po2), else every job size, 16..=22, each judged on its own: a job over
        /// maxGuestCycles at some sizes only is reported with them, since whether a miner serves it
        /// then depends on the size its cards prove at.
        #[arg(long)]
        po2: Option<String>,
        /// Bound on one execution, in seconds: at least 60 (a lower value is raised to it), at most
        /// 86400. An SP1 worker's one-time setup is not part of it.
        #[arg(long, default_value_t = 600)]
        execute_timeout_secs: u64,
        /// Bound on deriving one program's id, in seconds: at least 60, at most 86400 (SP1's setup on
        /// the CPU: seconds for a small guest, minutes for a large one). Requests are served one at a
        /// time, so this also bounds how long one new program can hold the queue.
        #[arg(long, default_value_t = 900)]
        program_id_timeout_secs: u64,
        /// The largest cycle count reported as `measured`; a measurement above it (risc0's keccak
        /// charge included) is reported `too_heavy`, with the count in its reason.
        #[arg(long, default_value_t = commands::simulate::DEFAULT_MAX_CYCLES)]
        max_cycles: u64,
        /// How long, in seconds, a program whose ELF did not bind (refused, a different id, or a
        /// derivation that timed out) is answered from memory instead of downloaded and derived
        /// again; 0 = never remembered.
        #[arg(long, default_value_t = commands::simulate::DEFAULT_PROGRAM_FAILURE_TTL_SECS)]
        program_failure_ttl_secs: u64,
        /// The risc0 worker binary (e.g. zkminer-prove-risc0-cpu); overrides the config. With
        /// --descriptor, the execute worker (default: [witness] execute_binary).
        #[arg(long)]
        risc0_worker: Option<std::path::PathBuf>,
        /// The SP1 worker binary (zkminer-prove-sp1); overrides the config. With --descriptor, for an
        /// sp1.groth16.v1 job: its sandboxed execute (default: [witness] sp1_execute_binary) and the
        /// measure worker that checks the ELF's vkey hash against programId.
        #[arg(long)]
        sp1_worker: Option<std::path::PathBuf>,
        /// Where to keep the ELF and program-id caches (default ~/.zkminer/simulate). With
        /// --descriptor, where the run's throwaway retention store, broker spool and broker
        /// configurations go (under witness-runs/, removed at the end): it must be on a real
        /// filesystem, not tmpfs, which the store refuses.
        #[arg(long)]
        cache_dir: Option<std::path::PathBuf>,
        /// Run although a miner (or a benchmark) holds ~/.zkminer/miner.lock: simulate's workers
        /// then share the cards and the RPC with it (a witness simulation's broker takes half of
        /// each endpoint's rates). Without it, simulate refuses to start beside one.
        #[arg(long)]
        beside_miner: bool,
    },
    /// Register fibonacci-sp1-guest and submit a test job (SP1 demo)
    #[cfg(feature = "sp1-demo")]
    Sp1Demo {
        /// Fibonacci N value to prove (input to guest)
        #[arg(long, default_value_t = 42)]
        input: u32,
    },
    /// Witness-construction jobs: set up and check what serving them needs, and requester tooling
    /// (envelope, binding)
    Witness {
        #[command(subcommand)]
        command: WitnessCommand,
    },
    /// Store a witness builder (or a guest ELF) on the HemiProve chain as contract code
    /// (`hemi-code`), paced so it never pushes the chain's DA backlog toward a router pause
    Artifact {
        #[command(subcommand)]
        command: ArtifactCommand,
    },
    /// SP1 on the Apple GPU (macOS): whether this miner proves SP1 jobs there, and why
    Sp1Metal {
        #[command(subcommand)]
        command: Sp1MetalCommand,
    },
    /// Initialize config file with defaults
    Init {
        /// Overwrite existing config
        #[arg(long)]
        force: bool,
        /// Target network: "testnet" (default) or "mainnet"
        #[arg(long, default_value = "testnet")]
        network: String,
        /// Generate a private key into ~/.zkminer/key (readable by you only; an existing key there
        /// is kept, never overwritten) and point the config at it
        #[arg(long)]
        generate_key: bool,
        /// Where the miner takes its key from: "file" (a key file, as --generate-key; the default
        /// on Windows) or "env" (the ZKMINER_PRIVATE_KEY variable; the default elsewhere). With
        /// --force and none of these options, the config's key settings are kept
        #[arg(long, value_parser = ["file", "env"])]
        key_source: Option<String>,
        /// Copy the key given as the variable (ZKMINER_PRIVATE_KEY, or --key-env-var) into a key
        /// file readable by you only, beside the config, and point the config at it. Reads it from
        /// this process's environment, else from the registry (Windows: the user's, the machine's
        /// or a service's environment); never deletes it. Over an existing config, changes only its
        /// key settings
        #[arg(long, conflicts_with_all = ["generate_key", "key_source"])]
        import_env_key: bool,
        /// The variable the key is given as (default: the config's, else ZKMINER_PRIVATE_KEY)
        #[arg(long, value_name = "NAME")]
        key_env_var: Option<String>,
        /// Write a config for another network although this home's job journal still holds locks
        /// of the one it leaves: each is then slashed at its deadline unless a miner with that
        /// deployment's config drives it. Without it `init` refuses
        #[arg(long)]
        leave_held_locks: bool,
    },
}

#[derive(Subcommand)]
enum Sp1MetalCommand {
    /// Print what `zkminer run` started from this shell with this config would do (after a
    /// `format=zkminer-sp1-metal-status-v1` line): `state=on|off`,
    /// `source=env|invalid-env|config|default|platform`, `default=on|off` (this Mac's chip and RAM
    /// rule alone) and `reason=` (the miner's own line). Reads the environment
    /// (ZKMINER_SP1_METAL), the config ([prover] sp1_metal) and the chip and RAM only: no network,
    /// no worker, nothing written.
    Status,
}

#[derive(Subcommand)]
enum ConfigCommand {
    /// The config the miner runs with: each value and where it comes from (the built-in default,
    /// the file, an environment variable, the built-in deployment), keys it does not read, the
    /// dangerous overrides set, and the deployment it checks against. Prints no key material, and
    /// URLs only to their host.
    Show {
        /// One JSON document instead of text
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)] // parsed once per run
enum WitnessCommand {
    /// Initialise the retention store in an empty (or new) directory and print its store_uuid for
    /// `[retention] store_uuid`. The miner never creates a store itself.
    InitStore {
        /// The store directory (default: `[retention] dir`). On its own filesystem, never tmpfs.
        #[arg(long)]
        dir: Option<std::path::PathBuf>,
        /// Refuse a directory that is not a mount point (on Windows, the root of a volume).
        #[arg(long)]
        require_dedicated_mount: bool,
        /// Accept a filesystem other than ext4, xfs, btrfs, zfs or f2fs (never tmpfs); on Windows,
        /// other than NTFS or ReFS.
        #[arg(long)]
        allow_any_filesystem: bool,
    },
    /// Run the sandbox self-test (and, with a `[broker]` section, the broker's), as the miner does
    /// at startup and hourly. Linux: needs a delegated cgroup (run it under
    /// `systemd-run --user --scope -p Delegate=yes`). Windows: runs the probe in each role's
    /// AppContainer; nothing to set up.
    SelfTest {
        /// The sandbox probe binary (default, next to zkminer: `zkminer-witness-sandbox-probe`;
        /// Windows: `zkminer-witness-winsandbox-probe.exe`).
        #[arg(long)]
        probe: Option<std::path::PathBuf>,
    },
    /// Requester tooling: write a witness-job envelope (`inputData`) from a spec, or explain one
    Envelope {
        #[command(subcommand)]
        command: EnvelopeCommand,
    },
    /// Requester tooling: compute a job's journal binding from its own parameters, or check which
    /// journal bytes a binding leaves free
    Binding {
        #[command(subcommand)]
        command: BindingCommand,
    },
}

#[derive(Subcommand)]
enum ArtifactCommand {
    /// Publish FILE in the hemi-code format: chunks of at most 24,575 bytes deployed as `0x00`-
    /// prefixed data contracts, then a manifest; prints the locator only after every deployment is
    /// at or below the safe head and the artifact was read back there with the miner's checks.
    /// Paced: one chunk in flight, at most one send per block and per block time of wall clock, and
    /// only while the DA backlog is under 250 KB, the safe-head lag at most 300 s, the router not
    /// paused and the head fresh. About twenty minutes per MiB.
    ///
    /// The key is an encrypted keystore of its own (never the miner's): refused when it is staked
    /// as a prover, authorized as an operator, the configured prover, or has pending transactions
    /// it did not send. Every request goes through the network guard: a node on loopback or the LAN
    /// is reachable only with `[dev] private_network` for this chain in the configuration. The RPC
    /// is trusted for the pacing readings and the key checks (hence https://, and --verify-rpc-url
    /// to check it against a second provider).
    Publish {
        /// The artifact: a WASM builder, or a guest ELF (a risc0 program binary or a RISC-V ELF, RV32 or
        /// RV64 as SP1 guests are).
        file: std::path::PathBuf,
        /// What FILE is; it must parse as one (publication is permanent).
        #[arg(long, value_parser = ["builder", "elf"])]
        kind: String,
        /// The HemiProve chain's RPC (never the miner's [chain] rpc_url while it runs): https:// unless
        /// the configuration's developer mode is for this chain. The publisher trusts it for the
        /// pacing gate's readings and the key checks. A URL carrying a provider key is better given
        /// by --rpc-url-file or ZKMINER_PUBLISH_RPC_URL (argv is visible to every local user).
        #[arg(long, conflicts_with = "rpc_url_file")]
        rpc_url: Option<String>,
        /// Read the RPC URL from this file (its first line).
        #[arg(long)]
        rpc_url_file: Option<std::path::PathBuf>,
        /// A second RPC of the same chain, from another provider: each deployment's receipt must show
        /// the same block there before the next chunk is signed, and the read-back is repeated
        /// there, so one lying or intercepted RPC cannot collect the chunks unsent.
        #[arg(long, conflicts_with = "verify_rpc_url_file")]
        verify_rpc_url: Option<String>,
        /// Read the second RPC's URL from this file (its first line).
        #[arg(long)]
        verify_rpc_url_file: Option<std::path::PathBuf>,
        /// The HemiProve chain id the RPC must serve.
        #[arg(long)]
        chain_id: u64,
        /// The publisher's encrypted keystore (Web3 Secret Storage JSON).
        #[arg(long)]
        keystore: std::path::PathBuf,
        /// Read the keystore password from this file descriptor instead of the terminal: 3 or above,
        /// a pipe or a regular file the caller opened for this command (`3<file`, or a pipe).
        #[cfg(target_os = "linux")]
        #[arg(long)]
        password_fd: Option<i32>,
        /// Read the keystore password from this file (its first line) instead of the console. The
        /// file is left as it is: keep it where only you can read it, and delete it when done.
        #[cfg(windows)]
        #[arg(long)]
        password_file: Option<std::path::PathBuf>,
        /// The HemiProve router (default: the known deployment's on --chain-id).
        #[arg(long)]
        router: Option<alloy::primitives::Address>,
        /// The first block of the operator check's log scan (default: the known deployment's).
        #[arg(long)]
        from_block: Option<u64>,
        /// The tip in wei (default: the inclusion floor measured from recent blocks).
        #[arg(long)]
        tip_wei: Option<u128>,
        /// This command's own request rate limit.
        #[arg(long, default_value_t = 4)]
        max_requests_per_sec: u32,
        /// The least wall-clock time between two sends, in milliseconds (default: the chain's block
        /// time: 12 s on Hemi, else measured over the last 64 blocks; at least 1 s outside
        /// developer mode, and never below a known chain's block time). Paces the publisher
        /// whatever the RPC reports.
        #[arg(long)]
        block_time_ms: Option<u64>,
        /// Record each mined deployment in this file, and on a later run of the same file to the
        /// same chain reuse the chunks it lists (their code checked on chain) instead of sending
        /// them again.
        #[arg(long)]
        progress: Option<std::path::PathBuf>,
        /// Send after the cost preview without asking.
        #[arg(long)]
        yes: bool,
        /// Print the preview on stderr and the result on stdout as JSON.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum EnvelopeCommand {
    /// Encode `inputData = WITNESS_JOB_TAG_V1 ‖ abi.encode(WitnessJobV1)` from a TOML (`.toml`) or
    /// JSON spec and print it as 0x hex. A bare envelope spec has the envelope's fields; a job spec
    /// has `program_id`, a `[binding]` and an `[envelope]` table and also yields the descriptor file
    /// `zkminer simulate --descriptor` reads. The result is checked with the miner's own decoder.
    Encode {
        /// The spec file.
        spec: std::path::PathBuf,
        /// The builder artifact (WASM): its sha256 is the builderId (and must equal a given one).
        #[arg(long)]
        builder: Option<std::path::PathBuf>,
        /// Write the 0x hex inputData here instead of stdout.
        #[arg(long)]
        out: Option<std::path::PathBuf>,
        /// Write the descriptor file here (job specs only).
        #[arg(long)]
        descriptor_out: Option<std::path::PathBuf>,
        /// Print one JSON document (inputData, its hash, the descriptor and binding).
        #[arg(long)]
        json: bool,
    },
    /// Explain an inputData: what the miner's decoder makes of it, each builderURI as a miner on
    /// `--chain-id` reads it, and the envelope as an editable spec. Exits non-zero when the miner
    /// would skip it.
    Decode {
        /// 0x hex, or a file of 0x hex or raw bytes.
        input: String,
        /// The HemiProve chain the job is on (decides which hemi-code locators are usable).
        #[arg(long, default_value_t = 743111)]
        chain_id: u64,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)] // parsed once per run
enum BindingCommand {
    /// `journalFields` and `expectedJournalHash` from the requester's own parameters: FIELDS over
    /// the whole header (one `--word` per header word, in order), FULL over a statement known in full
    /// at submit (`--full-statement`), or NONE (`--none`, assigned jobs only). Never take these from a
    /// prover's journal.
    Compute {
        /// A header word, `type:value`: uintN, bool, address, bytesN, bytes32, keccak:<text>, word.
        #[arg(long = "word", value_name = "TYPE:VALUE")]
        words: Vec<String>,
        /// FULL: the whole statement (the journal after any prefix), 0x hex.
        #[arg(long, conflicts_with_all = ["words", "none"])]
        full_statement: Option<String>,
        /// NONE: nothing bound (only with an assigned prover: give it with --assigned).
        #[arg(long, conflicts_with = "words")]
        none: bool,
        /// The job's assigned prover: a NONE binding without one fails (the router refuses it).
        #[arg(long)]
        assigned: Option<alloy::primitives::Address>,
        /// Without the journal-prefix marker (the marker is the default for open witness jobs).
        #[arg(long)]
        no_prefix: bool,
        /// The SP1 proof-nonce marker instead of the journal-prefix marker (`--proof-system sp1`
        /// only): the seal carries getProofNonce(jobId, prover), the guest's input is W alone, and
        /// the binding applies to the whole journal.
        #[arg(long)]
        proof_nonce: bool,
        /// FULL hashes the program id.
        #[arg(long)]
        program_id: Option<alloy::primitives::B256>,
        /// `risc0`, `sp1` (sp1.groth16.v1), a proof system's label, or a 0x proof-system id.
        #[arg(long, default_value = "risc0")]
        proof_system: String,
        #[arg(long)]
        json: bool,
    },
    /// The mutation check: change each byte of a statement in turn, recompute the router's hash, and
    /// report which bytes the binding leaves free. Non-zero exit when a header byte is free, the
    /// header's length is unknown (FIELDS) or longer than the statement, a range ends past the
    /// statement, the expected hash does not match or is not given, the router would refuse the
    /// binding at submit, or the binding is NONE without --assigned.
    Check {
        /// A descriptor file (its journalFields, expectedJournalHash and programId).
        #[arg(long)]
        descriptor: Option<std::path::PathBuf>,
        #[arg(long)]
        journal_fields: Option<alloy::primitives::B256>,
        #[arg(long)]
        expected_journal_hash: Option<alloy::primitives::B256>,
        #[arg(long)]
        program_id: Option<alloy::primitives::B256>,
        /// `risc0`, `sp1` (sp1.groth16.v1), a proof system's label, or a 0x proof-system id
        /// (default: the descriptor's, else risc0).
        #[arg(long, default_value = "risc0")]
        proof_system: String,
        /// The header words, as `compute` takes them: the statement is their concatenation.
        #[arg(long = "word", value_name = "TYPE:VALUE")]
        words: Vec<String>,
        /// A whole journal (prefix included for a journal-prefix job): 0x hex or a file.
        #[arg(long, conflicts_with = "statement")]
        journal: Option<String>,
        /// The statement (the journal after any prefix): 0x hex or a file.
        #[arg(long)]
        statement: Option<String>,
        /// The header's length in bytes (default: 32 × the words given). At least 1: a header starts
        /// with its scheme word.
        #[arg(long, value_parser = header_bytes_arg)]
        header_bytes: Option<usize>,
        /// The job's assigned prover (default: the descriptor's): a NONE binding without one fails.
        #[arg(long)]
        assigned: Option<alloy::primitives::Address>,
        /// W, the file's raw bytes as the builder wrote them (never decoded, even when they read as
        /// 0x hex: the guest gets these bytes): report the guest input's sha256 as a bundle records
        /// it (sha256(abi.encode(jobId, prover) ‖ W) under the journal-prefix marker, else
        /// sha256(W)).
        #[arg(long)]
        witness: Option<std::path::PathBuf>,
        /// The job id the router assigned at submit (default: the `jobId` the descriptor file names),
        /// for the prefix and the proof nonce.
        #[arg(long)]
        job_id: Option<alloy::primitives::B256>,
        /// The prover that locks the job, for the prefix and the proof nonce.
        #[arg(long)]
        prover: Option<alloy::primitives::Address>,
        /// With --router, --prover and the job: under the proof-nonce marker, report
        /// getProofNonce(jobId, prover), the word the seal must carry, and its limbs.
        #[arg(long)]
        chain_id: Option<u64>,
        /// The HemiProve router proxy, for the proof nonce.
        #[arg(long)]
        router: Option<alloy::primitives::Address>,
        #[arg(long)]
        json: bool,
    },
}

/// What `main` takes from the process before the async runtime starts.
#[derive(Default)]
struct Early {
    /// `artifact publish --password-fd N`, checked and owned.
    #[cfg(target_os = "linux")]
    password_fd: Option<std::os::fd::OwnedFd>,
    /// Windows: `run` refused its account (the refusal). With locks in the journal, read once
    /// logging is up, it holds them, starting no worker, releases each near its cutoff, then exits
    /// with it (`commands::run::release_for_refused_account`); without, it exits with it at once.
    #[cfg(windows)]
    refused_account: Option<String>,
}

impl Early {
    /// Whether this run only releases what a refused account holds.
    fn refused_account(&self) -> bool {
        #[cfg(windows)]
        return self.refused_account.is_some();
        #[cfg(not(windows))]
        false
    }
}

/// The log filter: `-v` (debug), `-vv` (debug everywhere), `-vvv` (trace) when given; else
/// `RUST_LOG` when it is set and parses; else `quiet`. A `RUST_LOG` that does not parse is
/// returned as a warning to log, and `quiet` is used.
///
/// A run's writers keep the miner's own warnings, and its page layers every page, whatever this
/// filter says (`logging::writer_filter`, `logging::page_filter`).
fn log_filter(verbose: u8, quiet: &str, rust_log: Option<String>) -> (String, Option<String>) {
    let by_flag = match verbose {
        0 => None,
        1 => Some("info,zkminer=debug"),
        2 => Some("debug"),
        _ => Some("trace"),
    };
    if let Some(f) = by_flag {
        return (f.to_string(), None);
    }
    match rust_log.filter(|v| !v.trim().is_empty()) {
        None => (quiet.to_string(), None),
        Some(v) => match EnvFilter::try_new(&v) {
            Ok(_) => (v, None),
            Err(e) => (
                quiet.to_string(),
                Some(format!(
                    "RUST_LOG={v:?} is not a log filter ({e}): ignored, using the default"
                )),
            ),
        },
    }
}

/// The `RUST_LOG` value [`log_filter`] uses when no `-v` is given: set, not blank, and parsing.
fn rust_log_in_use(rust_log: Option<String>) -> Option<String> {
    rust_log.filter(|v| !v.trim().is_empty() && EnvFilter::try_new(v).is_ok())
}

/// Runs the command; an error it returns is printed as `main -> Result` would print it, but with
/// every URL cut to its scheme and host: an RPC client's error embeds the request URL, and an
/// operator's RPC URL carries its API key in the path, the query or the userinfo.
fn main() -> std::process::ExitCode {
    // A panic that unwinds out of the run still writes out the console and the log file, and
    // puts the console's mode back.
    let _exit = console::BeforeExit;
    let code = match run_cli() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            let text = format!("Error: {}", main_error_text(&e));
            if logging::file_log_active() {
                tracing::error!(target: logging::FILE_ONLY, "{text}");
            }
            // Through the console queue, after what a run queued before it: a stderr nobody reads
            // (a stalled service pipe, a paused console) must not keep the process from exiting.
            console::err_line(&text);
            std::process::ExitCode::FAILURE
        }
    };
    // What was queued for the terminal, written out (bounded), and the console's mode back.
    console::before_exit();
    code
}

/// What [`main`] prints for an error: its chain (`{:?}`), control characters (but line breaks) and
/// bidi controls stripped and URLs redacted (`clean_error_lines`): an RPC's error message reaches
/// the operator's terminal through it.
fn main_error_text(e: &anyhow::Error) -> String {
    zkminer_chain::programs::clean_error_lines(&format!("{e:?}"))
}

fn run_cli() -> Result<()> {
    // The miner holds the operator's signing key. Non-dumpable, its `/proc/<pid>` entries belong to
    // root, so no other process of this uid can read its memory or environment (`mem`, `environ`,
    // `maps`, `fd`), whatever the host's `ptrace_scope`, and it leaves no core dump. Its own reads of
    // `/proc/self` it needs are world-readable files; the processes it starts are dumpable again
    // once they exec (the workers, whose `/proc` entries the dispatcher reads).
    #[cfg(target_os = "linux")]
    // SAFETY: a plain prctl.
    unsafe {
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
    }
    // Windows: the standard library's backtrace lock is the miner's own before anything could
    // wait on it (see `backtrace_lock`).
    #[cfg(windows)]
    backtrace_lock::protect();
    // Windows: libraries loaded by name come from beside the program or System32 only.
    #[cfg(windows)]
    zkminer_prover::windows_sandbox::restrict_library_search();
    // Windows has no dumpable flag: the miner's process and threads refuse every other process of
    // this user (a prover worker that a guest took over included) all but seeing and ending it, so
    // none can read its memory or run code in it. See `windows_sandbox`.
    #[cfg(windows)]
    if let Err(e) = zkminer_prover::windows_sandbox::lock_down_this_process() {
        eprintln!(
            "warning: the miner's process could not be locked to this user ({e}): other processes \
             of this user can read its memory"
        );
    }
    // Windows Error Reporting cannot open the locked-down process, so a crash would hang it: record
    // the crash in ~/.zkminer/crashes and exit with its code instead. See `windows_crash`.
    #[cfg(windows)]
    zkminer_prover::windows_crash::install();
    let cli = Cli::parse();
    // Windows: no mining as LocalSystem, LocalService or NetworkService, or as an administrator
    // under a service logon (every worker, and so every requester's guest, would run as it too),
    // nor when the account cannot be told, unless the operator says so. See `windows_sandbox`.
    #[cfg(windows)]
    let mut refused_account = None;
    #[cfg(windows)]
    if matches!(cli.command, Commands::Run { .. }) {
        use zkminer_prover::windows_sandbox as sandbox;
        if let Some(refusal) = sandbox::account_refusal(
            &sandbox::account_risk(),
            sandbox::privileged_account_allowed(),
        ) {
            // Locks in the journal (a LocalSystem service upgraded in place to this build): released
            // first, with no worker started, rather than stranded until slashed; a run that holds
            // none (watch-only, mock) is refused at once. Decided in `run`, once logging is up: the
            // journal's own pages (a corrupt file moved aside, an entry that does not parse) must
            // reach the log.
            refused_account = Some(refusal);
        }
        // Every privilege but traverse checking and two GPU runtimes may use, removed for good
        // before any thread or child starts: a service logon's SeImpersonatePrivilege (the SERVICE
        // group's) would let a requester's guest that broke out of a worker reach SYSTEM. Each
        // worker's token is a copy of this one, and is checked again before it runs. (A refused
        // account's release starts none.)
        if let Err(e) = zkminer_prover::windows_account::strip_this_process() {
            if !sandbox::privileged_account_allowed() && refused_account.is_none() {
                let refusal = format!(
                    "refusing to run: this process's privileges could not be removed ({e}), and \
                     its prover workers would hold them too (with SeImpersonatePrivilege, a \
                     requester's guest that broke out of one could reach SYSTEM). Run the miner \
                     as a dedicated standard user (README: Windows service). To run anyway, \
                     accepting that, set {}=1",
                    sandbox::ALLOW_PRIVILEGED_ACCOUNT_ENV
                );
                // Review 6 M6-3: locks in the journal are held and released as a refused
                // account's are, rather than stranded (decided in `run`, as above).
                refused_account = Some(refusal);
            }
        }
    }
    // `zkminer simulate` runs requesters' guests too (in measure workers, and a witness job's builder
    // and execute in sandboxes), so it is refused on the same accounts as `run`, and its privileges
    // are removed the same way, before any thread or child starts. It holds no lock: a refusal is
    // final.
    #[cfg(windows)]
    if matches!(cli.command, Commands::Simulate { .. }) {
        use zkminer_prover::windows_sandbox as sandbox;
        if let Some(refusal) = sandbox::account_refusal(
            &sandbox::account_risk(),
            sandbox::privileged_account_allowed(),
        ) {
            anyhow::bail!("zkminer simulate: {refusal}");
        }
        if let Err(e) = zkminer_prover::windows_account::strip_this_process() {
            if !sandbox::privileged_account_allowed() {
                anyhow::bail!(
                    "zkminer simulate: refusing to run: this process's privileges could not be \
                     removed ({e}), and the workers that run a requester's guest would hold them \
                     too. Run it as a dedicated standard user. To run anyway, accepting that, set \
                     {}=1",
                    sandbox::ALLOW_PRIVILEGED_ACCOUNT_ENV
                );
            }
        }
    }
    // `--password-fd N` is taken now, while every open descriptor above 2 is one the caller passed:
    // once the runtime, the network guard or a connection has opened its own, a number the caller
    // did not open could name one of them (and reading it to the end would close it).
    #[allow(unused_mut)]
    let mut early = Early::default();
    #[cfg(windows)]
    {
        early.refused_account = refused_account;
    }
    #[cfg(target_os = "linux")]
    if let Commands::Artifact {
        command:
            ArtifactCommand::Publish {
                password_fd: Some(fd),
                ..
            },
    } = &cli.command
    {
        early.password_fd = Some(commands::artifact::keys::take_password_fd(*fd)?);
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        // Blocking threads made in ordinary operation stay for reuse: when none is idle and the OS
        // refuses a new one (at the Windows commit limit), `spawn_blocking` panics in its caller.
        // An idle thread costs its stack's reserve and a few pages.
        .thread_keep_alive(std::time::Duration::from_secs(24 * 3600))
        .enable_all()
        .build()?;
    // A panic in the run's own body (not in a task: its start-up, its stop) unwinds out of here.
    // Dropping the runtime then waited, without a limit, for every blocking task still running (a
    // proof, a hung driver call), with the instance lock held: nothing restarted the miner and
    // `zkminer stop` got no answer. It now waits 10 s at most before the panic goes on (exit 101).
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        runtime.block_on(run(cli, early))
    })) {
        Ok(result) => result,
        Err(panic) => {
            runtime.shutdown_timeout(std::time::Duration::from_secs(10));
            std::panic::resume_unwind(panic)
        }
    }
}

#[cfg_attr(not(target_os = "linux"), allow(unused_variables))]
async fn run(cli: Cli, early: Early) -> Result<()> {
    // Only setup stderr tracing for headless/CLI modes.
    // In TUI mode, any stderr output (from any thread) corrupts the alternate screen.
    let tui_requested = matches!(&cli.command,
        Commands::Run { headless, watch_only, .. } if !headless && !watch_only
    ) && !early.refused_account();
    // The TUI draws on stdout. Without a terminal there (a systemd unit, `nohup`, `docker run`
    // without `-t`) it cannot start, and the miner used to come up, fail to enter raw mode, log that
    // to a file and shut down. Run headless instead, and say so.
    let no_terminal = tui_requested && !stdout_is_terminal();
    let is_tui = tui_requested && !no_terminal;
    let log_filter_warning: Option<String>;

    if is_tui {
        // TUI mode: suppress forwarding of worker-process stderr. The worker dup2's each guest's
        // stdout onto the worker stderr pipe, so a malicious guest can emit unbounded output; forwarded
        // to the daily-rotated, size-uncapped log it fills the operator's disk, and its ungated
        // "[WITSUM]" eprintln path would corrupt the alternate screen. The drainer still READS the pipe
        // (so the worker never blocks on a full pipe) — it just does not forward while suppressed.
        // (Headless counts it instead, and forwards it only on ZKMINER_WORKER_OUTPUT=stderr.)
        zkminer_prover::worker::set_worker_output(zkminer_prover::worker::WorkerOutput::Suppress);
        // TUI mode: log to file instead of stderr (stderr output corrupts the alternate screen).
        let log_dir = dirs::home_dir()
            .unwrap_or_else(|| std::path::PathBuf::from("."))
            .join(".zkminer")
            .join("logs");
        // Two weeks of daily files, so a submitter who floods log-worthy events (bad jobs, rejected
        // URIs, failed proofs) cannot fill the operator's disk. A file that cannot be opened stops
        // nothing: it is paged below and tried again (`logging::LogFile`).
        let (log_file, log_unopened) = logging::LogFile::open(&log_dir);
        let (non_blocking, guard) = tracing_appender::non_blocking(log_file);
        // Kept until the process exits, so the non-blocking writer flushes then.
        logging::keep_file_guard(guard);

        let (filter, rust_log_refused) = log_filter(
            cli.verbose,
            "warn,zkminer=info",
            std::env::var("RUST_LOG").ok(),
        );
        log_filter_warning = rust_log_refused;
        use tracing_subscriber::layer::SubscriberExt;
        use tracing_subscriber::util::SubscriberInitExt;
        use tracing_subscriber::Layer as _;
        // The filter (`RUST_LOG` included) is per writer, with a WARN floor for the miner's own
        // targets; the page layers have their own, so no filter can stop a page.
        tracing_subscriber::registry()
            .with(
                tracing_subscriber::fmt::layer()
                    .with_writer(logging::RedactingMake(non_blocking.clone()))
                    .with_target(false)
                    .with_ansi(false)
                    .with_filter(logging::writer_filter(&filter)),
            )
            // PAGE lines (claims stopped, a lock at risk) also reach the dashboard: in this mode the
            // log file is all the operator would otherwise see of them.
            .with(PageToDashboard.with_filter(logging::page_filter()))
            // And to `pages.log` and the event log (review 6 D1), except a mock run's.
            .with(
                matches!(cli.command, Commands::Run { mock: false, .. }).then(|| {
                    logging::PageSink::new(log_dir.clone(), Some(non_blocking))
                        .with_filter(logging::page_filter())
                }),
            )
            .init();
        // On the dashboard's banner (and in pages.log): its lines are kept nowhere else.
        if let Some(why) = log_unopened {
            tracing::error!(
                "{}",
                logging::log_file_unwritable_page(&log_dir, &why, "the log is not kept")
            );
        }
    } else {
        // Worker (guest) output is counted, not shown, unless ZKMINER_WORKER_OUTPUT=stderr: a
        // service wrapper keeps stderr in a file nothing bounds while the miner runs (review 7 LD-2).
        zkminer_prover::worker::set_worker_output(if logging::worker_output_to_stderr() {
            zkminer_prover::worker::WorkerOutput::Forward
        } else {
            zkminer_prover::worker::WorkerOutput::Tally
        });
        // The lines a worker's output forwards to stderr go through the console queue as well.
        zkminer_prover::worker::set_forward_line_writer(console::err_line);
        // `doctor` prints its own report; the probes' INFO lines would only interleave with it.
        let quiet = if matches!(cli.command, Commands::Doctor) {
            "error"
        } else {
            "warn,zkminer=info"
        };
        let (filter, rust_log_refused) =
            log_filter(cli.verbose, quiet, std::env::var("RUST_LOG").ok());
        log_filter_warning = rust_log_refused;
        // Logs go to STDERR so stdout carries only command output. Without this
        // `zkminer benchmark --json` interleaves INFO lines with the JSON document
        // and emits unparseable output (the default `fmt()` writer is stdout).
        if matches!(cli.command, Commands::Run { mock: false, .. }) {
            // A headless run (a service's included) also keeps the rolling file and its pages,
            // which a service wrapper may otherwise drop with stderr (review 6 D1).
            logging::keep_file_guard(logging::init_headless_run(&filter, &logging::logs_dir()));
            // NSSM keeps every file it rotates: keep the newest few of the service's.
            #[cfg(windows)]
            commands::windows_service::prune_rotated_service_logs();
        } else {
            // Every other command too: `stake` and `unstake` log a send's transport error, which
            // quotes the RPC URL (its key), and what an RPC answered. Each event is one bounded
            // line with URLs cut to their host, as a run's.
            tracing_subscriber::fmt()
                .with_env_filter(EnvFilter::new(&filter))
                .with_writer(logging::RedactingMake(std::io::stderr))
                .with_target(false)
                // Colour codes only for a terminal: journald and `docker logs` show them as text.
                .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr()))
                .init();
        }
    }
    // A panic anywhere in a run is also logged as a page (`PAGE: MINER-PANIC`): stderr is all the
    // usual message reaches, which a service may drop and the dashboard covers.
    if matches!(cli.command, Commands::Run { .. }) {
        commands::run::supervise::install_panic_hook();
    }
    if let Some(w) = log_filter_warning {
        tracing::warn!("{w}");
    }
    #[cfg(windows)]
    if let Some(note) = backtrace_lock::note() {
        tracing::warn!("{note}");
    }
    // A run whose filter came from RUST_LOG says so (an inherited one is easy to miss), at WARN so
    // the miner's own floor keeps the line whatever the filter is.
    if matches!(cli.command, Commands::Run { .. }) && cli.verbose == 0 {
        if let Some(v) = rust_log_in_use(std::env::var("RUST_LOG").ok()) {
            tracing::warn!(
                "Log filter from RUST_LOG: {v:?} (the miner's own warnings and its PAGE lines are \
                 kept whatever it says; unset RUST_LOG for the default)"
            );
        }
    }
    if no_terminal {
        tracing::warn!(
            "stdout is not a terminal, so the dashboard cannot start: running headless (logs on \
             stderr and in {}). Pass --headless to make this explicit.",
            logging::logs_dir().display()
        );
    }
    // Windows: Ctrl+C back from an inherited ignore, where it is the miner's (`console`).
    #[cfg(windows)]
    if matches!(cli.command, Commands::Run { .. }) {
        console::take_ctrl_c_back();
    }

    let config_path = cli.config.as_deref().map(std::path::Path::new);

    // Windows: a refused account's held locks, each released near its cutoff (no worker, no
    // claim), then the refusal; with none, the refusal at once. The journal is read here, with
    // logging up, so that its own pages are not lost.
    #[cfg(windows)]
    if let Some(refusal) = &early.refused_account {
        let holds = matches!(
            cli.command,
            Commands::Run {
                watch_only: false,
                mock: false,
                ..
            }
        );
        let refusal = commands::run::refused_account_mode(
            refusal.clone(),
            holds.then(journal::JobJournal::load_checked),
        )
        .map_err(|refusal| anyhow::anyhow!("{refusal}"))?;
        let release_held = matches!(
            cli.command,
            Commands::Run {
                release_held: true,
                ..
            }
        );
        return commands::run::release_for_refused_account(config_path, &refusal, release_held)
            .await;
    }

    match cli.command {
        Commands::Status {
            ack,
            locks,
            address,
            json,
        } => commands::status::run(config_path, ack, locks, address, json).await,
        Commands::Config {
            command: ConfigCommand::Show { json },
        } => commands::config_show::run(config_path, json),
        Commands::Stake {
            amount,
            dry_run,
            force,
            yes,
        } => commands::stake::run(config_path, amount, dry_run, force, yes).await,
        Commands::Unstake {
            amount,
            all,
            cancel,
            dry_run,
            force,
            yes,
        } => {
            let action = match (amount, all, cancel) {
                (_, _, true) => commands::unstake::UnstakeAction::Cancel,
                (_, true, _) => commands::unstake::UnstakeAction::All,
                (Some(a), _, _) => commands::unstake::UnstakeAction::Amount(a),
                (None, false, false) => unreachable!("clap requires one of them"),
            };
            commands::unstake::run_unstake(config_path, action, dry_run, force, yes).await
        }
        Commands::Withdraw {
            dry_run,
            force,
            yes,
        } => commands::unstake::run_withdraw(config_path, dry_run, force, yes).await,
        Commands::Doctor => commands::doctor::run(config_path).await,
        Commands::ResumeClaims { yes } => commands::run::slash_latch::resume(yes),
        Commands::Stop {
            keep_locks,
            abandon,
            force_exit,
            wait,
            timeout,
        } => {
            use zkminer_tui::state::StopMode;
            let mode = match (keep_locks, abandon, force_exit) {
                (true, _, _) => StopMode::KeepLocks,
                (_, true, _) => StopMode::Abandon,
                (_, _, true) => StopMode::Force,
                _ => StopMode::Drain,
            };
            // Windows: kept locks are proven by the next start only where it accepts the folders
            // the workers write; say now, while the drain is still a choice.
            #[cfg(windows)]
            if mode == StopMode::KeepLocks {
                // The running miner's config, unless `-c` names another (`start_config`).
                let judged = commands::run::start_config::next_start_config(config_path);
                commands::run::worker_folders::keep_locks_preflight(judged.as_deref())
                    .map_err(|why| anyhow::anyhow!("{why}"))?;
            }
            commands::stop::run(mode, wait, timeout, config_path)
        }
        Commands::Benchmark { json, calibrate } => {
            commands::benchmark::run(config_path, json, calibrate).await
        }
        Commands::Run { headless, mock, .. } if mock => {
            commands::mock::run(config_path, headless || no_terminal).await
        }
        Commands::Run {
            headless,
            watch_only,
            address,
            forget_foreign_locks,
            adopt,
            ..
        } => {
            commands::run::FORGET_FOREIGN_LOCKS
                .store(forget_foreign_locks, std::sync::atomic::Ordering::SeqCst);
            commands::run::ADOPT_UNRECORDED.store(adopt, std::sync::atomic::Ordering::SeqCst);
            let watch = watch_only.then_some(commands::run::WatchOnly { address });
            commands::run::run(config_path, headless || watch_only || no_terminal, watch).await
        }
        Commands::Simulate {
            descriptor: Some(descriptor),
            builder,
            elf,
            prover,
            keccak_po2,
            broker_config,
            out,
            adversarial,
            adversarial_secs,
            flips,
            max_mutations,
            scheme,
            providers,
            adversarial_max_w_bytes,
            max_guest_cycles,
            header_bytes,
            po2,
            execute_timeout_secs,
            program_id_timeout_secs,
            risc0_worker,
            sp1_worker,
            cache_dir,
            beside_miner,
            ..
        } => {
            commands::simulate::refuse_beside_miner(beside_miner)?;
            // Without --po2: this configuration's cards' sizes when it names them, else every job size,
            // each judged on its own (see `simulate_witness::po2_plan`).
            let po2s = po2
                .as_deref()
                .map(commands::simulate::parse_po2_set)
                .transpose()?;
            anyhow::ensure!(
                (14..=18).contains(&keccak_po2),
                "--keccak-po2 must be within 14..=18"
            );
            let opts = commands::simulate_witness::WitnessSimOptions {
                descriptor,
                builder,
                elf,
                prover,
                po2s,
                keccak_po2,
                broker_config,
                execute_worker: risc0_worker,
                sp1_worker,
                program_id_timeout: simulate_bound(
                    "--program-id-timeout-secs",
                    program_id_timeout_secs,
                ),
                cache_dir,
                execute_timeout: simulate_bound("--execute-timeout-secs", execute_timeout_secs),
                out,
                max_guest_cycles,
                header_bytes,
                adversarial: adversarial.then(|| commands::simulate_witness::AdversarialOptions {
                    budget: std::time::Duration::from_secs(adversarial_secs),
                    flips,
                    max_mutations,
                    scheme,
                    providers,
                    max_w_bytes: adversarial_max_w_bytes,
                }),
            };
            commands::simulate_witness::run(config_path, opts).await
        }
        Commands::Simulate {
            jobs,
            stdin,
            po2,
            execute_timeout_secs,
            program_id_timeout_secs,
            max_cycles,
            program_failure_ttl_secs,
            risc0_worker,
            sp1_worker,
            cache_dir,
            beside_miner,
            ..
        } => {
            commands::simulate::refuse_beside_miner(beside_miner)?;
            let po2 = match po2.as_deref() {
                None => zkminer_prover_protocol::RISC0_DEFAULT_JOB_PO2,
                Some(s) => match commands::simulate::parse_po2_set(s)?.as_slice() {
                    [one] => *one,
                    _ => anyhow::bail!("--po2 takes one size for on-chain jobs"),
                },
            };
            commands::simulate::run(
                config_path,
                commands::simulate::SimulateOptions {
                    jobs,
                    stdin,
                    po2,
                    execute_timeout: simulate_bound("--execute-timeout-secs", execute_timeout_secs),
                    program_id_timeout: simulate_bound(
                        "--program-id-timeout-secs",
                        program_id_timeout_secs,
                    ),
                    max_cycles,
                    program_failure_ttl: std::time::Duration::from_secs(program_failure_ttl_secs),
                    risc0_worker,
                    sp1_worker,
                    cache_dir,
                },
            )
            .await
        }
        #[cfg(feature = "sp1-demo")]
        Commands::Sp1Demo { input } => commands::sp1_demo::run(config_path, input).await,
        #[cfg(any(target_os = "linux", windows))]
        Commands::Artifact {
            command:
                ArtifactCommand::Publish {
                    file,
                    kind,
                    rpc_url,
                    rpc_url_file,
                    verify_rpc_url,
                    verify_rpc_url_file,
                    chain_id,
                    keystore,
                    #[cfg(target_os = "linux")]
                        password_fd: _,
                    #[cfg(windows)]
                    password_file,
                    router,
                    from_block,
                    tip_wei,
                    max_requests_per_sec,
                    block_time_ms,
                    progress,
                    yes,
                    json,
                },
        } => {
            use commands::artifact::{plan::Kind, rpc_url_from, PublishOptions, RPC_URL_ENV};
            let kind = if kind == "elf" {
                Kind::Elf
            } else {
                Kind::Builder
            };
            let rpc_url = rpc_url_from(rpc_url, rpc_url_file.as_deref(), Some(RPC_URL_ENV))?
                .ok_or_else(|| {
                    anyhow::anyhow!("name the RPC with --rpc-url, --rpc-url-file or {RPC_URL_ENV}")
                })?;
            let verify_rpc_url =
                rpc_url_from(verify_rpc_url, verify_rpc_url_file.as_deref(), None)?;
            commands::artifact::publish(
                config_path,
                PublishOptions {
                    file,
                    kind,
                    rpc_url,
                    verify_rpc_url,
                    chain_id,
                    keystore,
                    #[cfg(target_os = "linux")]
                    password_fd: early.password_fd,
                    #[cfg(windows)]
                    password_file,
                    router,
                    from_block,
                    tip_wei,
                    max_requests_per_sec,
                    block_time_ms,
                    progress,
                    yes,
                    json,
                },
            )
            .await
        }
        #[cfg(not(any(target_os = "linux", windows)))]
        Commands::Artifact { .. } => {
            anyhow::bail!("zkminer artifact publish runs on Linux and Windows only")
        }
        Commands::Sp1Metal {
            command: Sp1MetalCommand::Status,
        } => commands::sp1_metal::status(config_path),
        Commands::Init {
            force,
            network,
            generate_key,
            key_source,
            import_env_key,
            key_env_var,
            leave_held_locks,
        } => commands::init::run(
            config_path,
            force,
            &network,
            commands::init::KeyRequest {
                generate_key,
                import_env_key,
                key_source: key_source.as_deref(),
                key_env_var: key_env_var.as_deref(),
            },
            leave_held_locks,
        ),
        Commands::Witness { command } => match command {
            WitnessCommand::InitStore {
                dir,
                require_dedicated_mount,
                allow_any_filesystem,
            } => commands::witness::init_store(
                config_path,
                dir,
                require_dedicated_mount,
                allow_any_filesystem,
            ),
            WitnessCommand::SelfTest { probe } => {
                commands::witness::self_test(config_path, probe).await
            }
            WitnessCommand::Envelope { command } => match command {
                EnvelopeCommand::Encode {
                    spec,
                    builder,
                    out,
                    descriptor_out,
                    json,
                } => commands::witness_tools::envelope_encode(
                    &spec,
                    builder.as_deref(),
                    out.as_deref(),
                    descriptor_out.as_deref(),
                    json,
                ),
                EnvelopeCommand::Decode {
                    input,
                    chain_id,
                    json,
                } => commands::witness_tools::envelope_decode(&input, chain_id, json),
            },
            WitnessCommand::Binding { command } => match command {
                BindingCommand::Compute {
                    words,
                    full_statement,
                    none,
                    assigned,
                    no_prefix,
                    proof_nonce,
                    program_id,
                    proof_system,
                    json,
                } => {
                    let spec = commands::witness_tools::BindingSpec {
                        prefix: !no_prefix && !proof_nonce,
                        proof_nonce,
                        header: (!words.is_empty()).then_some(words),
                        full_statement,
                        none,
                    };
                    commands::witness_tools::binding_compute(
                        &spec,
                        &proof_system,
                        program_id,
                        assigned,
                        json,
                    )
                }
                BindingCommand::Check {
                    descriptor,
                    journal_fields,
                    expected_journal_hash,
                    program_id,
                    proof_system,
                    words,
                    journal,
                    statement,
                    header_bytes,
                    assigned,
                    witness,
                    job_id,
                    prover,
                    chain_id,
                    router,
                    json,
                } => commands::witness_tools::binding_check(commands::witness_tools::CheckArgs {
                    descriptor,
                    journal_fields,
                    expected_journal_hash,
                    program_id,
                    proof_system,
                    words,
                    journal,
                    statement,
                    header_bytes,
                    assigned,
                    witness,
                    job_id,
                    prover,
                    chain_id,
                    router,
                    json,
                }),
            },
        },
    }
}

/// Whether the TUI can draw: it renders on stdout.
fn stdout_is_terminal() -> bool {
    std::io::IsTerminal::is_terminal(&std::io::stdout())
}

/// A `simulate` bound in seconds, clamped to `MIN_BOUND_SECS..=86400`: below the minimum a request's
/// own overhead would fail every request; far above it, the watchdog's deadline arithmetic overflows.
/// `--header-bytes`: a length of 0 would declare that the binding has no header to pin, which passes
/// any binding; it is refused.
fn header_bytes_arg(s: &str) -> Result<usize, String> {
    match s.parse::<usize>() {
        Ok(0) => Err("a journal header is never empty (it starts with its 32-byte scheme word): give its length".into()),
        Ok(n) => Ok(n),
        Err(e) => Err(e.to_string()),
    }
}

fn simulate_bound(flag: &str, secs: u64) -> std::time::Duration {
    const MAX_BOUND_SECS: u64 = 86_400;
    let min = commands::simulate::MIN_BOUND_SECS;
    let clamped = secs.clamp(min, MAX_BOUND_SECS);
    if clamped != secs {
        tracing::warn!("{flag} {secs} is outside {min}..={MAX_BOUND_SECS}: using {clamped}");
    }
    std::time::Duration::from_secs(clamped)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// W1-CC-3: a refused account's journal is read only once logging is up (in `run`, after the
    /// subscriber is installed), never in `run_cli` before it: a corrupt file is moved aside with
    /// its page, and an entry that does not parse is paged.
    #[test]
    fn a_refused_accounts_journal_is_read_once_logging_is_up() {
        let src = include_str!("main.rs");
        let load = ["journal::JobJournal::", "load_checked"].concat();
        let first = src.find(&load).expect("read");
        let subscriber = src
            .find("commands::run::supervise::install_panic_hook();")
            .unwrap();
        let run_cli = src.find("fn run_cli()").unwrap();
        let run = src.find("async fn run(cli: Cli, early: Early)").unwrap();
        assert!(run_cli < run && run < subscriber && subscriber < first);
        assert_eq!(src.matches(&load).count(), 1);
    }

    /// `-v` wins; without it RUST_LOG is honoured when it parses, else the default with a warning.
    #[test]
    fn rust_log_is_honoured_without_v() {
        let q = "warn,zkminer=info";
        assert_eq!(log_filter(0, q, None), (q.to_string(), None));
        assert_eq!(log_filter(0, q, Some(" ".into())), (q.to_string(), None));
        assert_eq!(
            log_filter(0, q, Some("zkminer=trace".into())),
            ("zkminer=trace".to_string(), None)
        );
        assert_eq!(
            log_filter(1, q, Some("zkminer=trace".into())).0,
            "info,zkminer=debug"
        );
        assert_eq!(log_filter(3, q, None).0, "trace");
        let (f, w) = log_filter(0, q, Some("zkminer=nonsense[".into()));
        assert_eq!(f, q);
        assert!(w.unwrap().contains("RUST_LOG"));
        // The value a run says it uses: only one log_filter would use.
        assert_eq!(rust_log_in_use(Some("error".into())), Some("error".into()));
        assert_eq!(rust_log_in_use(Some(" ".into())), None);
        assert_eq!(rust_log_in_use(Some("zkminer=nonsense[".into())), None);
        assert_eq!(rust_log_in_use(None), None);
    }

    /// A start-up error that embeds the RPC URL (the API key in its path, query or userinfo) is
    /// printed with the URL cut to its scheme and host, its context chain kept.
    #[test]
    fn a_startup_error_never_prints_the_rpc_urls_key() {
        let e = anyhow::anyhow!(
            "error sending request for url (https://user:pw@rpc.example.com/v2/SECRETKEY?key=SECRET2)"
        )
        .context("reading the chain ID");
        let text = main_error_text(&e);
        assert!(!text.contains("SECRET"), "{text}");
        assert!(!text.contains("pw"), "{text}");
        assert!(text.contains("https://rpc.example.com/…"), "{text}");
        assert!(text.contains("reading the chain ID"), "{text}");
    }

    /// An RPC's error message cannot write to the operator's clipboard (OSC 52) or clear the
    /// screen: its control characters are stripped before the URL redaction, its lines kept.
    #[test]
    fn a_command_error_prints_no_terminal_escapes() {
        let e = anyhow::anyhow!(
            "server error: \u{1b}]52;c;cGF5bG9hZA==\u{7}\u{1b}[2J\u{1b}[H\u{202e}x at https\u{1b}://rpc.example.com/v2/SECRETKEY"
        )
        .context("sending the stake");
        let text = main_error_text(&e);
        assert!(
            !text.chars().any(|c| c.is_control() && c != '\n'),
            "{text:?}"
        );
        assert!(!text.contains('\u{202e}'), "{text:?}");
        assert!(!text.contains("SECRET"), "{text}");
        assert!(text.contains("https://rpc.example.com/…"), "{text}");
        assert!(text.contains("sending the stake\n"), "{text}");
    }

    #[test]
    fn simulate_bounds_are_clamped_to_their_minimum() {
        let cli = Cli::try_parse_from([
            "zkminer",
            "simulate",
            "--stdin",
            "--max-cycles",
            "12345",
            "--execute-timeout-secs",
            "5",
        ])
        .unwrap();
        match cli.command {
            Commands::Simulate {
                max_cycles,
                execute_timeout_secs,
                program_id_timeout_secs,
                ..
            } => {
                assert_eq!(max_cycles, 12_345);
                assert_eq!(execute_timeout_secs, 5);
                assert_eq!(program_id_timeout_secs, 900);
            }
            _ => panic!("not a simulate command"),
        }
        let min = commands::simulate::MIN_BOUND_SECS;
        assert_eq!(simulate_bound("x", 5).as_secs(), min);
        assert_eq!(simulate_bound("x", 0).as_secs(), min);
        assert_eq!(simulate_bound("x", 600).as_secs(), 600);
        assert_eq!(simulate_bound("x", u64::MAX).as_secs(), 86_400);
    }

    #[test]
    fn witness_subcommands_parse() {
        let cli =
            Cli::try_parse_from(["zkminer", "witness", "init-store", "--dir", "/srv/r"]).unwrap();
        match cli.command {
            Commands::Witness {
                command:
                    WitnessCommand::InitStore {
                        dir,
                        require_dedicated_mount,
                        allow_any_filesystem,
                    },
            } => {
                assert_eq!(dir, Some(std::path::PathBuf::from("/srv/r")));
                assert!(!require_dedicated_mount && !allow_any_filesystem);
            }
            _ => panic!("not witness init-store"),
        }
        let cli = Cli::try_parse_from(["zkminer", "witness", "self-test"]).unwrap();
        assert!(matches!(
            cli.command,
            Commands::Witness {
                command: WitnessCommand::SelfTest { probe: None }
            }
        ));
        assert!(Cli::try_parse_from(["zkminer", "witness"]).is_err());
        let cli = Cli::try_parse_from([
            "zkminer",
            "witness",
            "binding",
            "compute",
            "--word",
            "uint:1",
            "--word",
            "uint:2",
            "--no-prefix",
        ])
        .unwrap();
        match cli.command {
            Commands::Witness {
                command:
                    WitnessCommand::Binding {
                        command:
                            BindingCommand::Compute {
                                words,
                                no_prefix,
                                none,
                                ..
                            },
                    },
            } => {
                assert_eq!(words, ["uint:1", "uint:2"]);
                assert!(no_prefix && !none);
            }
            _ => panic!("not witness binding compute"),
        }
        // One binding form at a time.
        assert!(Cli::try_parse_from([
            "zkminer", "witness", "binding", "compute", "--word", "uint:1", "--none"
        ])
        .is_err());
        assert!(Cli::try_parse_from([
            "zkminer",
            "witness",
            "envelope",
            "encode",
            "job.toml",
            "--descriptor-out",
            "d.json"
        ])
        .is_ok());
        assert!(Cli::try_parse_from([
            "zkminer",
            "witness",
            "envelope",
            "decode",
            "0x00",
            "--chain-id",
            "31337"
        ])
        .is_ok());
    }

    #[test]
    fn sp1_metal_status_parses_with_the_global_config_flag() {
        let cli = Cli::try_parse_from(["zkminer", "-c", "/x.toml", "sp1-metal", "status"]).unwrap();
        assert!(matches!(
            cli.command,
            Commands::Sp1Metal {
                command: Sp1MetalCommand::Status
            }
        ));
        assert_eq!(cli.config.as_deref(), Some("/x.toml"));
        assert!(Cli::try_parse_from(["zkminer", "sp1-metal"]).is_err());
    }

    #[test]
    fn watch_only_flags_parse_and_conflict_as_documented() {
        let addr = "0x00000000000000000000000000000000000000a1";
        let cli =
            Cli::try_parse_from(["zkminer", "run", "--watch-only", "--address", addr]).unwrap();
        match cli.command {
            Commands::Run {
                watch_only,
                address,
                ..
            } => {
                assert!(watch_only);
                assert_eq!(address, Some(addr.parse().unwrap()));
            }
            _ => panic!("not a run command"),
        }
        // An address alone would read as "run normally as this address": refused.
        assert!(Cli::try_parse_from(["zkminer", "run", "--address", addr]).is_err());
        assert!(Cli::try_parse_from(["zkminer", "run", "--watch-only", "--mock"]).is_err());
        assert!(
            Cli::try_parse_from(["zkminer", "run", "--watch-only", "--address", "0x12"]).is_err()
        );
    }

    #[test]
    fn unstake_takes_exactly_one_of_an_amount_all_or_cancel() {
        assert!(Cli::try_parse_from(["zkminer", "unstake", "100"]).is_ok());
        assert!(Cli::try_parse_from(["zkminer", "unstake", "--all", "--dry-run"]).is_ok());
        assert!(Cli::try_parse_from(["zkminer", "unstake", "--cancel", "-y"]).is_ok());
        assert!(
            Cli::try_parse_from(["zkminer", "unstake"]).is_err(),
            "nothing to do"
        );
        assert!(Cli::try_parse_from(["zkminer", "unstake", "100", "--all"]).is_err());
        assert!(Cli::try_parse_from(["zkminer", "unstake", "--all", "--cancel"]).is_err());
        assert!(Cli::try_parse_from(["zkminer", "withdraw", "--dry-run"]).is_ok());
    }

    #[test]
    fn global_flags_work_after_the_subcommand() {
        let cli = Cli::try_parse_from(["zkminer", "run", "-v", "-v", "--headless", "-c", "x.toml"])
            .unwrap();
        assert_eq!(cli.verbose, 2);
        assert_eq!(cli.config.as_deref(), Some("x.toml"));
        let cli = Cli::try_parse_from(["zkminer", "-v", "status"]).unwrap();
        assert_eq!(cli.verbose, 1);
        let e = Cli::try_parse_from(["zkminer", "--version"]).err().unwrap();
        assert_eq!(e.kind(), clap::error::ErrorKind::DisplayVersion);
    }

    #[test]
    fn simulate_flags_parse() {
        let a = format!("0x{}", "ab".repeat(32));
        let b = format!("0x{}", "cd".repeat(32));
        let cli = Cli::try_parse_from([
            "zkminer", "simulate", "--job", &a, "--job", &b, "--stdin", "--po2", "21",
        ])
        .unwrap();
        match cli.command {
            Commands::Simulate {
                jobs,
                stdin,
                po2,
                execute_timeout_secs,
                max_cycles,
                program_failure_ttl_secs,
                ..
            } => {
                assert_eq!(
                    jobs,
                    vec![
                        a.parse::<alloy::primitives::B256>().unwrap(),
                        b.parse::<alloy::primitives::B256>().unwrap()
                    ]
                );
                assert!(stdin);
                assert_eq!(po2.as_deref(), Some("21"));
                assert_eq!(execute_timeout_secs, 600);
                assert_eq!(max_cycles, 1_000_000_000);
                assert_eq!(program_failure_ttl_secs, 6 * 3600);
            }
            _ => panic!("not a simulate command"),
        }
        let cli = Cli::try_parse_from([
            "zkminer",
            "simulate",
            "--stdin",
            "--max-cycles",
            "1000",
            "--program-failure-ttl-secs",
            "0",
        ])
        .unwrap();
        match cli.command {
            Commands::Simulate {
                max_cycles,
                program_failure_ttl_secs,
                ..
            } => {
                assert_eq!(max_cycles, 1000);
                assert_eq!(program_failure_ttl_secs, 0);
            }
            _ => panic!("not a simulate command"),
        }
        assert!(Cli::try_parse_from(["zkminer", "simulate", "--job", "0x12"]).is_err());
        // Descriptor mode and its flags.
        let cli = Cli::try_parse_from([
            "zkminer",
            "simulate",
            "--descriptor",
            "d.json",
            "--builder",
            "b.wasm",
            "--po2",
            "16..18",
            "--adversarial",
            "--adversarial-secs",
            "60",
            "--providers",
            "a,b",
            "--scheme",
            "1",
        ])
        .unwrap();
        match cli.command {
            Commands::Simulate {
                descriptor,
                builder,
                po2,
                adversarial,
                adversarial_secs,
                providers,
                scheme,
                flips,
                ..
            } => {
                assert_eq!(descriptor, Some("d.json".into()));
                assert_eq!(builder, Some("b.wasm".into()));
                assert_eq!(po2.as_deref(), Some("16..18"));
                assert!(adversarial);
                assert_eq!(adversarial_secs, 60);
                assert_eq!(providers, Some(vec!["a".to_string(), "b".to_string()]));
                assert_eq!(scheme, Some(1));
                assert_eq!(flips, commands::simulate_witness::DEFAULT_FLIPS);
            }
            _ => panic!("not a simulate command"),
        }
        // Descriptor mode excludes the on-chain modes; its flags need it.
        assert!(
            Cli::try_parse_from(["zkminer", "simulate", "--descriptor", "d.json", "--stdin"])
                .is_err()
        );
        assert!(
            Cli::try_parse_from(["zkminer", "simulate", "--stdin", "--builder", "b.wasm"]).is_err()
        );
        assert!(
            Cli::try_parse_from(["zkminer", "simulate", "--descriptor", "d", "--flips", "3"])
                .is_err()
        );
        // A header of 0 bytes pins nothing: refused, by simulate and by `binding check`.
        assert!(Cli::try_parse_from([
            "zkminer",
            "simulate",
            "--descriptor",
            "d",
            "--header-bytes",
            "0"
        ])
        .is_err());
        assert!(Cli::try_parse_from([
            "zkminer",
            "simulate",
            "--descriptor",
            "d",
            "--header-bytes",
            "32"
        ])
        .is_ok());
        let check = |h: &str| {
            Cli::try_parse_from([
                "zkminer",
                "witness",
                "binding",
                "check",
                "--journal-fields",
                &format!("0x{}", "00".repeat(32)),
                "--statement",
                "0x00",
                "--header-bytes",
                h,
            ])
        };
        assert!(check("0").is_err());
        assert!(check("160").is_ok());
    }
}
