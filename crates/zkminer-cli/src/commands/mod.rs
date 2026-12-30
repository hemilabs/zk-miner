#[cfg(any(target_os = "linux", windows))]
pub mod artifact;
pub mod benchmark;
pub mod capability;
pub mod config_show;
pub mod doctor;
pub mod init;
pub mod mock;
pub mod run;
#[cfg(windows)]
pub mod signals_windows;
pub mod signer_guard;
pub mod simulate;
#[cfg(any(target_os = "linux", windows))]
pub mod simulate_witness;
#[cfg(not(any(target_os = "linux", windows)))]
#[path = "simulate_witness_stub.rs"]
pub mod simulate_witness;
#[cfg(feature = "sp1-demo")]
pub mod sp1_demo;
pub mod sp1_metal;
pub mod stake;
pub mod stake_request;
pub mod status;
pub mod stop;
pub mod unstake;
#[cfg(windows)]
pub mod windows_service;
pub mod witness;
pub mod witness_tools;

#[cfg(test)]
mod tests {
    /// The commands that start other processes (prover workers, their probes and install steps,
    /// sandboxes, `nvidia-smi`, PowerShell), each with the function it starts from.
    const STARTERS: &[(&str, &str, &str)] = &[
        // From a line start: run.rs's own source-scan tests quote this signature too.
        ("run.rs", include_str!("run.rs"), "\npub async fn run("),
        (
            "benchmark.rs",
            include_str!("benchmark.rs"),
            "pub async fn run(",
        ),
        ("mock.rs", include_str!("mock.rs"), "pub async fn run("),
        (
            "simulate.rs",
            include_str!("simulate.rs"),
            "pub async fn run(",
        ),
        (
            "simulate_witness.rs",
            include_str!("simulate_witness.rs"),
            "fn prepare(",
        ),
        ("doctor.rs", include_str!("doctor.rs"), "pub async fn run("),
        (
            "witness.rs",
            include_str!("witness.rs"),
            "pub async fn self_test(config_path",
        ),
        (
            "sp1_demo.rs",
            include_str!("sp1_demo.rs"),
            "pub async fn run(",
        ),
    ];

    /// Every command that starts another process takes the key's variables out of its own
    /// environment first (`run::take_key_env`, by every name the key is or was given as), so that
    /// none it starts inherits a copy of the key: `benchmark` and `run --mock` did not, and a
    /// variable with a name of the operator's own reached every worker. Each entry above calls it
    /// in the function it starts from (each copy of it, for one written per OS), and no other
    /// command's file starts a process outside its tests.
    #[test]
    fn every_command_that_starts_a_process_takes_the_key_out_first() {
        for (file, source, entry) in STARTERS {
            let bodies: Vec<&str> = source
                .match_indices(entry)
                .map(|(at, _)| {
                    let rest = &source[at..];
                    &rest[..rest.find("\n}\n").unwrap_or(rest.len())]
                })
                .collect();
            assert!(!bodies.is_empty(), "{file}: no {entry}");
            for body in bodies {
                assert!(
                    body.contains("take_key_env("),
                    "{file}: {entry}...) starts processes without take_key_env first"
                );
            }
        }
        let starts = [
            "Command::new(",
            ".spawn()",
            "WorkerPool::new(",
            "protect_secrets(",
        ];
        for (file, source) in [
            ("init.rs", include_str!("init.rs")),
            ("stake.rs", include_str!("stake.rs")),
            ("unstake.rs", include_str!("unstake.rs")),
            ("status.rs", include_str!("status.rs")),
            ("stop.rs", include_str!("stop.rs")),
            ("stake_request.rs", include_str!("stake_request.rs")),
            ("config_show.rs", include_str!("config_show.rs")),
            ("witness_tools.rs", include_str!("witness_tools.rs")),
            ("sp1_metal.rs", include_str!("sp1_metal.rs")),
        ] {
            let code = source.split("#[cfg(test)]").next().unwrap_or(source);
            for start in starts {
                assert!(
                    !code.contains(start),
                    "{file} starts a process ({start}): list it with the commands that take the \
                     key's variables out of their environment first"
                );
            }
        }
    }
}
