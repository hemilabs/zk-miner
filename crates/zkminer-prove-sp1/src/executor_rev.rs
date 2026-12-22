//! The hemilabs/sp1 commit this worker's SP1 executor was built from, read from the workspace's
//! `Cargo.lock` by `build.rs` (which includes this file) and named in the worker's build id (its
//! `Hello` and its `--witness-execute --build` answer). SP1's own versions (`SP1_CIRCUIT_VERSION`, the
//! crate's 6.8.1) are the same for every fork commit, so without it every build of this worker gives
//! the same id, and the miner could not tell a simulation's executor from the prove workers'.

/// The `sp1-core-executor` package's commit in the lock file `lock`: the first 12 hex digits of its
/// git source's `#<commit>`. `local` for a package with no source (a `[patch]` to a path, a local
/// fork build), `unknown` when the lock names no such package.
pub(crate) fn sp1_executor_rev(lock: &str) -> String {
    let mut in_executor = false;
    for line in lock.lines() {
        let line = line.trim();
        if line == "[[package]]" {
            in_executor = false;
        } else if line == "name = \"sp1-core-executor\"" {
            in_executor = true;
        } else if in_executor && line.starts_with("dependencies") {
            // Past its name, version and source: a package with no source line.
            return "local".to_string();
        } else if let Some(source) = line.strip_prefix("source = \"").filter(|_| in_executor) {
            let source = source.trim_end_matches('"');
            return match source.rsplit_once('#') {
                Some((_, commit))
                    if commit.len() >= 12 && commit.bytes().all(|b| b.is_ascii_hexdigit()) =>
                {
                    commit[..12].to_ascii_lowercase()
                }
                // A registry source: its version is all there is.
                _ => "registry".to_string(),
            };
        }
    }
    if in_executor {
        "local".to_string()
    } else {
        "unknown".to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::sp1_executor_rev;

    #[test]
    fn the_executor_rev_is_its_git_commit() {
        let lock = r#"
[[package]]
name = "sp1-build"
version = "6.8.1"
source = "git+https://github.com/hemilabs/sp1?rev=1111111111112222222222#1111111111112222222222"

[[package]]
name = "sp1-core-executor"
version = "6.8.1"
source = "git+https://github.com/hemilabs/sp1?rev=70867c364bb8ae51648f77d87a46b44c4f6bd07f#70867c364bb8ae51648f77d87a46b44c4f6bd07f"
dependencies = [
 "anyhow",
]
"#;
        assert_eq!(sp1_executor_rev(lock), "70867c364bb8");
    }

    #[test]
    fn a_path_or_missing_executor_is_named_so() {
        let path =
            "[[package]]\nname = \"sp1-core-executor\"\nversion = \"6.8.1\"\ndependencies = [\n]\n";
        assert_eq!(sp1_executor_rev(path), "local");
        let last = "[[package]]\nname = \"sp1-core-executor\"\nversion = \"6.8.1\"\n";
        assert_eq!(sp1_executor_rev(last), "local");
        let registry = "[[package]]\nname = \"sp1-core-executor\"\nversion = \"6.8.1\"\n\
                        source = \"registry+https://github.com/rust-lang/crates.io-index\"\n";
        assert_eq!(sp1_executor_rev(registry), "registry");
        assert_eq!(
            sp1_executor_rev("[[package]]\nname = \"other\"\n"),
            "unknown"
        );
    }

    /// What this build names fits a bundle's build field (letters, digits, `.+-_`, at most 64
    /// bytes), and is the lock's commit in this workspace.
    #[test]
    fn this_builds_worker_version_names_the_executor_commit() {
        let v = crate::WORKER_VERSION;
        assert!(
            v.starts_with(concat!(env!("CARGO_PKG_VERSION"), "+sp1-")),
            "{v}"
        );
        assert!(v.len() <= 64, "{v}");
        assert!(v
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'-' | b'_')));
        let lock =
            std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.lock"))
                .expect("the workspace lock");
        assert!(v.ends_with(&sp1_executor_rev(&lock)), "{v}");
    }
}
