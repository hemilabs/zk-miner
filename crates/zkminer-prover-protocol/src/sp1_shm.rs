//! Which `/dev/shm` files are the SP1 native executor's, for the worker that sweeps up after a dead one
//! and the dispatcher that kills one.

/// True for a `/dev/shm` basename the SP1 native executor creates: the memory image
/// (`sp1_<uuid>_m`), the trace ring (`sp1_<uuid>_t`) and the ring's POSIX semaphores
/// (`sem.sp1_<uuid>_t_filled` / `_empty`). Both prefixes are matched on purpose — glibc backs a
/// named semaphore with a `sem.`-prefixed file in the same tmpfs (see sp1-jit `shm.rs`). The name
/// carries a random uuid, not a pid, so it cannot be the discriminator; liveness is (see reaper).
pub fn is_sp1_shm_basename(name: &str) -> bool {
    name.starts_with("sp1_") || name.starts_with("sem.sp1_")
}

/// Record into `out` every SP1 `/dev/shm` basename a `/proc/<pid>/maps` blob currently maps. For the
/// sweep, a segment ANY live process maps is in use, whichever worker owns it, and is spared; for a
/// kill, it is what the killed group staged. Reads `maps` not `fd` deliberately: SP1 `mmap`s a segment
/// then CLOSES the fd, so the fd is usually gone while the mapping — and the segment's use — persists;
/// keying on fds would unlink a live prover's ring.
///
/// Only a mapping whose PATH is a file in `/dev/shm` counts: the line's path field must begin with
/// `/dev/shm/`. The text anywhere else in the line names nothing there, and a process chooses
/// what its mappings are called (a memfd named `x/dev/shm/sp1_y`, a file `<its tmp>/dev/shm/sp1_y`),
/// so matching it anywhere let a worker have the dispatcher unlink `/dev/shm/sp1_y`, a file it has
/// no access to itself.
pub fn sp1_shm_mapped_in(maps: &str, out: &mut std::collections::HashSet<String>) {
    for line in maps.lines() {
        let Some(in_shm) = maps_path(line).and_then(|path| path.strip_prefix("/dev/shm/")) else {
            continue;
        };
        // SP1's names are `sp1_` + base64url(uuid) + suffix; the base64url alphabet has no spaces,
        // so the basename is the first whitespace-delimited token after the prefix. Taking that
        // token also drops a trailing " (deleted)" annotation on an already-unlinked mapping.
        let Some(name) = in_shm.split_whitespace().next() else {
            continue;
        };
        // Never a path: a caller joins this to `/dev/shm` to unlink it.
        if is_sp1_shm_basename(name) && !name.contains('/') {
            out.insert(name.to_string());
        }
    }
}

/// The path field of a `/proc/<pid>/maps` line: what follows its five fields (address range,
/// permissions, offset, device, inode) and the blanks after them, to the end of the line (a path
/// may hold spaces). `None` for a mapping with no path.
fn maps_path(line: &str) -> Option<&str> {
    let mut rest = line;
    for _ in 0..5 {
        rest = rest.trim_start();
        rest = &rest[rest.find(char::is_whitespace)?..];
    }
    let path = rest.trim_start();
    (!path.is_empty()).then_some(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mapped(paths: &[&str]) -> Vec<String> {
        let maps: String = paths
            .iter()
            .map(|p| format!("7f0000000000-7f0000001000 rw-s 00000000 00:2a 1234    {p}\n"))
            .collect();
        let mut names = std::collections::HashSet::new();
        sp1_shm_mapped_in(&maps, &mut names);
        let mut names: Vec<String> = names.into_iter().collect();
        names.sort();
        names
    }

    /// The executor's own mappings are found, unlinked ones included.
    #[test]
    fn mappings_of_files_in_dev_shm_are_found() {
        assert_eq!(
            mapped(&[
                "/dev/shm/sp1_a_m",
                "/dev/shm/sp1_a_t (deleted)",
                "/dev/shm/sem.sp1_a_t_filled",
                "/dev/shm/other",
                "/usr/lib/libc.so.6",
                "",
            ]),
            ["sem.sp1_a_t_filled", "sp1_a_m", "sp1_a_t"]
        );
    }

    /// A mapping that only mentions `/dev/shm/` in its name is not a file there: a memfd or a file
    /// elsewhere that a process named so must not get `/dev/shm/sp1_b_t` unlinked.
    #[test]
    fn a_path_that_only_mentions_dev_shm_is_not_in_it() {
        assert!(mapped(&[
            "/tmp/x/dev/shm/sp1_b_t",
            "/memfd:x/dev/shm/sp1_b_t (deleted)",
            "/memfd:/dev/shm/sp1_b_t (deleted)",
            "/home/u/a b /dev/shm/sp1_b_t",
            "[anon:/dev/shm/sp1_b_t]",
            "/dev/shm/sub/sp1_b_t",
        ])
        .is_empty());
        // And a line cut short has no path at all.
        let mut names = std::collections::HashSet::new();
        sp1_shm_mapped_in("7f00-7f01 rw-s 0 00:2a /dev/shm/sp1_b_t\n", &mut names);
        assert!(names.is_empty(), "{names:?}");
    }
}
