#!/bin/bash
# zk-miner macOS beta (Apple Silicon, Metal): installs this kit into ~/.zkminer.
#
#   ./install.sh [--prefix DIR] [--no-aot] [--with-groth16] [--with-sp1-groth16] [--no-sp1] [--warm]
#                [--force]
#   ./install.sh --uninstall [--prefix DIR]
#
#   --prefix DIR     install into DIR instead of ~/.zkminer (the miner looks for its workers in
#                    ~/.zkminer/provers; for another prefix, name DIR/provers (an absolute path) in
#                    ~/.zkminer/config.toml: [prover] worker_search_paths = ["DIR/provers"])
#   --no-aot         do not install the offline Metal archives (the first start compiles the GPU
#                    pipelines, about a minute on an M5 Max, longer on smaller Macs)
#   --with-groth16   download RISC Zero's risc0-groth16 component now (2.6 GB download, 6.5 GB on
#                    disk, checked against its pinned SHA-256) instead of at the worker's first warm-up
#   --warm           afterwards prove one small program with the worker (builds its GPU pipelines;
#                    needs the risc0-groth16 component, so it implies --with-groth16)
#   --with-sp1-groth16  (a kit with SP1, BUILDINFO sp1=yes) download SP1's Groth16 circuit now
#                    (6.2 GB download, 8.4 GB on disk in ~/.sp1/circuits/groth16, every file checked
#                    against tools/sp1-groth16.sha256) instead of at the SP1 worker's first warm-up
#   --no-sp1         do not install the kit's SP1 worker and server (and remove an earlier install's)
#   --force          install on a Mac the worker will refuse (less than 12 GiB of RAM), and the SP1
#                    worker on a Mac with less than 24 GiB, which SP1 on Metal does not support;
#                    and install or uninstall while zkminer or one of its provers runs from the
#                    install location (otherwise refused: stop zkminer run first)
#   --uninstall      remove what any kit installed here: the files listed in <prefix>/install-manifest
#                    (written by this script) and every name a kit has installed (zkminer, the
#                    provers, metal-aot/, ~/.sp1/bin/sp1-gpu-server-metal), so an install made by
#                    an older kit goes too; not ~/.zkminer/config.toml, keys, caches,
#                    ~/.zkminer/risc0-segments, the risc0-groth16 component or SP1's circuit.
#                    Use the newest kit you have: an older kit's --uninstall does not know the
#                    newer files
#
# What it installs:
#   <prefix>/zkminer                              the CLI
#   <prefix>/provers/zkminer-prove-risc0-metal    the Metal worker
#   <prefix>/provers/zkminer-prove-risc0-cpu      the CPU unit of the Keccak STARK proof systems
#                                                 (risczero.keccak-stark.v1 and its hybrid)
#   <prefix>/provers/metal-aot/                   this Mac's offline Metal archives, only when its GPU
#                                                 family is one validated on hardware (BUILDINFO) and
#                                                 the kit has a set for its macOS major version
#   <prefix>/provers/zkminer-prove-sp1            the SP1 worker, and
#   <prefix>/provers/sp1-gpu-server-metal         its Metal server, also as
#   ~/.sp1/bin/sp1-gpu-server-metal               where the worker runs it from: only from a kit with
#                                                 SP1 (BUILDINFO sp1=yes), on a Mac with 24 GiB of RAM
#                                                 or more; SP1 on Metal is then on by default on M5
#                                                 Max Macs with 36 GB or more and off on every other
#                                                 Mac (ZKMINER_SP1_METAL=1 turns it on, =0 off;
#                                                 README.md)
#   <prefix>/install-manifest                     the list of the files above that it installed
#                                                 (--uninstall reads it)
# At the end it says whether the installed miner will prove SP1 on Metal, and why, as the miner
# itself resolves it (`zkminer sp1-metal status`: ZKMINER_SP1_METAL in this shell, then [prover]
# sp1_metal in ~/.zkminer/config.toml, then the M5 Max and memory default).
# Every file is checked against the kit's SHA256SUMS first. The kit is not signed or notarized
# (beta), so macOS marks a downloaded copy as quarantined; this script removes the
# com.apple.quarantine attribute from the files it installs, and only from those.
set -euo pipefail

kit=$(cd "$(dirname "$0")" && pwd)
prefix=$HOME/.zkminer
aot=1 groth16=0 sp1_groth16=0 no_sp1=0 warm=0 force=0 uninstall=0
while [ $# -gt 0 ]; do
  case "$1" in
    --prefix) prefix=${2:?--prefix needs a directory}; shift ;;
    --prefix=*) prefix=${1#--prefix=} ;;
    --no-aot) aot=0 ;;
    --with-groth16) groth16=1 ;;
    --with-sp1-groth16) sp1_groth16=1 ;;
    --no-sp1) no_sp1=1 ;;
    --warm) warm=1; groth16=1 ;;
    --force) force=1 ;;
    --uninstall) uninstall=1 ;;
    -h|--help) sed -n '2,/^set -euo/p' "$0" | sed '$d; s/^# \{0,1\}//'; exit 0 ;;
    *) echo "install.sh: unknown option $1 (--help lists them)" >&2; exit 2 ;;
  esac
  shift
done
# Not created before the checks below: a refused install leaves nothing behind.
set_prefix() {
  [ -d "$prefix" ] && prefix=$(cd "$prefix" && pwd)
  provers=$prefix/provers; worker=$provers/zkminer-prove-risc0-metal
  cpu_unit=$provers/zkminer-prove-risc0-cpu
  sp1_worker=$provers/zkminer-prove-sp1; sp1_server=$provers/sp1-gpu-server-metal
}
# The SP1 worker runs its server from here, whatever the prefix (crates/zkminer-prove-sp1/src/
# warmup.rs server_path), and copies the one beside it here when they differ (bundled_server.rs).
sp1_bin=$HOME/.sp1/bin/sp1-gpu-server-metal
set_prefix

say() { printf '%s\n' "$*"; }
die() { printf 'install.sh: %s\n' "$*" >&2; exit 1; }
info() { sed -n "s/^$1=//p" "$kit/BUILDINFO"; }

# What this script installs, one absolute path per line (U2, SP1-KS1C-UPGRADE): --uninstall from
# this or any later kit removes these, whichever kit installed them.
manifest() { printf '%s\n' "$prefix/install-manifest"; }

# This user's zkminer, zkminer-prove-* and sp1-gpu-server* processes whose executable is in the
# install location (<prefix>, <prefix>/provers, ~/.sp1/bin), one "<pid> <path>" per line. By the
# executable's path (lsof's txt entry, which still names a file a rename has replaced), not by name:
# a miner of another install or a kit's own tools are not this install. Replacing the files while
# the miner runs would mix two builds: its workers are restarted from provers/, and a running SP1
# server starts its Groth16 helper from its own path (U3, SP1-KS1C-UPGRADE).
# A candidate whose path cannot be read (lsof missing, failed or silent) is listed as
# "<pid> path unknown (<name>)" if it still runs when looked at again: it may be this install's, so
# it is refused like one (KS1E). One that has exited (or is a zombie) by then is left out.
# lsof is always the system's, by absolute path: nothing in the environment redirects it (KS1F). The
# kit test runs a copy of this script with this one line edited (and the kit's SHA256SUMS redone).
lsof_bin=/usr/sbin/lsof
running_here() {
  local dirs=() d p exe name stat out line
  for d in "$prefix" "$provers" "$(dirname "$sp1_bin")"; do
    [ -d "$d" ] && dirs+=("$(cd "$d" && pwd -P)")
  done
  [ ${#dirs[@]} -gt 0 ] || return 0
  while read -r p name; do
    [ -n "$p" ] || continue
    # The first "n<path>" line of lsof's output, without a pipe: under pipefail, `| head -1` exiting
    # early (SIGPIPE to the writer) would fail the pipeline and drop a path it had read (KS1F).
    out=$("$lsof_bin" -a -p "$p" -d txt -Fn 2>/dev/null) || out=
    exe=
    while IFS= read -r line; do
      case "$line" in n?*) exe=${line#n}; break ;; esac
    done <<<"$out"
    if [ -z "$exe" ]; then
      # Still there (and not a zombie)? Then its path is unknown, not "elsewhere".
      stat=$(/bin/ps -o stat= -p "$p" 2>/dev/null | tr -d '[:space:]') || stat=
      case "$stat" in '' | Z*) continue ;; esac
      printf '%s path unknown (%s)\n' "$p" "$name"
      continue
    fi
    case "${exe##*/}" in zkminer | zkminer-prove-* | sp1-gpu-server*) ;; *) continue ;; esac
    for d in "${dirs[@]}"; do
      if [ "${exe%/*}" = "$d" ]; then printf '%s %s\n' "$p" "$exe"; break; fi
    done
  done < <(pgrep -l -u "$(id -u)" '^(zkminer|sp1-gpu-server)' 2>/dev/null || true)
}
refuse_while_running() { # <what: install|uninstall>
  local busy maybe=''
  busy=$(running_here)
  [ -n "$busy" ] || return 0
  # A "path unknown" line: lsof could not name its executable, so it may be this install's.
  grep -q '^[0-9]* path unknown ' <<<"$busy" && maybe=', or may be (lsof could not read the path of a process marked "path unknown")'
  busy=$(printf '%s\n' "$busy" | sed 's/^/    /')
  if [ $force = 1 ]; then
    say "warning: zkminer is running from this install$maybe (--force: going on; its workers may now be restarted from the new files):"
    say "$busy"
    return 0
  fi
  printf 'install.sh: zkminer is running from this install%s:\n%s\n' "$maybe" "$busy" >&2
  printf 'install.sh: stop zkminer run (and any zkminer benchmark or tools/macos-smoke.sh) first, then run ./install.sh%s again (--force: %s anyway)\n' \
    "$([ "$1" = uninstall ] && echo ' --uninstall')" "$1" >&2
  exit 1
}

squeeze_slashes() { # <path>: "a//b" -> "a/b"
  local p=$1
  while [[ $p == *//* ]]; do p=${p//\/\//\/}; done
  printf '%s' "$p"
}
if [ $uninstall = 1 ]; then
  refuse_while_running uninstall
  # Every name a kit has installed (also for an install from before the manifest), then the
  # manifest's own list. Only paths in the install location are taken from the manifest, and never
  # the config, keys, locks, logs or segments.
  known=("$prefix/zkminer" "$worker" "$cpu_unit" "$provers/metal-aot" "$sp1_worker" "$sp1_server" "$sp1_bin")
  listed=()
  if [ -f "$(manifest)" ]; then
    while IFS= read -r f; do
      case "$f" in '' | '#'*) continue ;; esac
      f=$(squeeze_slashes "$f") # a HOME or TMPDIR with "//" (macOS's TMPDIR ends in "/")
      case "$f" in */../* | */./* | */.. | */.) continue ;; esac
      case "$f" in "$(squeeze_slashes "$prefix")"/* | "$(squeeze_slashes "$HOME")"/.sp1/bin/*) ;; *) continue ;; esac
      case "${f##*/}" in config.toml | key | key.* | *.lock | locks | logs | risc0-segments | install-manifest) continue ;; esac
      listed+=("$f")
    done < "$(manifest)"
  fi
  # Files (or links) only, and the one directory a kit installs (provers/metal-aot): with an unusual
  # --prefix (say ~), "<prefix>/zkminer" may be a directory of the user's own, never this kit's.
  for f in "${known[@]}" ${listed[@]+"${listed[@]}"}; do
    if [ -L "$f" ] || [ -f "$f" ]; then
      rm -f "$f" && say "removed $f"
    elif [ -d "$f" ] && [ "$(squeeze_slashes "$f")" = "$(squeeze_slashes "$provers/metal-aot")" ]; then
      rm -rf "$f" && say "removed $f"
    elif [ -e "$f" ]; then
      say "left $f: not a file this kit installs (a directory of the same name?)"
    fi
  done
  # A copy an interrupted install left (place() below: .<name>.tmp.<pid>).
  for f in "$prefix"/.zkminer.tmp.* "$provers"/.zkminer-prove-*.tmp.* "$provers"/.sp1-gpu-server-*.tmp.* "$HOME"/.sp1/bin/.sp1-gpu-server-*.tmp.*; do
    [ -e "$f" ] && rm -f "$f" && say "removed $f"
  done
  [ -f "$(manifest)" ] && rm -f "$(manifest)" && say "removed $(manifest)"
  rmdir "$provers" "$HOME/.sp1/bin" 2>/dev/null || true
  say "Left in place: ~/.zkminer/config.toml and keys, ~/.risc0 (the risc0-groth16 component, 6.5 GB),"
  say "$HOME/.sp1/circuits (SP1's Groth16 circuit, 8.4 GB, and its stripped copy, 1.5 GB, when installed),"
  say "~/Library/Caches/com.risczero.RISC-Zero.risc0 (compiled GPU pipelines), ~/.cache/risc0-groth16 and ~/.zkminer/risc0-segments"
  say "(temporary proof files; normally empty). Remove them by hand if wanted (the segments only while the miner is stopped)."
  exit 0
fi

# --- this Mac -------------------------------------------------------------------------------
[ "$(uname -s)" = Darwin ] || die "this kit is for macOS"
[ "$(uname -m)" = arm64 ] || die "this kit is for Apple Silicon Macs (arm64); this is $(uname -m) (an Intel Mac, or a shell under Rosetta)"
[ "$(sysctl -n sysctl.proc_translated 2>/dev/null || echo 0)" = 0 ] || die "this shell runs under Rosetta: use a native (arm64) Terminal"
min=$(info min_macos)
have=$(sw_vers -productVersion)
older() { # is $1 < $2 (dotted versions)?
  local IFS=.; local -a a=($1) b=($2); local i
  for i in 0 1 2; do
    [ "${a[i]:-0}" -lt "${b[i]:-0}" ] && return 0
    [ "${a[i]:-0}" -gt "${b[i]:-0}" ] && return 1
  done
  return 1
}
if [ -n "$min" ] && older "$have" "$min"; then
  case "$min" in
    26.*) name=" (Tahoe)" ;;
    *) name= ;;
  esac
  die "this build needs macOS $min$name or later; this Mac runs macOS $have: update macOS (System Settings > General > Software Update), then run install.sh again"
fi
mem=$(sysctl -n hw.memsize)
# 12 GiB: the worker's MIN_HOST_MEMORY_BYTES (crates/zkminer-prove-risc0/src/metal_host.rs), below
# which it refuses to prove; keep the two equal.
if [ "$mem" -lt $((12 << 30)) ]; then
  msg="this Mac has $((mem >> 30)) GiB of RAM; the Metal worker needs a Mac with at least 16 GB and refuses to prove on this one"
  [ $force = 1 ] && say "warning: $msg (--force: installing anyway)" || die "$msg (--force installs anyway)"
fi

if [ $sp1_groth16 = 1 ] && [ "$(info sp1)" != yes ]; then
  die "--with-sp1-groth16: this kit has no SP1 prover (BUILDINFO sp1=$(info sp1))"
fi
if [ $sp1_groth16 = 1 ] && [ $no_sp1 = 1 ]; then
  die "--with-sp1-groth16 and --no-sp1 contradict each other"
fi

# --- the kit --------------------------------------------------------------------------------
say "checking the kit ($(info version), commit $(info commit | cut -c1-12))"
(cd "$kit" && shasum -a 256 -c --quiet SHA256SUMS) || die "the kit's files do not match its SHA256SUMS: download it again"

# Partial files to remove if the script stops (a failed cp on a full disk, ^C, a failed unpack).
cleanup=()
trap 'for c in ${cleanup[@]+"${cleanup[@]}"}; do rm -rf "$c"; done' EXIT

# Copy, then rename into place: a running worker keeps its old (unlinked) file, and macOS never
# sees a signed binary modified in place (it kills such a process).
place() { # <src> <dest>
  local tmp
  # mv -f onto a directory (or a link to one) moves INTO it: the file would not be where it is
  # recorded, and --uninstall would later meet the directory.
  if [ -d "$2" ]; then die "$2 is a directory: install into another --prefix, or move it away first"; fi
  tmp="$(dirname "$2")/.$(basename "$2").tmp.$$"
  cleanup+=("$tmp")
  cp "$1" "$tmp"
  chmod 0755 "$tmp"
  xattr -d com.apple.quarantine "$tmp" 2>/dev/null || true
  mv -f "$tmp" "$2"
}
refuse_while_running install
mkdir -p "$prefix"; set_prefix
mkdir -p "$provers"
# The manifest: written before the first file is placed, and again once each step is done, so even
# an install that stops halfway is removed by --uninstall.
write_manifest() {
  local tmp f
  tmp="$(manifest).tmp.$$"
  cleanup+=("$tmp")
  {
    say "# Installed by zk-miner's macOS kit install.sh (version $(info version), commit $(info commit | cut -c1-12))."
    say "# ./install.sh --uninstall from this or any later kit removes these files. One path per line."
    # Files and links only (and the kit's metal-aot directory): never a directory of the user's own
    # that happens to have one of these names (an older kit's --uninstall would rm -rf it).
    for f in "$prefix/zkminer" "$worker" "$cpu_unit" "$sp1_worker" "$sp1_server" "$sp1_bin"; do
      if [ -f "$f" ] || [ -L "$f" ]; then say "$f"; fi
    done
    if [ -d "$provers/metal-aot" ]; then say "$provers/metal-aot"; fi
  } > "$tmp"
  mv -f "$tmp" "$(manifest)"
}
write_manifest
place "$kit/zkminer" "$prefix/zkminer"
place "$kit/provers/zkminer-prove-risc0-metal" "$worker"
place "$kit/provers/zkminer-prove-risc0-cpu" "$cpu_unit"
for f in "$prefix/zkminer" "$worker" "$cpu_unit"; do
  if xattr -p com.apple.quarantine "$f" >/dev/null 2>&1; then die "could not clear com.apple.quarantine on $f"; fi
done
write_manifest
say "installed $prefix/zkminer"
say "installed $worker"
say "installed $cpu_unit"

# --- SP1 on Metal ---------------------------------------------------------------------------
# A kit with SP1 (BUILDINFO sp1=yes) has its worker and Metal server. Installed on a Mac with at
# least 24 GiB of RAM (PLAN D2: SP1 on Metal refuses 16 GB Macs). The miner uses it by default on an
# M5 Max (not an Ultra) with 36 GiB or more only (KS1A, KS1B), and elsewhere once it is told to
# (ZKMINER_SP1_METAL=1 or [prover] sp1_metal = true; kill switch KS1). The server goes beside
# the worker (the release layout) and into ~/.sp1/bin, where the worker runs it: placed here with
# the quarantine flag cleared, so the worker's own copy step finds the same bytes and copies nothing
# (it would carry the flag over, docs/macos-beta.md). When SP1 is not installed, an earlier
# install's worker and server are removed from provers/, so the miner never pairs this kit's RISC
# Zero worker with another kit's SP1 worker.
sp1_installed=0
if [ "$(info sp1)" = yes ]; then
  sp1_skip=
  if [ $no_sp1 = 1 ]; then
    sp1_skip="--no-sp1"
  elif [ "$mem" -lt $((24 << 30)) ]; then
    if [ $force = 1 ]; then
      say "warning: this Mac has $((mem >> 30)) GiB of RAM; SP1 on Metal needs a Mac with at least 24 GB and refuses this one (--force: installing it anyway)"
    else
      sp1_skip="this Mac has $((mem >> 30)) GiB of RAM, and SP1 on Metal needs at least 24 GB (--force installs it anyway)"
    fi
  fi
  if [ -z "$sp1_skip" ]; then
    mkdir -p "$(dirname "$sp1_bin")"
    place "$kit/provers/zkminer-prove-sp1" "$sp1_worker"
    place "$kit/provers/sp1-gpu-server-metal" "$sp1_server"
    place "$kit/provers/sp1-gpu-server-metal" "$sp1_bin"
    for f in "$sp1_worker" "$sp1_server" "$sp1_bin"; do
      if xattr -p com.apple.quarantine "$f" >/dev/null 2>&1; then die "could not clear com.apple.quarantine on $f"; fi
      say "installed $f"
    done
    sp1_installed=1
  fi
else
  sp1_skip="this kit has no SP1 prover"
fi
if [ $sp1_installed = 0 ]; then
  for f in "$sp1_worker" "$sp1_server"; do
    [ -e "$f" ] && rm -f "$f" && say "removed $f (an earlier install's SP1 prover)"
  done
  [ "$(info sp1)" = yes ] && say "SP1 on Metal not installed: $sp1_skip"
fi
write_manifest

# --- offline Metal archives -----------------------------------------------------------------
# tools/install-metal-aot.sh copies only this Mac's family, only a validated one, each file checked
# against metal-aot/SHA256SUMS. The digest check against the worker needs python3 (which on a Mac
# without the Command Line Tools opens an installer dialog); it was made when the kit was built
# (check-macos-release.sh), and the kit's SHA256SUMS just tied the archives to this worker.
if [ $aot = 1 ]; then
  arch=$("$worker" --metal-arch 2>/dev/null) || die "$worker --metal-arch failed: does this Mac have a Metal GPU?"
  # The runtime opens only the archives keyed for this Mac's macOS major version (macos<N>, B9-M26):
  # hand install-metal-aot.sh just those (symlinks, with their SHA256SUMS and manifest lines).
  key=macos${have%%.*}
  set_dir=
  if [ -n "$(ls "$kit/metal-aot" 2>/dev/null | grep -- "-$key-.*\.binarchive\$" || true)" ]; then
    set_dir=$(mktemp -d "${TMPDIR:-/tmp}/zkminer-metal-aot.XXXXXX")
    cleanup+=("$set_dir")
    for f in "$kit"/metal-aot/*-"$key"-*.binarchive; do ln -s "$f" "$set_dir/$(basename "$f")"; done
    grep -- "-$key-" "$kit/metal-aot/SHA256SUMS" > "$set_dir/SHA256SUMS" || true
    grep -F -- "\"os_key\": \"$key\"" "$kit/metal-aot/manifest.jsonl" > "$set_dir/manifest.jsonl" 2>/dev/null || true
  elif [ -n "$(ls "$kit/metal-aot" 2>/dev/null | grep '\.binarchive$' || true)" ]; then
    say "this kit's offline Metal archives are for $(info aot_os_keys), not for macOS ${have%%.*}: none installed"
    rm -rf "$provers/metal-aot"
  fi
  if [ -n "$set_dir" ]; then
    # shellcheck disable=SC2046
    AOT_SKIP_DIGEST_CHECK=1 "$kit/tools/install-metal-aot.sh" "$set_dir" "$worker" \
      ${ZKMINER_AOT_VALIDATED:-$(info aot_validated)}
    if [ -d "$provers/metal-aot" ]; then
      xattr -dr com.apple.quarantine "$provers/metal-aot" 2>/dev/null || true
    fi
  elif [ -z "$(ls "$kit/metal-aot" 2>/dev/null | grep '\.binarchive$' || true)" ]; then
    say "this kit has no offline Metal archives; the first start compiles the GPU pipelines"
  fi
  [ -d "$provers/metal-aot" ] || say "GPU $arch: the worker's first start compiles its GPU pipelines (about a minute once on an M5 Max, longer on smaller Macs; cached afterwards)"
else
  rm -rf "$provers/metal-aot"
  say "--no-aot: no offline Metal archives installed"
fi
write_manifest

# --- risc0-groth16 component ----------------------------------------------------------------
# The same blob the worker downloads at its first warm-up (crates/zkminer-prove-risc0/src/
# groth16_component.rs), into the same place, checked against the same SHA-256; curl resumes a cut
# download. Under the worker's lock file ($RISC0_HOME/tmp/.risc0-groth16-<version>.lock, flock(2),
# taken through perl, which every Mac has), so a worker installing at the same time and this script
# never both replace the directory; whoever comes second finds it complete.
g16_home=${RISC0_HOME:-$HOME/.risc0}
g16_dir=${RISC0_GROTH16_DIR:-$g16_home/extensions/v$(info groth16_version)-risc0-groth16}
g16_files="stark_verify_graph.bin stark_verify_final.zkey fuzzed_msm_results.bin preprocessed_coeffs.bin"
g16_complete() { local f; for f in $g16_files; do [ -s "$1/$f" ] || return 1; done; }
g16_install() { # under the lock
  if g16_complete "$g16_dir"; then
    say "risc0-groth16 component in $g16_dir (installed meanwhile)"
    return
  fi
  sha=$(info groth16_sha256); url=$(info groth16_url)
  part=$tmp/risc0-groth16-$(info groth16_version).tar.xz.part
  say "downloading the risc0-groth16 component v$(info groth16_version) (2.6 GB) to $tmp"
  curl -fL -# --retry 5 --retry-delay 5 -C - -o "$part" "$url" || die "the download failed (run install.sh --with-groth16 again to resume)"
  got=$(shasum -a 256 "$part" | cut -d' ' -f1)
  if [ "$got" != "$sha" ]; then
    rm -f "$part"
    die "the risc0-groth16 archive has SHA-256 $got, not $sha: removed it"
  fi
  staging=$tmp/risc0-groth16-$(info groth16_version).$$
  cleanup+=("$staging")
  rm -rf "$staging"; mkdir -p "$staging"
  tar -xJf "$part" -C "$staging" || { rm -rf "$staging"; die "cannot unpack $part"; }
  g16_complete "$staging" || { rm -rf "$staging"; die "the archive does not hold $g16_files"; }
  mkdir -p "$(dirname "$g16_dir")"
  rm -rf "$g16_dir"
  mv "$staging" "$g16_dir"
  rm -f "$part"
  say "installed the risc0-groth16 component in $g16_dir"
}
if [ $groth16 = 1 ]; then
  if g16_complete "$g16_dir"; then
    say "risc0-groth16 component already in $g16_dir"
  elif [ -n "${RISC0_GROTH16_DIR:-}" ]; then
    die "RISC0_GROTH16_DIR=$RISC0_GROTH16_DIR does not hold the risc0-groth16 component"
  else
    tmp=$g16_home/tmp
    mkdir -p "$tmp"
    # Readable by its owner only (as the worker makes it): flock needs no write access, so a lock
    # file another account on this Mac can open is one it can hold.
    (umask 077; : >> "$tmp/.risc0-groth16-$(info groth16_version).lock")
    chmod 600 "$tmp/.risc0-groth16-$(info groth16_version).lock" 2>/dev/null || true
    exec 9>>"$tmp/.risc0-groth16-$(info groth16_version).lock"
    say "taking the risc0-groth16 install lock (waits while a worker installs it)"
    perl -e 'use Fcntl qw(:flock); open(my $f, ">&=", 9) or die "$!\n"; flock($f, LOCK_EX) or die "$!\n"' \
      || die "cannot lock $tmp/.risc0-groth16-$(info groth16_version).lock"
    g16_install
    exec 9>&-
  fi
fi

# --- SP1's Groth16 circuit ------------------------------------------------------------------
# tools/sp1-groth16.sh installs it the way the SP1 worker's warm-up does (same lock, staging and
# marker), so either can come first; it installs only files that match tools/sp1-groth16.sha256.
if [ $sp1_groth16 = 1 ]; then
  if [ $sp1_installed = 1 ]; then
    bash "$kit/tools/sp1-groth16.sh" install "$(info sp1_circuit_version)" "$(info sp1_groth16_url)" "$kit/tools/sp1-groth16.sha256" \
      || die "SP1's Groth16 circuit was not installed (the reason is above; the rest of the kit is installed)"
  else
    say "--with-sp1-groth16: SP1 is not installed on this Mac ($sp1_skip), so its circuit is not downloaded"
  fi
fi

# --- warm-up --------------------------------------------------------------------------------
if [ $warm = 1 ]; then
  say "warming the GPU pipelines (BENCH_ONLY=fibonacci $worker --benchmark)"
  t0=$(date +%s)
  # The worker exits 1 when the proof fails (W10-BENCH). The install itself is done by now, so it is
  # reported, not fatal under set -e.
  if BENCH_ONLY=fibonacci "$worker" --benchmark; then
    say "warm-up done in $(( $(date +%s) - t0 )) s"
  else
    say "WARNING: the warm-up proof failed (exit $?, after $(( $(date +%s) - t0 )) s): the kit is installed,"
    say "  but the prover could not prove on this Mac. Run tools/macos-smoke.sh from the kit folder and"
    say "  see Troubleshooting in README.md."
  fi
fi

# --- what the installed miner will do with SP1 on Metal (U1, SP1-KS1C-UPGRADE) ---------------
# The installed zkminer answers (`zkminer sp1-metal status`: read-only, no network), so this says
# what the miner itself resolves: ZKMINER_SP1_METAL in this shell's environment, else [prover]
# sp1_metal in ~/.zkminer/config.toml, else the default (an M5 Max, not an Ultra, with 36 GiB or
# more: zkminer_prover_protocol::sp1_metal_default_enabled, KS1A and KS1B). When it cannot answer,
# the same rule is read here.
sp1_status() { # <key> <status text>
  sed -n "/^$1=/{s///p;q;}" <<<"$2"
}
sp1_metal_by_rule() { # prints the status lines as zkminer would, from the rule read in shell
  local v cfg chip state source default
  chip=$(sysctl -n machdep.cpu.brand_string 2>/dev/null || true)
  default=off
  case "$chip" in
    "Apple M5 Max"*)
      case " $chip " in *" Ultra "*) ;; *) [ "$mem" -ge $((36 << 30)) ] && default=on ;; esac ;;
  esac
  v=$(printf '%s' "${ZKMINER_SP1_METAL:-}" | tr -d '[:space:]' | tr '[:upper:]' '[:lower:]')
  # [prover] sp1_metal in the config: the last such line of the [prover] table, comments dropped.
  cfg=$(awk '
    /^[[:space:]]*\[/ { t = $0; sub(/^[[:space:]]*\[[[:space:]]*/, "", t); sub(/[[:space:]]*\].*$/, "", t); next }
    t == "prover" && /^[[:space:]]*sp1_metal[[:space:]]*=/ {
      v = $0; sub(/^[^=]*=[[:space:]]*/, "", v); sub(/[[:space:]]*(#.*)?$/, "", v); last = v
    }
    END { print last }' "$HOME/.zkminer/config.toml" 2>/dev/null || true)
  case "$v" in
    1 | true | on | yes) state=on source=env ;;
    0 | false | off | no) state=off source=env ;;
    '') case "$cfg" in
          true) state=on source=config ;;
          false) state=off source=config ;;
          *) state=$default source=default ;;
        esac ;;
    *) state=off source=invalid-env ;;
  esac
  printf 'state=%s\nsource=%s\ndefault=%s\nreason=%s\n' "$state" "$source" "$default" \
    "this Mac: ${chip:-chip unknown}, $((mem >> 30)) GiB"
}
# ~/.zkminer/config.toml does not parse (zkminer's error output in <err>): every zkminer command
# that reads it, `zkminer run` included, stops with that error. Says so, with the parse error's
# line(s), and what SP1 on Metal would be on this Mac once it is fixed: zkminer's own answer with no
# config (`-c` of a file that does not exist: the defaults), else the rule read here.
sp1_metal_config_broken() { # <err file>
  local err=$1 what where fixed dflt envv st
  # anyhow prints "Error: Failed to parse config from <path>", then "Caused by:" and the TOML
  # error: "TOML parse error at line L, column C", a source excerpt (lines with "|"), the message.
  where=$(grep -m1 -E '^[[:space:]]*TOML parse error' "$err" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' || true)
  what=$(awk '/TOML parse error/ { on = 1; next } on && NF && $0 !~ /^[[:space:]]*[0-9]*[[:space:]]*\|/ {
      sub(/^[[:space:]]+/, ""); sub(/[[:space:]]+$/, ""); m = m (m == "" ? "" : "; ") $0 } END { print m }' "$err")
  [ -n "$where" ] || where=$(grep -m1 '^Error: ' "$err" | sed 's/^Error: //')
  say "SP1 on Metal is installed, but zkminer will not start until ~/.zkminer/config.toml is fixed: it does"
  say "  not parse (zkminer run, benchmark and every other command stop with this error):"
  say "  ${where}${what:+: $what}"
  fixed=$(mktemp -d "${TMPDIR:-/tmp}/zkminer-install.XXXXXX")
  cleanup+=("$fixed")
  if st=$("$prefix/zkminer" -c "$fixed/none.toml" sp1-metal status 2>/dev/null) && [ -n "$(sp1_status default "$st")" ]; then
    dflt=$(sp1_status default "$st")
  else
    dflt=$(sp1_status default "$(ZKMINER_SP1_METAL='' sp1_metal_by_rule)")
  fi
  say "  Once it is fixed, SP1 on Metal will be $(echo "$dflt" | tr a-z A-Z) by default on this Mac, unless the fixed config"
  say "  sets [prover] sp1_metal (true or false)."
  envv=$(printf '%s' "${ZKMINER_SP1_METAL:-}" | tr -d '[:space:]')
  [ -z "$envv" ] || say "  ZKMINER_SP1_METAL=${ZKMINER_SP1_METAL} in this shell's environment decides over both for a zkminer started from it."
  say "  Check it then with: $prefix/zkminer sp1-metal status"
}
sp1_metal_report() {
  local st err why how state source default reason jobs alt without
  err=$(mktemp "${TMPDIR:-/tmp}/zkminer-install.XXXXXX")
  cleanup+=("$err")
  if st=$("$prefix/zkminer" sp1-metal status 2>"$err") && [ -n "$(sp1_status state "$st")" ]; then
    how=zkminer
    alt=$(env -u ZKMINER_SP1_METAL "$prefix/zkminer" sp1-metal status 2>/dev/null || true)
  elif grep -q '^Error: Failed to parse config from ' "$err"; then
    # KS1E: the config does not parse, so zkminer (run, benchmark, this status) does not start at
    # all: no ON/OFF to report. Name the parse error and what the default would be once fixed.
    sp1_metal_config_broken "$err"
    return 0
  else
    # Its error line ("Error: ..." from anyhow, "error: ..." from clap), else its last non-blank
    # line: a TOML parse error ends with an indented blank line.
    why=$(grep -m1 -E '^[[:space:]]*[Ee]rror:' "$err" || true)
    [ -n "$why" ] || why=$(awk 'NF { l = $0 } END { print l }' "$err")
    why=$(printf '%s' "$why" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')
    say "  (the installed zkminer could not say: ${why:-no output}; this is the rule as install.sh reads it)"
    st=$(sp1_metal_by_rule)
    alt=$(ZKMINER_SP1_METAL='' sp1_metal_by_rule)
    how=rule
  fi
  # Without ZKMINER_SP1_METAL: what the config or the default gives.
  case "$(sp1_status source "$alt")" in
    config) without="$(sp1_status state "$alt" | tr a-z A-Z), by [prover] sp1_metal in ~/.zkminer/config.toml" ;;
    default) without="$(sp1_status state "$alt" | tr a-z A-Z), by default on this Mac" ;;
    *) without="the config's [prover] sp1_metal, else the default ($(sp1_status default "$st") on this Mac)" ;;
  esac
  state=$(sp1_status state "$st") source=$(sp1_status source "$st")
  default=$(sp1_status default "$st") reason=$(sp1_status reason "$st")
  if [ "$state" = on ]; then jobs="RISC Zero and SP1 jobs"; else jobs="RISC Zero jobs only"; fi
  case "$source" in
    default)
      if [ $how = zkminer ]; then
        say "SP1 on Metal is installed and $(echo "$state" | tr a-z A-Z) by default on this Mac: $jobs."
      else
        say "SP1 on Metal is installed and $(echo "$state" | tr a-z A-Z) by default on this Mac (${reason#this Mac: }): $jobs."
      fi ;;
    config)
      say "SP1 on Metal is installed and $(echo "$state" | tr a-z A-Z) on this Mac: $jobs. Your setting decides:"
      say "  [prover] sp1_metal = $([ "$state" = on ] && echo true || echo false) in ~/.zkminer/config.toml (without it, it would be $default by default on this Mac)." ;;
    env)
      say "SP1 on Metal is installed and $(echo "$state" | tr a-z A-Z) for a zkminer started from this shell: $jobs."
      say "  ZKMINER_SP1_METAL=${ZKMINER_SP1_METAL:-} in this shell's environment decides; it applies only where zkminer"
      say "  is started with it. Without it: $without." ;;
    invalid-env)
      say "SP1 on Metal is installed and OFF for a zkminer started from this shell: $jobs."
      say "  ZKMINER_SP1_METAL=${ZKMINER_SP1_METAL:-} in this shell's environment is neither on (1, true) nor off (0, false),"
      say "  which counts as off. Without it: $without." ;;
    *)
      say "SP1 on Metal is installed and $(echo "$state" | tr a-z A-Z) on this Mac: $jobs." ;;
  esac
  [ $how = zkminer ] && say "  zkminer sp1-metal status: $reason"
  case "$source" in
    env | invalid-env)
      say "  To change it, set ZKMINER_SP1_METAL=1 (on) or 0 (off) where zkminer starts, or unset it." ;;
    *)
      if [ "$state" = on ]; then
        say "  To turn SP1 off, set ZKMINER_SP1_METAL=0 for zkminer, or [prover] sp1_metal = false in"
        say "  ~/.zkminer/config.toml."
      else
        say "  To try SP1 jobs on this Mac's GPU too, set ZKMINER_SP1_METAL=1 for zkminer, or"
        say "  [prover] sp1_metal = true in ~/.zkminer/config.toml."
      fi ;;
  esac
}

say ""
say "Done. Next:"
case ":$PATH:" in *":$prefix:"*) ;; *) say "  add the CLI to your PATH:  echo 'export PATH=\"$prefix:\$PATH\"' >> ~/.zshrc" ;; esac
say "  $prefix/zkminer init           # writes ~/.zkminer/config.toml (first install only; keeps an existing one)"
say "  (or: zkminer init --generate-key, for a new key file), then the steps init lists: your key,"
say "  testnet ETH and tHEMI from the HemiProve team, $prefix/zkminer stake 150"
if [ $groth16 = 1 ]; then
  say "  $prefix/zkminer benchmark      # the risc0-groth16 component is already installed"
else
  say "  $prefix/zkminer benchmark      # its first run downloads the risc0-groth16 component (2.6 GB)"
fi
say "  $prefix/zkminer run"
if [ $sp1_installed = 1 ]; then
  say "SP1 on Metal is on by default on M5 Max Macs with 36 GB or more, and off on every other Mac."
  sp1_metal_report
  say "  The SP1 worker's first warm-up downloads SP1's Groth16 circuit (6.2 GB) unless"
  say "  ./install.sh --with-sp1-groth16 already did. See SP1 on Metal in README.md."
fi
say "This kit's version and commit are in $kit/BUILDINFO (the workers have no --version)."
say "See README.md in this kit (memory tiers, first start, Gatekeeper, uninstall)."
