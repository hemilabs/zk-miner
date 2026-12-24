#!/bin/bash
# SP1's Groth16 circuit artifacts for the macOS kit (SP1 Metal port, item ZS6): the files the SP1
# worker's Groth16 wrap reads, ~8.4 GB unpacked from a 6.2 GB download, kept in
# ${SP1_GROTH16_CIRCUIT_PATH:-~/.sp1/circuits/groth16}/<version>, where the SP1 SDK and the worker
# look for them.
#
#   sp1-groth16.sh verify <dir> <sums>               check that <dir> holds exactly the files <sums>
#                                                    pins (and the SDK's .complete marker), each
#                                                    matching
#   sp1-groth16.sh install <version> <url> <sums>    download <url>, unpack it, check it against
#                                                    <sums>, and only then put it in place
#   sp1-groth16.sh status <version> <sums>           say whether it is installed and matches
#
# <sums> is the kit's tools/sp1-groth16.sha256 (scripts/mac/sp1-groth16-<version>.sha256 in the
# repository): `<sha256>  <file>` lines, and `# archive <name> <bytes>` and `# unpacked <bytes>`
# lines, the download's size and the files', for the free-disk check.
#
# The SDK's own installer checks no digest. This one installs only bytes that equal the pins, and it
# installs the way the worker does (crates/zkminer-prove-sp1/src/warmup.rs `ensure_installed`), so
# the two never collide: under the worker's lock file <base>/.<version>.zkminer-install.lock
# (flock(2), through perl, which every Mac has), into a staging directory <base>/.<version>.staging.<pid>
# that is renamed into place with the SDK's `.complete` marker once it is complete. A torn directory
# (no marker, or the SDK's leftover artifacts.tar.gz) is replaced. The download goes to
# <base>/.<version>-groth16.tar.gz.part, and curl resumes it when the command runs again; it is
# removed once installed, and when what it unpacks to does not match.
#
# Exit status: 0 ok (installed, or already installed and matching); 1 failure (the reason is
# printed); 2 usage.
set -euo pipefail

die() { echo "sp1-groth16: $*" >&2; exit 1; }
say() { echo "sp1-groth16: $*"; }
usage() { sed -n '2,/^set -euo/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//' >&2; exit 2; }

# The pinned files, "<sha256> <name>" per line, after checking the sums file's form.
pins() { # <sums>
  [ -f "$1" ] || die "no sums file $1"
  awk '
    /^#/ || /^$/ { next }
    $0 !~ /^[0-9a-f]{64}  [A-Za-z0-9._-]+$/ { bad = 1; print "bad line: " $0 > "/dev/stderr"; next }
    { print $1, $2; n++ }
    END { if (bad || n == 0) exit 1 }' "$1" || die "$1 is not a sums file (<sha256>  <file> lines)"
}
archive_bytes() { # <sums>
  sed -n 's/^# archive [^ ]* \([0-9][0-9]*\)$/\1/p' "$1" | head -1
}
unpacked_bytes() { # <sums>
  sed -n 's/^# unpacked \([0-9][0-9]*\)$/\1/p' "$1" | head -1
}

# What the worker (warmup::is_complete) and the SDK take as an install: the marker, no leftover
# archive, and the four files the prover reads, non-empty.
complete() { # <dir>
  local f
  [ -f "$1/.complete" ] && [ ! -e "$1/artifacts.tar.gz" ] || return 1
  for f in groth16_circuit.bin groth16_pk.bin groth16_vk.bin constraints.json; do
    [ -f "$1/$f" ] && [ -s "$1/$f" ] || return 1
  done
}

verify() { # <dir> <sums>: every pinned file matches, nothing else is there but the marker
  local dir=$1 sums want name got extra fail=0
  sums=$(cd "$(dirname "$2")" && pwd)/$(basename "$2")
  [ -d "$dir" ] || { echo "sp1-groth16: no directory $dir" >&2; return 1; }
  while read -r want name; do
    if [ ! -f "$dir/$name" ]; then
      echo "sp1-groth16: $dir/$name is missing" >&2; fail=1; continue
    fi
    got=$(shasum -a 256 "$dir/$name" | cut -d' ' -f1)
    [ "$got" = "$want" ] || { echo "sp1-groth16: $dir/$name has SHA-256 $got, want $want" >&2; fail=1; }
  done < <(pins "$sums")
  extra=$(cd "$dir" && find . -mindepth 1 ! -name .complete | sed 's|^\./||' | LC_ALL=C sort |
    grep -vxF -f <(pins "$sums" | cut -d' ' -f2) || true)
  [ -z "$extra" ] || { echo "sp1-groth16: $dir holds files the pins do not name: $(echo $extra)" >&2; fail=1; }
  return $fail
}

base() { echo "${SP1_GROTH16_CIRCUIT_PATH:-$HOME/.sp1/circuits/groth16}"; }

install() { # <version> <url> <sums>
  local version=$1 url=$2 sums=$3 b dir part staging lock need have size unpacked
  [[ "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "version '$version' is not v<major>.<minor>.<patch>"
  pins "$sums" > /dev/null
  b=$(base); dir=$b/$version
  if complete "$dir"; then
    verify "$dir" "$sums" || die "$dir is installed but does not match $sums: remove it (rm -rf '$dir') and run this again"
    say "already installed in $dir (checked)"
    return 0
  fi
  mkdir -p "$b"
  lock=$b/.$version.zkminer-install.lock
  exec 9>"$lock"
  say "taking the install lock $lock (waits while a worker installs the circuit)"
  perl -e 'use Fcntl qw(:flock); open(my $f, ">&=", 9) or die "$!\n"; flock($f, LOCK_EX) or die "$!\n"' \
    || die "cannot lock $lock"
  if complete "$dir"; then
    verify "$dir" "$sums" || die "$dir was installed meanwhile but does not match $sums"
    say "installed meanwhile in $dir (checked)"
    return 0
  fi
  # With the lock held nothing else installs: what is here is debris (as the worker sees it).
  if [ -e "$dir" ]; then say "$dir is an incomplete install: replacing it"; rm -rf "$dir"; fi
  find "$b" -maxdepth 1 -name ".$version.staging.*" -exec rm -rf {} + 2>/dev/null || true
  # And the SDK's own download directories a proof killed mid-download left (6-14 GB each), once
  # nothing has written to them for an hour (as the worker does; one being written is a download
  # in progress).
  for d in "$b/$version".incomplete.*; do
    [ -d "$d" ] || continue
    if [ -z "$(find "$d" -maxdepth 1 -mmin -60 2>/dev/null | head -1)" ]; then
      say "removing $d, a download a killed proof left"; rm -rf "$d"
    fi
  done
  part=$b/.$version-groth16.tar.gz.part
  size=$(archive_bytes "$sums"); size=${size:-0}
  unpacked=$(unpacked_bytes "$sums"); unpacked=${unpacked:-0}
  # The rest of the download, the unpacked files (8.4 GB for v6.1.0) and 256 MiB to spare.
  need=$(( size + unpacked + (256 << 20) ))
  [ -f "$part" ] && need=$(( need - $(stat -f %z "$part") ))
  have=$(( $(df -k "$b" | awk 'NR == 2 { print $4 }') * 1024 ))
  [ "$have" -ge "$need" ] || die "$((have / 1000000000)) GB free in $b, the download and its unpacked files need about $((need / 1000000000)) GB more"
  say "downloading $url ($(( size / 1000000000 )).$(( size % 1000000000 / 100000000 )) GB) to $part"
  curl -fL -# --retry 5 --retry-delay 5 -C - -o "$part" "$url" \
    || die "the download failed (run the same command again to resume it)"
  staging=$b/.$version.staging.$$
  rm -rf "$staging"; mkdir "$staging"
  trap 'rm -rf "$staging"' EXIT
  say "unpacking into $staging"
  # bsdtar refuses absolute and '..' member names by default (no -P, unlike the SDK's tar call).
  if ! tar -xzf "$part" -C "$staging"; then
    rm -f "$part"; die "cannot unpack the download (removed it; run this again to download it anew)"
  fi
  say "checking the unpacked files against $sums"
  if ! verify "$staging" "$sums"; then
    rm -f "$part"; die "the download does not unpack to the pinned files (removed it; nothing installed)"
  fi
  : > "$staging/.complete"
  mv "$staging" "$dir"
  trap - EXIT
  rm -f "$part"
  say "installed SP1's Groth16 circuit $version in $dir"
}

cmd=${1:-}
case "$cmd" in
  verify) [ $# = 3 ] || usage; verify "$2" "$3" && say "$2 matches $3" ;;
  install) [ $# = 4 ] || usage; install "$2" "$3" "$4" ;;
  status)
    [ $# = 3 ] || usage
    d=$(base)/$2
    if ! complete "$d"; then say "not installed in $d"; exit 1; fi
    verify "$d" "$3" || exit 1
    say "installed in $d (checked)" ;;
  -h|--help) usage ;;
  *) usage ;;
esac
