#!/bin/bash
# The SP1 guest ELFs the macOS build of zkminer-prove-sp1 embeds (SP1 Metal port, item ZS5; owner
# decision D4: prebuilt files or CI artifacts, never Succinct's toolchain on the Mac).
#
#   sp1-guests.sh verify <dir>          check that <dir> holds every guest build.rs embeds
#                                       (EMBEDDED_GUESTS), each matching sp1-guests.sha256; other
#                                       files there are ignored (build.rs embeds only these)
#   sp1-guests.sh fetch <run-id> <dir>  download the `sp1-guests` artifact of a zk-miner CI run
#                                       (build-windows.yml, job sp1-guests) with `gh`, check it, and
#                                       put the ELFs into <dir> (created; files there are replaced)
#   sp1-guests.sh names                 print the embedded guest names, one per line
#
# The ELFs are the ones every other platform's worker scores with: CI builds them on Linux with
# sp1up 6.0.1 (`cargo prove build`), and the Windows worker embeds the same artifact through
# ZKMINER_SP1_GUESTS_DIR. sp1-guests.sha256 pins the bytes the Mac embeds: the artifact of run
# 45012929735 (commit 8fd3a88, guest sources equal to the beta's), byte-identical to run
# 45005063926. A CI run builds the same bytes only while the guest sources, lockfiles, toolchain and
# the runner's $HOME are unchanged; when the guests change on purpose, sp1-guests.sha256 changes
# with them (and the cycle constant ZKOP_MIX_SP1_CYCLES is re-measured on every platform).
#
# Exit status: 0 on success, 1 when the ELFs are missing or do not match, 2 for a usage error.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
sums=${SP1_GUESTS_SUMS:-$here/sp1-guests.sha256}
build_rs=${SP1_GUESTS_BUILD_RS:-$here/../../crates/zkminer-prove-sp1/build.rs}

die() { echo "sp1-guests: $*" >&2; exit 1; }
usage() { sed -n '2,/^set -euo/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//' >&2; exit 2; }

# The guests build.rs embeds: the quoted names in its EMBEDDED_GUESTS array.
names() {
  [ -f "$build_rs" ] || die "no $build_rs"
  sed -n '/^const EMBEDDED_GUESTS/,/^\];/p' "$build_rs" | sed -n 's/^ *"\([a-z0-9-]*\)",$/\1/p'
}

# Every embedded guest has exactly one line in the sums file, and the sums file names nothing else.
check_sums_file() {
  [ -f "$sums" ] || die "no $sums"
  local want got
  want=$(names | sed 's/$/-sp1-guest/' | sort)
  [ -n "$want" ] || die "no EMBEDDED_GUESTS found in $build_rs"
  got=$(awk '{print $2}' "$sums" | sort)
  [ "$want" = "$got" ] || die "$sums does not list exactly build.rs's EMBEDDED_GUESTS (want: $(tr '\n' ' ' <<<"$want"); has: $(tr '\n' ' ' <<<"$got"))"
  if grep -qvE '^[0-9a-f]{64}  [a-z0-9-]+-sp1-guest$' "$sums"; then
    die "$sums has a line that is not '<sha256>  <guest>-sp1-guest'"
  fi
}

verify() {
  local dir=$1 name sum actual bad=0
  [ -d "$dir" ] || die "$dir is not a directory (ZKMINER_SP1_GUESTS_DIR; docs: scripts/mac/sp1-guests.sh)"
  check_sums_file
  while read -r sum name; do
    if [ ! -f "$dir/$name" ]; then
      echo "sp1-guests: $dir has no $name" >&2; bad=1; continue
    fi
    actual=$(shasum -a 256 "$dir/$name" | awk '{print $1}')
    if [ "$actual" != "$sum" ]; then
      echo "sp1-guests: $dir/$name is not the pinned guest (sha256 $actual, want $sum)" >&2; bad=1
    fi
  done < "$sums"
  [ "$bad" = 0 ] || die "$dir does not hold the pinned SP1 guests (sp1-guests.sh fetch <run-id> <dir> restores them)"
  echo "sp1-guests: $dir holds the $(wc -l < "$sums" | tr -d ' ') pinned guests (other files there are not embedded)"
}

fetch() {
  local run=$1 dir=$2
  [[ "$run" =~ ^[0-9]+$ ]] || die "run id must be a number (got '$run')"
  command -v gh >/dev/null || die "fetch needs the GitHub CLI (gh), signed in to an account that can read hemilabs/zk-miner"
  check_sums_file
  mkdir -p "$dir"
  # Global, for the EXIT trap (a function's locals are gone when it runs).
  fetch_tmp=$(mktemp -d "$dir/.sp1-guests.XXXXXX")
  trap 'rm -rf "$fetch_tmp"' EXIT
  gh run download "$run" -R "${SP1_GUESTS_REPO:-hemilabs/zk-miner}" -n sp1-guests -D "$fetch_tmp"
  verify "$fetch_tmp" >/dev/null
  local name
  while read -r _ name; do
    install -m 0644 "$fetch_tmp/$name" "$dir/$name"
  done < "$sums"
  verify "$dir"
}

case "${1:-}" in
  verify) [ $# = 2 ] || usage; verify "$2" ;;
  fetch) [ $# = 3 ] || usage; fetch "$2" "$3" ;;
  names) [ $# = 1 ] || usage; names ;;
  *) usage ;;
esac
