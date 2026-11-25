#!/usr/bin/env bash
# Tests macos-sp1.sh's check and source steps (SP1 Metal port ZS7) without the network, a build or
# a GPU, in a few seconds:
#
#   test-macos-sp1.sh
#
# check: on and off pass and print the setting; an empty or other setting fails; an sp1_ref must
# be 40 hex digits, needs SP1 on, and is refused on a tag.
# source, against a scratch git repository served by file:// (SP1_GIT_URL) whose first commit has
# no Metal backend and stands in for the pinned commit (MACOS_SP1_PIN): the pin is refused with the
# owner-step message and nothing is written to GITHUB_ENV; a later commit with the Metal backend is
# fetched one commit deep, SP1_SRC=local and SP1_DIR go to GITHUB_ENV, HEAD is that commit; the same
# commit as the pin gives SP1_SRC=git; a commit the repository does not have, a short commit and a
# commit that is no SP1 tree are refused.
set -euo pipefail
ci=$(cd "$(dirname "$0")" && pwd)
T=$(mktemp -d "${TMPDIR:-/tmp}/zkminer-test-macos-sp1.XXXXXX")
trap 'rm -rf "$T"' EXIT
pass=0 fails=0
ok() { echo "PASS $*"; pass=$((pass + 1)); }
no() { echo "FAIL $*"; fails=$((fails + 1)); }
run() { "$ci/macos-sp1.sh" "$@" > "$T/out" 2>&1; }
expect() { # <case> <want exit 0|1> <pattern> <args...>
  local c=$1 want=$2 pat=$3 rc; shift 3
  run "$@" && rc=0 || rc=$?
  if [ "$want" = 0 ] && [ $rc = 0 ] && grep -qE "$pat" "$T/out"; then ok "$c"
  elif [ "$want" != 0 ] && [ $rc != 0 ] && grep -qE "$pat" "$T/out"; then ok "$c ($(grep -m1 -E "$pat" "$T/out" | sed 's/^::error:://' | cut -c1-110))"
  else no "$c: exit $rc:"; sed 's/^/    /' "$T/out"; fi
}
full=0123456789abcdef0123456789abcdef01234567

# --- check
expect "check on" 0 '^on$' check on
expect "check off" 0 '^off$' check off
expect "check '' fails" 1 "must be on or off, not ''" check ''
expect "check yes fails" 1 "must be on or off, not 'yes'" check yes
expect "check on with a full sp1_ref" 0 '^on$' check on "$full"
expect "a short sp1_ref fails" 1 '40 hex digits' check on 0123abc
expect "an sp1_ref with SP1 off fails" 1 'SP1 is off for this run' check off "$full"
REF_TYPE=tag expect "an sp1_ref on a tag fails" 1 'a tag builds SP1 from the commit Cargo.toml pins' check on "$full"
REF_TYPE=tag expect "a tag without sp1_ref passes" 0 '^on$' check on

# --- source
r=$T/sp1.git
git init -q "$r"
g() { git -C "$r" -c user.name=t -c user.email=t@t -c commit.gpgsign=false "$@"; }
mkdir -p "$r/crates/sdk"; echo '[package]' > "$r/crates/sdk/Cargo.toml"; echo v6.1.0 > "$r/SP1_CIRCUIT_VERSION"
g add -A; g commit -q -m pin; pin=$(g rev-parse HEAD)
mkdir -p "$r/sp1-gpu/scripts"; echo '# metal' > "$r/sp1-gpu/scripts/metal-env.sh"
g add -A; g commit -q -m metal; metal=$(g rev-parse HEAD)
g rm -q -r crates; g commit -q -m 'no sdk'; nosdk=$(g rev-parse HEAD)
g checkout -q "$pin"   # the served repository's HEAD is elsewhere: the fetch is by commit
export SP1_GIT_URL=file://$r
env_file=$T/github_env
src() { : > "$env_file"; GITHUB_ENV=$env_file MACOS_SP1_PIN=${PIN:-$pin} expect "$@"; }
src "the pin without the Metal backend is refused" 1 'has no Metal backend .*it is the commit Cargo.toml pins.*owner step' source "$T/co" ""
[ ! -s "$env_file" ] && ok "  and nothing goes to GITHUB_ENV" || no "  GITHUB_ENV: $(cat "$env_file")"
src "a later commit with the Metal backend: local" 0 "hemilabs/sp1 $metal \\(local; Cargo.toml pins $pin\\)" source "$T/co" "$metal"
grep -qx "SP1_DIR=$T/co" "$env_file" && grep -qx 'SP1_SRC=local' "$env_file" && ok "  SP1_DIR and SP1_SRC=local in GITHUB_ENV" || no "  GITHUB_ENV: $(cat "$env_file")"
[ "$(git -C "$T/co" rev-parse HEAD)" = "$metal" ] && [ "$(git -C "$T/co" rev-list --count HEAD)" = 1 ] && ok "  HEAD is that commit, one commit deep" || no "  HEAD $(git -C "$T/co" rev-parse HEAD)"
grep -q 'sp1_src=local, and a release refuses it' "$T/out" && ok "  warns that a release refuses it" || no "  no warning"
PIN=$metal src "the pin with the Metal backend: git" 0 "hemilabs/sp1 $metal \\(git;" source "$T/co" ""
grep -qx 'SP1_SRC=git' "$env_file" && ok "  SP1_SRC=git in GITHUB_ENV" || no "  GITHUB_ENV: $(cat "$env_file")"
src "a commit the repository does not have is refused" 1 'cannot fetch' source "$T/co" "$full"
src "a short commit is refused" 1 'must be 40 hex digits' source "$T/co" "${metal:0:9}"
src "a commit that is no SP1 tree is refused" 1 'is not an SP1 tree' source "$T/co" "$nosdk"
unset SP1_GIT_URL
# The pin of this checkout is the one Makefile.mac reads.
want=$(sed -n 's/^sp1-sdk = { git = "https:\/\/github.com\/hemilabs\/sp1", rev = "\([0-9a-f]*\)" }.*/\1/p' "$ci/../../Cargo.toml")
[[ "$want" =~ ^[0-9a-f]{40}$ ]] && ok "Cargo.toml pins hemilabs/sp1 $want" || no "no pin in Cargo.toml"
echo "test-macos-sp1: $pass passed, $fails failed"
[ $fails = 0 ]
