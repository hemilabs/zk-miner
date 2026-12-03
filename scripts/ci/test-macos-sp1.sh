#!/usr/bin/env bash
# Tests macos-sp1.sh's check and source steps (SP1 Metal port ZS7) without the network, a build or
# a GPU, in a few seconds:
#
#   test-macos-sp1.sh
#
# check: on and off pass and print the setting; an empty or other setting fails; an sp1_ref must
# be 40 hex digits, needs SP1 on, and is refused on a tag.
# source, against a scratch git repository served by file:// (SP1_GIT_URL) whose first commit has
# no Metal backend and stands in for the pinned commit (MACOS_SP1_PIN): the pin is refused (it must
# be a commit with the Metal port) and nothing is written to GITHUB_ENV; a later commit with the
# Metal backend is fetched one commit deep, SP1_SRC=local, SP1_DIR and SP1_ALLOW_UNPINNED=1 go to
# GITHUB_ENV, HEAD is that commit; the same commit as the pin gives SP1_SRC=git and
# SP1_ALLOW_UNPINNED=0; a commit the repository does not have, a short commit and a
# commit that is no SP1 tree are refused; SP1_CARGO_LOCK is the SHA-256 of the tree's Cargo.lock,
# and a tree without one is refused.
# build-server, with stand-ins for rustup, rustc and make on PATH: make runs with RUSTUP_TOOLCHAIN set
# to rust-toolchain.toml's channel, and a build that leaves rustup with a new toolchain fails and
# uninstalls it; build-worker has the same guard; a rust-toolchain.toml without a channel fails
# build-server before any rustc runs.
# The test then runs itself once more with TMPDIR ending in "/" (macOS's default, launchd's
# /var/folders/.../T/), which must pass too.
set -euo pipefail
ci=$(cd "$(dirname "$0")" && pwd)
# Canonical (no "//"): macos-sp1.sh source writes SP1_DIR as `cd <dir> && pwd`.
T=$(cd "$(mktemp -d "${TMPDIR:-/tmp}/zkminer-test-macos-sp1.XXXXXX")" && pwd)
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
echo '# lock' > "$r/Cargo.lock"; lock=$(shasum -a 256 "$r/Cargo.lock" | cut -d' ' -f1)
g add -A; g commit -q -m pin; pin=$(g rev-parse HEAD)
mkdir -p "$r/sp1-gpu/scripts"; echo '# metal' > "$r/sp1-gpu/scripts/metal-env.sh"
g add -A; g commit -q -m metal; metal=$(g rev-parse HEAD)
g rm -q -r crates; g commit -q -m 'no sdk'; nosdk=$(g rev-parse HEAD)
g checkout -q "$metal"; g rm -q Cargo.lock; g commit -q -m 'no lock'; nolock=$(g rev-parse HEAD)
g checkout -q "$pin"   # the served repository's HEAD is elsewhere: the fetch is by commit
export SP1_GIT_URL=file://$r
env_file=$T/github_env
src() { : > "$env_file"; GITHUB_ENV=$env_file MACOS_SP1_PIN=${PIN:-$pin} expect "$@"; }
src "the pin without the Metal backend is refused" 1 'has no Metal backend .*it is the commit Cargo.toml pins, which must be a commit with the Metal port' source "$T/co" ""
[ ! -s "$env_file" ] && ok "  and nothing goes to GITHUB_ENV" || no "  GITHUB_ENV: $(cat "$env_file")"
src "a later commit with the Metal backend: local" 0 "hemilabs/sp1 $metal \\(local; Cargo.toml pins $pin\\)" source "$T/co" "$metal"
grep -qx "SP1_DIR=$T/co" "$env_file" && grep -qx 'SP1_SRC=local' "$env_file" && ok "  SP1_DIR and SP1_SRC=local in GITHUB_ENV" || no "  GITHUB_ENV: $(cat "$env_file")"
grep -qx 'SP1_ALLOW_UNPINNED=1' "$env_file" && ok "  SP1_ALLOW_UNPINNED=1 in GITHUB_ENV (another commit than the pin)" || no "  GITHUB_ENV: $(cat "$env_file")"
grep -qx "SP1_CARGO_LOCK=$lock" "$env_file" && ok "  SP1_CARGO_LOCK (the SHA-256 of its Cargo.lock) in GITHUB_ENV" || no "  GITHUB_ENV: $(cat "$env_file")"
[ "$(git -C "$T/co" rev-parse HEAD)" = "$metal" ] && [ "$(git -C "$T/co" rev-list --count HEAD)" = 1 ] && ok "  HEAD is that commit, one commit deep" || no "  HEAD $(git -C "$T/co" rev-parse HEAD)"
grep -q 'sp1_src=local, and a release refuses it' "$T/out" && ok "  warns that a release refuses it" || no "  no warning"
PIN=$metal src "the pin with the Metal backend: git" 0 "hemilabs/sp1 $metal \\(git;" source "$T/co" ""
grep -qx 'SP1_SRC=git' "$env_file" && ok "  SP1_SRC=git in GITHUB_ENV" || no "  GITHUB_ENV: $(cat "$env_file")"
grep -qx 'SP1_ALLOW_UNPINNED=0' "$env_file" && ok "  SP1_ALLOW_UNPINNED=0 in GITHUB_ENV (the pin)" || no "  GITHUB_ENV: $(cat "$env_file")"
src "a commit the repository does not have is refused" 1 'cannot fetch' source "$T/co" "$full"
src "a short commit is refused" 1 'must be 40 hex digits' source "$T/co" "${metal:0:9}"
src "a commit that is no SP1 tree is refused" 1 'is not an SP1 tree' source "$T/co" "$nosdk"
src "a tree without Cargo.lock is refused" 1 'has no Cargo.lock' source "$T/co" "$nolock"
unset SP1_GIT_URL

# --- build-server: the pinned Rust, never a toolchain rustup installs by itself
channel=$(sed -n 's/^channel = "\(.*\)"/\1/p' "$ci/../../rust-toolchain.toml")
b=$T/bin; mkdir -p "$b" "$T/sp1d"
printf '[toolchain]\nchannel = "stable"\n' > "$T/sp1d/rust-toolchain.toml"
# rustup: `toolchain list` prints the toolchains in $T/tc, `toolchain uninstall X` removes X there.
cat > "$b/rustup" <<'STUB'
#!/usr/bin/env bash
case "$1 $2" in
  "toolchain list") ls "$TC_DIR" ;;
  "toolchain uninstall") rm -f "$TC_DIR/$3"; echo "uninstalled $3" >> "$TC_DIR.log" ;;
esac
STUB
printf '#!/usr/bin/env bash\necho "rustc ${RUSTUP_TOOLCHAIN:-none}"\n' > "$b/rustc"
# make: records RUSTUP_TOOLCHAIN; MAKE_INSTALLS names a toolchain the "build" installs.
cat > "$b/make" <<'STUB'
#!/usr/bin/env bash
echo "${RUSTUP_TOOLCHAIN:-unset}" > "$TC_DIR.make"
echo "make: $*"
mkdir -p "$MACOS_SP1_TARGET/sp1-server/release"
touch "$MACOS_SP1_TARGET/sp1-server/release/sp1-gpu-server" "$MACOS_SP1_TARGET/sp1-server/release/sp1-gpu-server.sp1-commit" "$MACOS_SP1_TARGET/sp1-server/junk"
[ -z "${MAKE_INSTALLS:-}" ] || touch "$TC_DIR/$MAKE_INSTALLS"
exit "${MAKE_RC:-0}"
STUB
chmod +x "$b"/*
bs() { rm -rf "$T/tc" "$T/tc.log" "$T/tc.make" "$T/target"; mkdir -p "$T/tc"; touch "$T/tc/$channel-aarch64-apple-darwin"
  PATH="$b:$PATH" TC_DIR=$T/tc MACOS_SP1_TARGET=$T/target SP1_DIR=$T/sp1d SP1_SRC=local ZKMINER_SP1_GUESTS_DIR=$T expect "$@"; }
bs "build-server uses rust-toolchain.toml's Rust" 0 "built with rustc $channel .*says stable" build-server
[ "$(cat "$T/tc.make" 2>/dev/null)" = "$channel" ] && ok "  make ran with RUSTUP_TOOLCHAIN=$channel" || no "  make ran with RUSTUP_TOOLCHAIN=$(cat "$T/tc.make" 2>/dev/null)"
grep -q "^make: .* SP1_SERVER_RUST=$channel .*mac-build-sp1-server$" "$T/out" && ok "  and Makefile.mac's SP1_SERVER_RUST=$channel" || no "  make args: $(grep '^make:' "$T/out")"
[ -e "$T/target/sp1-server/release/sp1-gpu-server" ] && [ ! -e "$T/target/sp1-server/junk" ] && ok "  the target is cut to the binary and its stamp" || no "  target: $(find "$T/target" -type f)"
MAKE_INSTALLS=stable-aarch64-apple-darwin bs "a build that installs a toolchain fails" 1 'made rustup install stable-aarch64-apple-darwin' build-server
[ ! -e "$T/tc/stable-aarch64-apple-darwin" ] && grep -qx 'uninstalled stable-aarch64-apple-darwin' "$T/tc.log" && [ -e "$T/tc/$channel-aarch64-apple-darwin" ] \
  && ok "  and uninstalls it, keeping $channel" || no "  toolchains left: $(ls "$T/tc")"
MAKE_RC=7 bs "a failing build fails with its exit code" 1 "built with rustc $channel" build-server
MAKE_INSTALLS=stable-aarch64-apple-darwin bs "build-worker: a build that installs a toolchain fails" 1 'build-worker made rustup install stable-aarch64-apple-darwin' build-worker
[ ! -e "$T/tc/stable-aarch64-apple-darwin" ] && grep -qx 'uninstalled stable-aarch64-apple-darwin' "$T/tc.log" \
  && ok "  and uninstalls it" || no "  toolchains left: $(ls "$T/tc")"
bs "build-worker runs make with the pinned Rust" 0 '^make: .* mac-build-sp1-worker$' build-worker
[ "$(cat "$T/tc.make" 2>/dev/null)" = "$channel" ] && ok "  make ran with RUSTUP_TOOLCHAIN=$channel" || no "  make ran with RUSTUP_TOOLCHAIN=$(cat "$T/tc.make" 2>/dev/null)"
printf '[toolchain]\ncomponents = ["rustfmt"]\n' > "$T/nochannel.toml"
MACOS_SP1_TOOLCHAIN_TOML=$T/nochannel.toml bs "a rust-toolchain.toml without a channel fails build-server" 1 "no channel in $T/nochannel.toml" build-server
! grep -q 'built with rustc' "$T/out" && [ ! -e "$T/tc.make" ] && ok "  before rustc or make ran" || no "  rustc or make ran: $(cat "$T/out")"
# The pin of this checkout is the one Makefile.mac reads.
want=$(sed -n 's/^sp1-sdk = { git = "https:\/\/github.com\/hemilabs\/sp1", rev = "\([0-9a-f]*\)" }.*/\1/p' "$ci/../../Cargo.toml")
[[ "$want" =~ ^[0-9a-f]{40}$ ]] && ok "Cargo.toml pins hemilabs/sp1 $want" || no "no pin in Cargo.toml"
# Once more with TMPDIR ending in "/" (the default on macOS, where mktemp keeps the "//").
if [ -z "${TEST_MACOS_SP1_NESTED:-}" ]; then
  mkdir -p "$T/slash"
  if TEST_MACOS_SP1_NESTED=1 TMPDIR=$T/slash/ bash "$0" > "$T/nested.out" 2>&1; then
    ok "with TMPDIR=<dir>/ ($(tail -1 "$T/nested.out"))"
  else no "with TMPDIR=<dir>/:"; grep -E '^FAIL|^    ' "$T/nested.out" | sed 's/^/    /'; fi
fi
echo "test-macos-sp1: $pass passed, $fails failed"
[ $fails = 0 ]
