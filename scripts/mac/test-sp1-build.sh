#!/bin/bash
# Tests for the SP1 build scripts of Makefile.mac (SP1 Metal port, item ZS5): sp1-guests.sh (the
# prebuilt guest ELFs, their checksums and the CI fetch, with a stand-in `gh`) and sp1-build-env.sh
# (minimum macOS flags, Go check, with a stand-in `go`). No cargo, no network, no GPU.
# usage: scripts/mac/test-sp1-build.sh
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
T=$(mktemp -d "${TMPDIR:-/tmp}/sp1-build-test.XXXXXX")
trap 'rm -rf "$T"' EXIT
fail=0
check() { if [ "$1" = "$2" ]; then echo "ok   $3"; else echo "FAIL $3 (got '$1', want '$2')"; fail=1; fi; }
guests="$here/sp1-guests.sh"

# ---- the committed list ----
names=$(bash "$guests" names)
check "$(echo "$names" | wc -l | tr -d ' ')" 7 "build.rs embeds 7 guests"
check "$(echo "$names" | sort | tr '\n' ' ')" "bigint-mul chacha-mix ecdsa-verify fibonacci memory-merkle sha256-chain zkop-mix " "the embedded guest names"
check "$(awk '{print $2}' "$here/sp1-guests.sha256" | sort | tr '\n' ' ')" "$(echo "$names" | sed 's/$/-sp1-guest/' | sort | tr '\n' ' ')" "sp1-guests.sha256 lists exactly the embedded guests"
check "$(grep -cE '^[0-9a-f]{64}  [a-z0-9-]+-sp1-guest$' "$here/sp1-guests.sha256")" 7 "sp1-guests.sha256 is 7 well-formed lines"

# ---- verify, on stand-in ELFs with their own sums file ----
mkdir -p "$T/elf"
for n in $names; do echo "elf $n" > "$T/elf/$n-sp1-guest"; done
(cd "$T/elf" && shasum -a 256 -- *-sp1-guest) > "$T/sums"
export SP1_GUESTS_SUMS="$T/sums"
bash "$guests" verify "$T/elf" >/dev/null 2>&1; check $? 0 "verify: the pinned set passes"
cp -R "$T/elf" "$T/missing"; rm "$T/missing/zkop-mix-sp1-guest"
out=$(bash "$guests" verify "$T/missing" 2>&1); check $? 1 "verify: a missing guest fails"
check "$(grep -c 'has no zkop-mix-sp1-guest' <<<"$out")" 1 "verify: names the missing guest"
cp -R "$T/elf" "$T/tampered"; echo changed >> "$T/tampered/fibonacci-sp1-guest"
out=$(bash "$guests" verify "$T/tampered" 2>&1); check $? 1 "verify: a changed guest fails"
check "$(grep -c 'fibonacci-sp1-guest is not the pinned guest' <<<"$out")" 1 "verify: names the changed guest"
bash "$guests" verify "$T/nonexistent" >/dev/null 2>&1; check $? 1 "verify: no such directory fails"
grep -v zkop-mix "$T/sums" > "$T/sums-short"
SP1_GUESTS_SUMS="$T/sums-short" bash "$guests" verify "$T/elf" >/dev/null 2>&1; check $? 1 "verify: a sums file missing a guest fails"
{ cat "$T/sums"; echo "$(printf '0%.0s' {1..64})  extra-sp1-guest"; } > "$T/sums-extra"
SP1_GUESTS_SUMS="$T/sums-extra" bash "$guests" verify "$T/elf" >/dev/null 2>&1; check $? 1 "verify: a sums file with an extra guest fails"
sed '1s/  /   /' "$T/sums" > "$T/sums-bad"
SP1_GUESTS_SUMS="$T/sums-bad" bash "$guests" verify "$T/elf" >/dev/null 2>&1; check $? 1 "verify: a malformed sums line fails"
bash "$guests" bogus >/dev/null 2>&1; check $? 2 "usage error exits 2"

# ---- fetch, with a stand-in gh that 'downloads' $FAKE_ARTIFACT ----
mkdir -p "$T/bin"
cat > "$T/bin/gh" <<'EOF'
#!/bin/bash
# gh run download <run> -R <repo> -n sp1-guests -D <dir>
echo "$*" > "$FAKE_GH_LOG"
dest=; while [ $# -gt 0 ]; do [ "$1" = -D ] && dest=$2; shift; done
cp "$FAKE_ARTIFACT"/* "$dest"/
EOF
chmod +x "$T/bin/gh"
export FAKE_GH_LOG="$T/gh.log"
FAKE_ARTIFACT="$T/elf" PATH="$T/bin:$PATH" bash "$guests" fetch 123 "$T/fetched" >/dev/null 2>&1; check $? 0 "fetch: a matching artifact is installed"
check "$(grep -c "^run download 123 -R hemilabs/zk-miner -n sp1-guests -D $T/fetched/\.sp1-guests\.[A-Za-z0-9]*$" "$T/gh.log")" 1 "fetch: gh asked for the sp1-guests artifact of the run, into a temporary directory"
check "$(find "$T/fetched" -maxdepth 1 -name '.sp1-guests*' | wc -l | tr -d ' ')" 0 "fetch: its temporary directory is removed"
bash "$guests" verify "$T/fetched" >/dev/null 2>&1; check $? 0 "fetch: the fetched set verifies"
check "$(stat -f %Lp "$T/fetched/zkop-mix-sp1-guest")" 644 "fetch: guests installed mode 0644"
cp "$T/fetched/fibonacci-sp1-guest" "$T/fib.before"
FAKE_ARTIFACT="$T/tampered" PATH="$T/bin:$PATH" bash "$guests" fetch 124 "$T/fetched" >/dev/null 2>&1; check $? 1 "fetch: a changed artifact is refused"
cmp -s "$T/fib.before" "$T/fetched/fibonacci-sp1-guest"; check $? 0 "fetch: a refused artifact leaves the installed guests as they were"
check "$(find "$T/fetched" -maxdepth 1 -name '.sp1-guests*' | wc -l | tr -d ' ')" 0 "fetch: refused, its temporary directory is removed"
PATH="$T/bin:$PATH" bash "$guests" fetch 12x "$T/fetched" >/dev/null 2>&1; check $? 1 "fetch: a run id that is not a number is refused"
unset SP1_GUESTS_SUMS

# ---- the fixtures of record on this Mac, when present ----
real=${ZKMINER_SP1_GUESTS_DIR:-$here/../../../fixtures/sp1/elf}
if [ -d "$real" ]; then
  bash "$guests" verify "$real" >/dev/null 2>&1; check $? 0 "verify: $real matches sp1-guests.sha256"
else
  echo "skip the fixtures of record ($real not present)"
fi

# ---- sp1-build-env.sh ----
env_sh="$here/sp1-build-env.sh"
# Runs `source sp1-build-env.sh <args>` in a clean bash with only PATH, HOME and the given
# variables, then prints the status and the four flags.
run_env() { # $1 = args for the script; rest = VAR=value
  local args=$1; shift
  env -i PATH="$PATH" HOME="$HOME" "$@" bash -c '
    source "$0" '"$args"' 2>/dev/null; st=$?
    echo "st=$st"
    echo "cflags=${CFLAGS_aarch64_apple_darwin:-}"
    echo "cxxflags=${CXXFLAGS_aarch64_apple_darwin:-}"
    echo "cgo=${CGO_CFLAGS:-}|${CGO_LDFLAGS:-}"
    echo "rust=${CARGO_TARGET_AARCH64_APPLE_DARWIN_RUSTFLAGS:-}"
    echo "min=${ZKMINER_MACOS_MIN:-}"' "$env_sh"
}
field() { sed -n "s/^$1=//p" <<<"$2"; }
o=$(run_env "")
check "$(field st "$o")" 0 "env: default sources"
check "$(field min "$o")" 26.0 "env: default minimum 26.0"
check "$(field cflags "$o")" "-mmacosx-version-min=26.0" "env: cc C flags"
check "$(field cxxflags "$o")" "-mmacosx-version-min=26.0" "env: cc C++ flags"
check "$(field cgo "$o")" "-g -O2 -mmacosx-version-min=26.0|-g -O2 -mmacosx-version-min=26.0" "env: cgo flags keep Go's defaults"
check "$(field rust "$o")" "-C strip=none -C link-arg=-Wl,-S -C link-arg=-mmacosx-version-min=26.0" "env: Rust link flags (the kit's)"
o=$(env -i PATH="$PATH" HOME="$HOME" bash -c 'source "$0" 2>/dev/null; source "$0" 2>/dev/null; echo "$CFLAGS_aarch64_apple_darwin|$CGO_LDFLAGS|$CARGO_TARGET_AARCH64_APPLE_DARWIN_RUSTFLAGS"' "$env_sh")
check "$o" "-mmacosx-version-min=26.0|-g -O2 -mmacosx-version-min=26.0|-C strip=none -C link-arg=-Wl,-S -C link-arg=-mmacosx-version-min=26.0" "env: sourcing twice adds nothing twice"
o=$(run_env "" CARGO_TARGET_AARCH64_APPLE_DARWIN_RUSTFLAGS="-C strip=none -C link-arg=-Wl,-S -C link-arg=-mmacosx-version-min=26.0")
check "$(field rust "$o")" "-C strip=none -C link-arg=-Wl,-S -C link-arg=-mmacosx-version-min=26.0" "env: the kit's Rust flags are not added twice"
o=$(run_env "" ZKMINER_MACOS_MIN=27.0)
check "$(field cflags "$o")" "-mmacosx-version-min=27.0" "env: ZKMINER_MACOS_MIN=27.0"
o=$(run_env "" ZKMINER_MACOS_MIN=sdk)
check "$(field st "$o")|$(field cflags "$o")|$(field cgo "$o")|$(field rust "$o")" "0||||" "env: sdk sets no flag (cgo is two fields)"
for bad in 26 26.0.1 x.y .5 26. 2a.0; do
  o=$(run_env "" ZKMINER_MACOS_MIN="$bad"); check "$(field st "$o")" 1 "env: ZKMINER_MACOS_MIN=$bad refused"
done
o=$(run_env "" MACOSX_DEPLOYMENT_TARGET=26.0); check "$(field st "$o")|$(field cflags "$o")" "1|" "env: MACOSX_DEPLOYMENT_TARGET refused"
o=$(run_env "" RUSTFLAGS=-Cfoo); check "$(field st "$o")" 1 "env: RUSTFLAGS refused"
o=$(run_env "" RUSTFLAGS=-Cfoo ZKMINER_MACOS_MIN=sdk); check "$(field st "$o")" 0 "env: RUSTFLAGS allowed with sdk (no target flags)"
mkgo() { mkdir -p "$T/go$1"; printf '#!/bin/sh\necho "go version go%s darwin/arm64"\n' "$1" > "$T/go$1/go"; chmod +x "$T/go$1/go"; }
mkgo 1.23.9; mkgo 1.24.0; mkgo 1.26.11; mkgo 2.0.1
nogo=$T/nogo; mkdir -p "$nogo"; for t in bash sed sh env cat; do ln -sf "$(command -v $t)" "$nogo/$t"; done
o=$(PATH="$T/go1.23.9:$PATH" run_env --go); check "$(field st "$o")" 1 "env --go: Go 1.23 refused"
o=$(PATH="$T/go1.24.0:$PATH" run_env --go); check "$(field st "$o")" 0 "env --go: Go 1.24 accepted"
o=$(PATH="$T/go1.26.11:$PATH" run_env --go); check "$(field st "$o")" 0 "env --go: Go 1.26.11 accepted"
o=$(PATH="$T/go2.0.1:$PATH" run_env --go); check "$(field st "$o")" 0 "env --go: Go 2.0 accepted"
o=$(PATH="$nogo" run_env --go); check "$(field st "$o")" 1 "env --go: no Go refused"
o=$(PATH="$nogo" run_env ""); check "$(field st "$o")" 0 "env without --go: no Go needed"

[ "$fail" = 0 ] && echo "all SP1 build script tests passed" || echo "SP1 build script tests FAILED"
exit $fail
