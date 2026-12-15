#!/usr/bin/env bash
# Tests the macOS kit's SP1 parts (SP1 Metal port ZS6) without a build, without a download and
# without a proof: assemble-macos.sh with KIT_SP1=1 and 0, check-macos-release.sh and
# check-macos-kit.py on both kits and on broken copies, install.sh's SP1 steps in a scratch HOME and
# prefix, sp1-groth16.sh through install.sh, and macos-smoke.sh's SP1 launch and quarantine checks.
#
#   test-macos-kit-sp1.sh <kit tarball> <sp1-gpu-server> [<zkminer-prove-sp1>]
#
# <kit tarball>: a RISC Zero kit (zkminer-<version>-macos-arm64.tar.gz) whose zkminer and
# zkminer-prove-risc0-metal are a kit build (minos = its BUILDINFO binaries_minos).
# <sp1-gpu-server>: a Metal sp1-gpu-server built for the same minimum macOS (Makefile.mac
# mac-build-sp1-server; its --capabilities name its commit).
# <zkminer-prove-sp1>: a kit build of the SP1 worker. Without it a stand-in is compiled with cc: a
# signed arm64 program for the kit's minimum macOS that holds the strings the checks look for
# (ZKMINER_SP1_METAL, the circuit's URL base) and answers `--export-guest <unknown>` as the real
# worker does (main.rs: "unknown guest", exit 2); it proves nothing, and the cases that need a real
# worker say so. The kit's CLI is a second stand-in when the kit's own CLI is used as-is.
#
# Cases (numbered in the output):
#  1. KIT_SP1=1 assembles a kit (assemble-macos.sh runs check-macos-release.sh on it) with both SP1
#     binaries, tools/sp1-groth16.{sh,sha256}, BUILDINFO sp1=yes and the SP1 fields, and the README's
#     SP1 blocks only, no marker left; check-macos-kit.py passes it.
#  2. KIT_SP1=0 assembles the RISC Zero kit: no SP1 file, BUILDINFO sp1=no, the README's no-SP1
#     blocks only; both checkers pass it.
#  3. assemble-macos.sh refuses: a worker without the kill switch; a worker and a server stamped
#     from two trees; a dirty stamp (and packages it with SP1_ALLOW_DIRTY=1, sp1_rev_dirty=yes); a
#     server whose --version is not Cargo.lock's sp1-sdk; SP1_DIR at another commit; a circuit
#     version without pins; pins whose groth16_vk.bin is not the verifier's; a README whose blocks
#     do not nest.
#     KS1F: 3i-3n, the risc0 M2 NTT fix (macos-validated.sh RISC0_M2_NTT_FIX): a pin without it
#     in its history is refused (the fix's parent; the known pre-fix pin 81ee699e3), and so is one
#     whose history cannot be read in cargo's git database (fail closed); RISC0_SRC=local asks the
#     RISC0_DIR checkout instead: refused at the fix's parent and without a checkout, packaged at
#     the pin with BUILDINFO risc0_m2_ntt_fix=<fix> ok (case 1 checks that line too).
#  4. check-macos-release.sh and check-macos-kit.py reject broken copies of the SP1 kit: no server;
#     sp1=no beside SP1 files; sp1_metal_default=on or off (not m5max-36gb, KS1B); a README with a
#     marker left, or the no-SP1
#     text; a worker without the kill switch (check-macos-kit.py); BUILDINFO sp1_rev not the
#     server's commit, a circuit file in the kit, a pins file with a line that is no pin
#     (check-macos-release.sh). KS1F: 4j-4k, check-macos-kit.py rejects BUILDINFO risc0_rev the
#     known pre-fix pin and a kit without the risc0_m2_ntt_fix line.
#  5. install.sh (scratch HOME and prefix, --no-aot, a quarantined kit as a browser leaves it):
#     installs the SP1 worker and server into provers/ and ~/.sp1/bin with the quarantine cleared;
#     on a 16 GiB Mac (sysctl shim) it skips SP1 and removes an earlier install's, --force installs
#     it; --no-sp1 removes it; --with-sp1-groth16 installs a small stand-in circuit through
#     tools/sp1-groth16.sh (file:// URL, pins edited to match) and refuses one that does not match
#     the pins; --with-sp1-groth16 on the RISC Zero kit is refused before anything is installed;
#     --uninstall removes the SP1 files and leaves the circuit.
#     KS1D: 5a-5i, install.sh's last lines say what the installed miner will do (`zkminer
#     sp1-metal status`, the kit's own zkminer): the default (simulated off on any Mac with
#     ZKMINER_SP1_METAL_CHIP_NAME, and this Mac's own), [prover] sp1_metal = false / true,
#     ZKMINER_SP1_METAL=0 over a config true, =1, a typo; with a zkminer that cannot answer (a
#     stand-in, as an old CLI) the rule is read in shell (5a's chip and RAM table, and the config
#     and environment). 5j: install-manifest lists what was installed; --uninstall removes the
#     manifest's files (also one a later kit added) and every known name without a manifest (an
#     older kit's install), never a listed config or a path outside the install; the RISC Zero
#     kit's --uninstall removes an SP1 install too. 5k: install.sh and --uninstall refuse while a
#     zkminer-prove-* runs from the install's provers/ (by path: one of that name elsewhere does
#     not count), and --force goes on. KS1E: when lsof fails, names nothing or is missing (a
#     stub, through a test copy of the kit whose install.sh names it; KS1F: the shipped install.sh
#     ignores ZKMINER_INSTALL_LSOF), a running candidate is refused as "<pid> path unknown"
#     (--force goes on); one that exits before the re-check is ignored. 5i: a config that does not
#     parse gives no ON/OFF line: zkminer will not start until it is fixed, the TOML error, and the
#     default once fixed (zkminer's own, with a simulated M5 Pro too) and ZKMINER_SP1_METAL named.
#  6. macos-smoke.sh --sp1 --no-proof on the installed copies: the SP1 launch checks pass (the real
#     server's --version/--capabilities; the worker's --export-guest answer); a quarantined
#     ~/.sp1/bin server is exit 8, also without --sp1 once SP1 is installed. (Runs the RISC Zero
#     worker's --metal-arch and the Metal device probe, so it needs a Mac with a GPU; run it under
#     gpu-run --light.)
#     KIT_SP1_TEST_SKIP_GPU=1 (CI, ZS7: a runner may have no Apple GPU) leaves out 6a, the one
#     case that probes the device; 6b-6e need none. 6e (ZS11): --sp1 with a proof is refused (exit
#     10) while a process named zkminer of this user runs. 6f-6g (KS1B, kit K2): with stand-ins,
#     an SP1 worker that refuses for memory ("not enough memory available for the SP1 Metal server
#     now") makes the smoke wait (bounded, SMOKE_SP1_MEMORY_WAIT_SECS) and retry once: it passes
#     when the retry proves, and fails (exit 1) after one retry when it refuses again. 6h (KS1C):
#     the reported SP1 wall leaves out that wait, which has its own "SP1 memory wait" line. 6i
#     (KS1E): the smoke names the SP1 setting (2^28/2^27) each proof used, from the worker's
#     server-start lines (stand-in lines as the real worker writes them); KS1F: "for the 1 proof
#     (1 server start: ...)" after a single proof, "for all N proofs" otherwise.
# KEEP_KITS=<dir> copies the two kits of cases 1 and 2 there (for test-check-macos-kit.sh).
# SP1_TEST_TREE=<dir>: the hemilabs/sp1 tree whose crates/verifier/vk-artifacts/groth16_vk.bin the
# stand-in SP1 tree takes (default <repo>/../deps/sp1-metal; CI: the job's checkout).
# Needs about 1.5 GB in TMPDIR (point TMPDIR at persistent scratch) and a few minutes.
set -euo pipefail
ci=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$ci/../.." && pwd)
kit_in=${1:?usage: $0 <kit tarball> <sp1-gpu-server> [<zkminer-prove-sp1>]}
server_in=${2:?usage: $0 <kit tarball> <sp1-gpu-server> [<zkminer-prove-sp1>]}
worker_in=${3:-}

T=$(mktemp -d "${TMPDIR:-/tmp}/zkminer-test-kit-sp1.XXXXXX")
# Canonical: macOS's TMPDIR ends in "/", and install.sh normalizes --prefix (cd/pwd), so the paths
# this test expects must not carry "//".
T=$(cd "$T" && pwd -P)
trap 'rm -rf "$T"' EXIT
pass=0 fails=0
ok() { echo "PASS $*"; pass=$((pass + 1)); }
no() { echo "FAIL $*"; fails=$((fails + 1)); }
info() { sed -n "s/^$2=//p" "$1"; }

# --- inputs ---------------------------------------------------------------------------------
mkdir -p "$T/in"
tar -xzf "$kit_in" -C "$T/in"
kin=$(echo "$T"/in/zkminer-*-macos-arm64)
min=$(info "$kin/BUILDINFO" binaries_minos)
echo "kit $(basename "$kin"): binaries minos $min"
caps=$("$server_in" --capabilities)
commit=$(sed -n 's/^commit=//p' <<<"$caps")
[[ "$commit" =~ ^[0-9a-f]{40}$ ]] || { echo "$server_in --capabilities names no commit: $caps" >&2; exit 2; }
echo "server $server_in: $("$server_in" --version), commit $commit"
standin() { # <out> [<kill switch string>]
  local ks=${2-ZKMINER_SP1_METAL}
  cat > "$T/standin.c" <<EOF
#include <stdio.h>
#include <string.h>
static const char *marks[] = {"$ks", "https://sp1-circuits.s3-us-east-2.amazonaws.com", "zkminer --help"};
int main(int argc, char **argv) {
  if (argc >= 2 && strcmp(argv[1], "--export-guest") == 0) {
    fprintf(stderr, "unknown guest \"%s\" (known: the benchmark programs)\n", argc > 2 ? argv[2] : "");
    return 2;
  }
  if (argc >= 2 && strcmp(argv[1], "--help") == 0) { printf("%s\n", marks[2]); return 0; }
  fprintf(stderr, "stand-in (%s, %s): not a prover\n", marks[0], marks[1]);
  return 1;
}
EOF
  cc -O1 -arch arm64 -mmacosx-version-min="$min" -o "$1" "$T/standin.c"
}
if [ -n "$worker_in" ]; then
  echo "SP1 worker: $worker_in (real)"
  cp "$worker_in" "$T/worker"
else
  echo "SP1 worker: a stand-in (cc, minos $min); no case here needs it to prove"
  standin "$T/worker"
fi
standin "$T/worker-noswitch" NO_SWITCH_HERE_____
# The kit's CLI is the kit's own (its RISC Zero worker too).
fake_repo() { # <dir>: what assemble-macos.sh reads, the binaries in place, a stand-in SP1 tree
  local r=$1 f
  mkdir -p "$r"
  for f in Cargo.toml Cargo.lock LICENSE scripts/ci scripts/mac packaging/macos crates/zkminer-prove-risc0/src/groth16_component.rs; do
    mkdir -p "$r/$(dirname "$f")"
    cp -R "$repo/$f" "$r/$f"
  done
  mkdir -p "$r/target/release" "$r/target/sp1/release" "$r/target/sp1-server/release"
  cp "$kin/provers/zkminer-prove-risc0-metal" "$r/target/release/"
  # The Keccak STARK CPU unit: the kit's own, or (a kit from before it shipped one) its CLI as a
  # stand-in, a program of the same build.
  if [ -f "$kin/provers/zkminer-prove-risc0-cpu" ]; then cp "$kin/provers/zkminer-prove-risc0-cpu" "$r/target/release/"
  else cp "$kin/zkminer" "$r/target/release/zkminer-prove-risc0-cpu"; fi
  cp "$kin/zkminer" "$r/target/release/zkminer"
  cp "$T/worker" "$r/target/sp1/release/zkminer-prove-sp1"
  cp "$server_in" "$r/target/sp1-server/release/sp1-gpu-server"
  echo "$commit" > "$r/target/sp1/release/zkminer-prove-sp1.sp1-commit"
  echo "$commit" > "$r/target/sp1-server/release/sp1-gpu-server.sp1-commit"
  # The SP1 tree, as assemble-macos.sh reads it: no git checkout (so no HEAD check), the circuit
  # version and the verifier's key.
  mkdir -p "$r/sp1/crates/verifier/vk-artifacts"
  echo v6.1.0 > "$r/sp1/SP1_CIRCUIT_VERSION"
  cp "${SP1_TEST_TREE:-$repo/../deps/sp1-metal}/crates/verifier/vk-artifacts/groth16_vk.bin" "$r/sp1/crates/verifier/vk-artifacts/" 2>/dev/null \
    || python3 -I - "$r" <<'PY'
import sys
sys.exit('need hemilabs/sp1 at SP1_TEST_TREE (default <repo>/../deps/sp1-metal) for crates/verifier/vk-artifacts/groth16_vk.bin')
PY
}
assemble() { # <repo> <out> [VAR=value ...]
  local r=$1 o=$2; shift 2
  env -u MACOSX_DEPLOYMENT_TARGET -u RUSTFLAGS -u SP1_ALLOW_DIRTY ENV_SH=/nonexistent ASSEMBLE_SKIP_BUILD=1 AOT_ARCHES=none \
    ZKMINER_MACOS_MIN="$min" SP1_DIR="$r/sp1" "$@" "$r/scripts/ci/assemble-macos.sh" "$o"
}
expect_refusal() { # <case> <pattern> <repo> [VAR=value ...]
  local c=$1 pat=$2 r=$3; shift 3
  if assemble "$r" "$T/out-refused" "$@" > "$T/refused.log" 2>&1; then no "$c: assembled"
  elif grep -qE "$pat" "$T/refused.log"; then ok "$c: refused ($(grep -m1 -E "$pat" "$T/refused.log" | sed 's/^::error:://' | cut -c1-140))"
  else no "$c: refused, but not for '$pat':"; tail -5 "$T/refused.log" | sed 's/^/    /'; fi
}
unpack() { # <tarball> <dir>: prints the kit dir
  rm -rf "$2"; mkdir -p "$2"; tar -xzf "$1" -C "$2"; echo "$2"/zkminer-*-macos-arm64
}
resum() { (cd "$1" && find . -type f ! -name SHA256SUMS | sed 's|^\./||' | LC_ALL=C sort |
  while IFS= read -r f; do shasum -a 256 "$f"; done > SHA256SUMS); }
repack() { # <kit dir> <out tarball>
  (cd "$(dirname "$1")" && COPYFILE_DISABLE=1 tar --no-xattrs -czf "$2" "$(basename "$1")")
}

# risc0 (KS1F): the pin, the fix it must contain (macos-validated.sh), and cargo's git database
# that holds their history (assemble-macos.sh reads the same one; the build fetched it).
r0_pin=$(sed -n 's/^risc0-zkvm = { git = "https:\/\/github.com\/hemilabs\/risc0", rev = "\([0-9a-f]*\)" }.*/\1/p' "$repo/Cargo.toml")
r0_fix=$(sed -n "s/^RISC0_M2_NTT_FIX='\([0-9a-f]*\)'$/\1/p" "$ci/macos-validated.sh")
r0_bad=$(sed -n "s/^RISC0_KNOWN_BAD_REVS='\([0-9a-f]*\).*/\1/p" "$ci/macos-validated.sh")
r0_db=
for d in "${CARGO_HOME:-$HOME/.cargo}"/git/db/risc0-*; do
  if [ -d "$d" ] && git -C "$d" cat-file -e "$r0_pin^{commit}" 2>/dev/null; then r0_db=$d; break; fi
done
echo "risc0: pin $r0_pin, M2 NTT fix $r0_fix, cargo's database ${r0_db:-(none: CARGO_HOME?)}"

# --- 1. KIT_SP1=1 -----------------------------------------------------------------------------
fake_repo "$T/r"
sp1_kit=
if assemble "$T/r" "$T/out-sp1" KIT_SP1=1 > "$T/sp1.log" 2>&1; then
  sp1_kit=$(ls "$T"/out-sp1/zkminer-*-macos-arm64.tar.gz)
  ok "1: KIT_SP1=1 assembles a kit, check-macos-release.sh passes it ($(grep -c '^  ' "$T/sp1.log") check lines)"
  k=$(unpack "$sp1_kit" "$T/u-sp1")
  for f in provers/zkminer-prove-sp1 provers/sp1-gpu-server-metal tools/sp1-groth16.sh tools/sp1-groth16.sha256; do
    [ -f "$k/$f" ] || no "1: no $f in the kit"
  done
  [ -x "$k/provers/sp1-gpu-server-metal" ] && cmp -s "$k/provers/sp1-gpu-server-metal" "$server_in" \
    && ok "1: provers/sp1-gpu-server-metal is the server, executable" || no "1: provers/sp1-gpu-server-metal"
  cmp -s "$k/tools/sp1-groth16.sha256" "$repo/scripts/mac/sp1-groth16-v6.1.0.sha256" && ok "1: tools/sp1-groth16.sha256 = the v6.1.0 pins" || no "1: the pins"
  b=$k/BUILDINFO
  [ "$(info "$b" sp1)" = yes ] && [ "$(info "$b" sp1_rev)" = "$commit" ] && [ "$(info "$b" sp1_rev_dirty)" = no ] \
    && [ "$(info "$b" sp1_sdk_version)" = "$("$server_in" --version)" ] && [ "$(info "$b" sp1_metal_default)" = m5max-36gb ] \
    && [ "$(info "$b" sp1_circuit_version)" = v6.1.0 ] \
    && [ "$(info "$b" sp1_groth16_url)" = https://sp1-circuits.s3-us-east-2.amazonaws.com/v6.1.0-groth16.tar.gz ] \
    && ok "1: BUILDINFO sp1=yes, sp1_rev, sdk version, default m5max-36gb, circuit and URL" || { no "1: BUILDINFO:"; grep '^sp1' "$b" | sed 's/^/    /'; }
  [ "$(info "$b" risc0_rev)" = "$r0_pin" ] && [ "$(info "$b" risc0_m2_ntt_fix)" = "$r0_fix ok" ] \
    && ok "1: BUILDINFO risc0_rev = the pin ${r0_pin:0:9}, risc0_m2_ntt_fix=${r0_fix:0:9}... ok (KS1F)" || { no "1: BUILDINFO risc0:"; grep '^risc0' "$b" | sed 's/^/    /'; }
  if grep -q 'SP1 on Metal is on by default on M5 Max Macs with 36 GB or more' "$k/README.md" && ! grep -q 'SP1 and OpenVM jobs are not proven' "$k/README.md" \
     && ! grep -q '<!-- /\{0,1\}kit:' "$k/README.md" && grep -q 'About 0.35 GB for the kit' "$k/README.md"; then
    ok "1: the README has the SP1 blocks only, no marker"
  else no "1: the README is not the SP1 variant"; fi
  python3 -I "$ci/check-macos-kit.py" "$sp1_kit" > "$T/kit1.log" 2>&1 && ok "1: check-macos-kit.py passes it ($(grep -c 'arm64, minos' "$T/kit1.log") Mach-O programs)" \
    || { no "1: check-macos-kit.py:"; grep FAIL "$T/kit1.log" | sed 's/^/    /'; }
else
  no "1: KIT_SP1=1 failed:"; tail -15 "$T/sp1.log" | sed 's/^/    /'
fi

# --- 2. KIT_SP1=0 -----------------------------------------------------------------------------
if assemble "$T/r" "$T/out-r0" KIT_SP1=0 > "$T/r0.log" 2>&1; then
  r0_kit=$(ls "$T"/out-r0/zkminer-*-macos-arm64.tar.gz)
  k0=$(unpack "$r0_kit" "$T/u-r0")
  ok "2: KIT_SP1=0 assembles the RISC Zero kit"
  [ -z "$(cd "$k0" && ls provers/zkminer-prove-sp1 provers/sp1-gpu-server-metal tools/sp1-groth16.sh tools/sp1-groth16.sha256 2>/dev/null)" ] \
    && [ "$(info "$k0/BUILDINFO" sp1)" = no ] && ok "2: no SP1 file, BUILDINFO sp1=no" || no "2: SP1 files or sp1 != no"
  if grep -q 'SP1 and OpenVM jobs are not proven on a Mac' "$k0/README.md" && ! grep -q 'SP1 on Metal is on by default' "$k0/README.md" \
     && ! grep -q '<!-- /\{0,1\}kit:' "$k0/README.md" && ! grep -qi 'sp1' <(grep -v 'SP1 and OpenVM' "$k0/README.md"); then
    ok "2: the README is the RISC Zero one (no other SP1 line, no marker)"
  else no "2: the README of the RISC Zero kit mentions SP1 or keeps a marker"; fi
  python3 -I "$ci/check-macos-kit.py" "$r0_kit" > "$T/kit2.log" 2>&1 && ok "2: check-macos-kit.py passes it" \
    || { no "2: check-macos-kit.py:"; grep FAIL "$T/kit2.log" | sed 's/^/    /'; }
else
  no "2: KIT_SP1=0 failed:"; tail -15 "$T/r0.log" | sed 's/^/    /'
fi

# --- 3. assemble-macos.sh refuses -------------------------------------------------------------
fake_repo "$T/r3"
cp "$T/worker-noswitch" "$T/r3/target/sp1/release/zkminer-prove-sp1"
expect_refusal "3a: a worker without the kill switch" 'no SP1-on-Metal kill switch' "$T/r3" KIT_SP1=1
cp "$T/worker" "$T/r3/target/sp1/release/zkminer-prove-sp1"
echo 0000000000000000000000000000000000000000 > "$T/r3/target/sp1/release/zkminer-prove-sp1.sp1-commit"
expect_refusal "3b: worker and server stamped from two trees" 'not one tree' "$T/r3" KIT_SP1=1
for f in "$T/r3/target/sp1/release/zkminer-prove-sp1" "$T/r3/target/sp1-server/release/sp1-gpu-server"; do
  echo "$commit+dirty.0123456789ab" > "$f.sp1-commit"
done
expect_refusal "3c: a dirty SP1 build" 'uncommitted SP1 changes' "$T/r3" KIT_SP1=1
if assemble "$T/r3" "$T/out-dirty" KIT_SP1=1 SP1_ALLOW_DIRTY=1 > "$T/dirty.log" 2>&1; then
  kd=$(unpack "$(ls "$T"/out-dirty/*.tar.gz)" "$T/u-dirty")
  [ "$(info "$kd/BUILDINFO" sp1_rev_dirty)" = yes ] && [ "$(info "$kd/BUILDINFO" sp1_tree)" = "$commit+dirty.0123456789ab" ] \
    && ok "3c: SP1_ALLOW_DIRTY=1 packages it, sp1_rev_dirty=yes" || no "3c: SP1_ALLOW_DIRTY=1: BUILDINFO"
else no "3c: SP1_ALLOW_DIRTY=1 refused:"; tail -3 "$T/dirty.log"; fi
for f in "$T/r3/target/sp1/release/zkminer-prove-sp1" "$T/r3/target/sp1-server/release/sp1-gpu-server"; do echo "$commit" > "$f.sp1-commit"; done
sed -i.bak '/^name = "sp1-sdk"$/{n;s/^version = .*/version = "9.9.9"/;}' "$T/r3/Cargo.lock"; rm -f "$T/r3/Cargo.lock.bak"
expect_refusal "3d: a server the SDK would refuse" "Cargo.lock's sp1-sdk is '9.9.9'" "$T/r3" KIT_SP1=1
cp "$repo/Cargo.lock" "$T/r3/Cargo.lock"
(cd "$T/r3/sp1" && git init -q && git add -A && git -c user.name=t -c user.email=t@t commit -qm t)
expect_refusal "3e: SP1_DIR at another commit than the binaries" 'the SP1 binaries were built at' "$T/r3" KIT_SP1=1
rm -rf "$T/r3/sp1/.git"
echo v9.9.9 > "$T/r3/sp1/SP1_CIRCUIT_VERSION"
expect_refusal "3f: a circuit version without pins" 'sp1-groth16-v9.9.9.sha256' "$T/r3" KIT_SP1=1
echo v6.1.0 > "$T/r3/sp1/SP1_CIRCUIT_VERSION"
printf 'x' >> "$T/r3/sp1/crates/verifier/vk-artifacts/groth16_vk.bin"
expect_refusal "3g: pins whose groth16_vk.bin is not the verifier's" 'does not pin the Groth16 verifying key' "$T/r3" KIT_SP1=1
cp "$T/r/sp1/crates/verifier/vk-artifacts/groth16_vk.bin" "$T/r3/sp1/crates/verifier/vk-artifacts/"
printf '<!-- kit:sp1 -->\nunclosed\n' >> "$T/r3/packaging/macos/README.md"
expect_refusal "3h: README blocks that do not nest" 'blocks do not nest' "$T/r3" KIT_SP1=0
cp "$repo/packaging/macos/README.md" "$T/r3/packaging/macos/README.md"
# 3i-3m (KS1F): the risc0 M2 NTT fix. A pin without it in its history is refused (the fix's own
# parent, and the known pre-fix pin when cargo's database has it), so is one whose history cannot be
# read (fail closed); RISC0_SRC=local asks the RISC0_DIR checkout instead (a bare clone of cargo's
# database here), refused at the fix's parent and packaged at the pin.
repin() { # <rev>: Cargo.toml and Cargo.lock of r3 pin hemilabs/risc0 at <rev>
  cp "$repo/Cargo.toml" "$repo/Cargo.lock" "$T/r3/"
  sed -i.bak "s/$r0_pin/$1/g" "$T/r3/Cargo.toml" "$T/r3/Cargo.lock"; rm -f "$T/r3"/Cargo.*.bak
}
if [ -n "$r0_db" ] && git -C "$r0_db" cat-file -e "$r0_fix^{commit}" 2>/dev/null; then
  r0_parent=$(git -C "$r0_db" rev-parse "$r0_fix^")
  repin "$r0_parent"
  expect_refusal "3i: risc0 pinned at the fix's parent" "risc0 $r0_parent .* does not contain hemilabs/risc0 $r0_fix" "$T/r3" KIT_SP1=0
  if git -C "$r0_db" cat-file -e "$r0_bad^{commit}" 2>/dev/null; then
    repin "$r0_bad"
    expect_refusal "3j: risc0 pinned at the known pre-fix rev ${r0_bad:0:9}" "risc0 $r0_bad .* does not contain hemilabs/risc0 $r0_fix" "$T/r3" KIT_SP1=1
  else
    no "3j: cargo's database $r0_db has no ${r0_bad:0:9}"
  fi
  repin 0123456789abcdef0123456789abcdef01234567
  expect_refusal "3k: a risc0 commit whose history cannot be read" 'cannot read the history of risc0 0123456789abcdef' "$T/r3" KIT_SP1=0
  cp "$repo/Cargo.toml" "$repo/Cargo.lock" "$T/r3/"
  git clone -q --bare --shared "$r0_db" "$T/risc0-bare"
  git -C "$T/risc0-bare" update-ref --no-deref HEAD "$r0_parent"
  expect_refusal "3l: RISC0_SRC=local at the fix's parent" "risc0 $r0_parent \(RISC0_SRC=local, $T/risc0-bare\) does not contain" "$T/r3" KIT_SP1=0 RISC0_SRC=local RISC0_DIR="$T/risc0-bare"
  git -C "$T/risc0-bare" update-ref --no-deref HEAD "$r0_pin"
  if assemble "$T/r3" "$T/out-r0local" KIT_SP1=0 RISC0_SRC=local RISC0_DIR="$T/risc0-bare" > "$T/r0local.log" 2>&1; then
    kl=$(unpack "$(ls "$T"/out-r0local/*.tar.gz)" "$T/u-r0local")
    [ "$(info "$kl/BUILDINFO" risc0_rev)" = "$r0_pin" ] && [ "$(info "$kl/BUILDINFO" risc0_m2_ntt_fix)" = "$r0_fix ok" ] \
      && ok "3m: RISC0_SRC=local at the pin packages it, risc0_m2_ntt_fix ok" || { no "3m: BUILDINFO:"; grep '^risc0' "$kl/BUILDINFO" | sed 's/^/    /'; }
  else no "3m: RISC0_SRC=local at the pin refused:"; tail -3 "$T/r0local.log" | sed 's/^/    /'; fi
  expect_refusal "3n: RISC0_SRC=local without a checkout" 'cannot read the history of risc0 \(no commit\)' "$T/r3" KIT_SP1=0 RISC0_SRC=local RISC0_DIR="$T/no-such-risc0"
else
  no "3i-3n: no cargo git database with risc0 $r0_pin and $r0_fix (set CARGO_HOME to the build's)"
fi

# --- 4. the checkers on broken copies ---------------------------------------------------------
broken() { # <case> <kit dir>: repack as $T/b-<case>/<name>.tar.gz, print the tarball
  local out=$T/b-$1; mkdir -p "$out"
  resum "$2"; repack "$2" "$out/$(basename "$2").tar.gz"; echo "$out/$(basename "$2").tar.gz"
}
expect_reject() { # <case> <pattern> <checker: release|kit> <tarball>
  local c=$1 pat=$2 how=$3 t=$4
  if [ "$how" = release ]; then "$ci/check-macos-release.sh" "$t" > "$T/chk.log" 2>&1 && r=0 || r=$?
  else python3 -I "$ci/check-macos-kit.py" "$t" > "$T/chk.log" 2>&1 && r=0 || r=$?; fi
  if [ $r = 0 ]; then no "$c ($how): accepted"
  elif grep -qE "$pat" "$T/chk.log"; then ok "$c ($how): rejected ($(grep -m1 -E "$pat" "$T/chk.log" | cut -c1-140))"
  else no "$c ($how): rejected, but not for '$pat':"; grep FAIL "$T/chk.log" | head -3 | sed 's/^/    /'; fi
}
if [ -n "$sp1_kit" ]; then
  v=$(unpack "$sp1_kit" "$T/v-noserver"); rm "$v/provers/sp1-gpu-server-metal"; t=$(broken noserver "$v")
  expect_reject "4a: no server" 'has no provers/sp1-gpu-server-metal' release "$t"
  expect_reject "4a: no server" 'no provers/sp1-gpu-server-metal' kit "$t"
  v=$(unpack "$sp1_kit" "$T/v-sp1no"); sed -i.bak 's/^sp1=yes$/sp1=no/' "$v/BUILDINFO"; rm "$v/BUILDINFO.bak"; t=$(broken sp1no "$v")
  expect_reject "4b: sp1=no beside SP1 files" 'sp1=no, but the kit has' release "$t"
  expect_reject "4b: sp1=no beside SP1 files" 'sp1=no, but the kit has' kit "$t"
  for d in on off; do
    v=$(unpack "$sp1_kit" "$T/v-$d"); sed -i.bak "s/^sp1_metal_default=m5max-36gb\$/sp1_metal_default=$d/" "$v/BUILDINFO"; rm "$v/BUILDINFO.bak"; t=$(broken "$d" "$v")
    expect_reject "4c: sp1_metal_default=$d" 'only on M5 Max Macs with 36 GB or more' release "$t"
    expect_reject "4c: sp1_metal_default=$d" 'only on M5 Max Macs with 36 GB or more' kit "$t"
  done
  v=$(unpack "$sp1_kit" "$T/v-marker"); printf '<!-- kit:sp1 -->\n' >> "$v/README.md"; t=$(broken marker "$v")
  expect_reject "4d: a README with a marker left" 'keeps a <!-- kit: --> marker' kit "$t"
  v=$(unpack "$sp1_kit" "$T/v-nosp1text"); printf '\nSP1 and OpenVM jobs are not proven on a Mac.\n' >> "$v/README.md"; t=$(broken nosp1text "$v")
  expect_reject "4e: an SP1 kit's README with the no-SP1 text" 'README.md does not say "SP1 on Metal is on by default on M5 Max Macs with 36 GB or more" or still says' kit "$t"
  v=$(unpack "$sp1_kit" "$T/v-noswitch"); cp "$T/worker-noswitch" "$v/provers/zkminer-prove-sp1"; t=$(broken noswitch "$v")
  expect_reject "4f: a worker without the kill switch" 'no SP1-on-Metal kill switch' kit "$t"
  expect_reject "4f: a worker without the kill switch" 'no SP1-on-Metal kill switch' release "$t"
  v=$(unpack "$sp1_kit" "$T/v-rev"); sed -i.bak 's/^sp1_rev=.*/sp1_rev=0000000000000000000000000000000000000000/' "$v/BUILDINFO"; rm "$v/BUILDINFO.bak"; t=$(broken rev "$v")
  expect_reject "4g: BUILDINFO sp1_rev is not the server's commit" "BUILDINFO sp1_rev '0000" release "$t"
  v=$(unpack "$sp1_kit" "$T/v-circuit"); head -c 1000 /dev/zero > "$v/tools/groth16_pk.bin"; t=$(broken circuit "$v")
  expect_reject "4h: a circuit file in the kit" 'holds SP1 Groth16 circuit files' release "$t"
  v=$(unpack "$sp1_kit" "$T/v-pins"); echo 'not a pin' >> "$v/tools/sp1-groth16.sha256"; t=$(broken pins "$v")
  expect_reject "4i: a pins file with a line that is no pin" 'has a line that is no pin' release "$t"
  v=$(unpack "$sp1_kit" "$T/v-r0bad"); sed -i.bak "s/^risc0_rev=.*/risc0_rev=$r0_bad/" "$v/BUILDINFO"; rm "$v/BUILDINFO.bak"; t=$(broken r0bad "$v")
  expect_reject "4j: BUILDINFO risc0_rev the known pre-fix pin (KS1F)" "risc0_rev=$r0_bad is known to lack the risc0 M2 NTT fix" kit "$t"
  v=$(unpack "$sp1_kit" "$T/v-r0noline"); sed -i.bak '/^risc0_m2_ntt_fix=/d' "$v/BUILDINFO"; rm "$v/BUILDINFO.bak"; t=$(broken r0noline "$v")
  expect_reject "4k: no risc0_m2_ntt_fix line (KS1F)" 'risc0_m2_ntt_fix=\(none\)' kit "$t"
else
  no "4: no SP1 kit from case 1"
fi

# --- 5. install.sh ----------------------------------------------------------------------------
# A browser-downloaded kit: every file quarantined (tar copies the tarball's mark onto them).
H=$T/home; P=$T/prefix; mkdir -p "$H" "$T/bin"
cat > "$T/bin/sysctl" <<EOF
#!/bin/bash
if [ "\$1 \$2" = "-n hw.memsize" ] && [ -n "\${FAKE_MEMSIZE:-}" ]; then echo "\$FAKE_MEMSIZE"
elif [ "\$1 \$2" = "-n machdep.cpu.brand_string" ] && [ -n "\${FAKE_BRAND:-}" ]; then echo "\$FAKE_BRAND"
else exec /usr/sbin/sysctl "\$@"; fi
EOF
chmod +x "$T/bin/sysctl"
# install.sh installs SP1 only on a Mac with 24 GiB or more: the cases run as a 36 GiB Mac unless
# they set FAKE_MEMSIZE themselves (the 14 GiB macOS CI runner would skip SP1 everywhere).
inst() { HOME="$H" PATH="$T/bin:$PATH" FAKE_MEMSIZE="${FAKE_MEMSIZE:-$((36 << 30))}" env -u ZKMINER_SP1_METAL -u ZKMINER_SP1_METAL_CHIP_NAME -u ZKMINER_SP1_METAL_HOST_RAM_BYTES "$@"; }
if [ -n "$sp1_kit" ]; then
  k5=$(unpack "$sp1_kit" "$T/k5")
  find "$k5" -type f -exec xattr -w com.apple.quarantine '0083;00000000;Safari;' {} +
  if inst env FAKE_BRAND="Apple M5 Max" FAKE_MEMSIZE=$((36 << 30)) "$k5/install.sh" --no-aot --prefix "$P" > "$T/i1.log" 2>&1; then
    okq=1
    for f in "$P/provers/zkminer-prove-sp1" "$P/provers/sp1-gpu-server-metal" "$H/.sp1/bin/sp1-gpu-server-metal"; do
      [ -x "$f" ] || okq=0
      ! xattr -p com.apple.quarantine "$f" > /dev/null 2>&1 || okq=0
    done
    cmp -s "$H/.sp1/bin/sp1-gpu-server-metal" "$server_in" || okq=0
    # The last lines are what the installed zkminer itself resolves on this Mac (KS1D, U1).
    here=$(inst "$P/zkminer" sp1-metal status 2>/dev/null || true)
    hstate=$(sed -n 's/^state=//p' <<<"$here"); hup=$(tr a-z A-Z <<<"$hstate")
    [ $okq = 1 ] && [ "$(sed -n 's/^source=//p' <<<"$here")" = default ] \
      && grep -q "SP1 on Metal is installed and $hup by default on this Mac: " "$T/i1.log" \
      && grep -qF "zkminer sp1-metal status: $(sed -n 's/^reason=//p' <<<"$here")" "$T/i1.log" \
      && grep -q "ZKMINER_SP1_METAL=$([ "$hstate" = on ] && echo 0 || echo 1)" "$T/i1.log" \
      && grep -q 'SP1 on Metal is on by default on M5 Max Macs with 36 GB or more' "$T/i1.log" \
      && ok "5a: install.sh installs the SP1 worker and server (provers/, ~/.sp1/bin), quarantine cleared, says what zkminer resolves here ($hup by default)" \
      || { no "5a: install.sh's SP1 files or last lines ($here)"; tail -8 "$T/i1.log" | sed 's/^/    /'; }
  else no "5a: install.sh failed:"; tail -8 "$T/i1.log" | sed 's/^/    /'; fi
  # A kit whose zkminer cannot answer `sp1-metal status` (a stand-in that refuses the subcommand,
  # as a CLI from before KS1D does): install.sh reads the rule itself. KS1B: on only for an M5 Max
  # (not an Ultra) with 36 GiB or more (sysctl shim: FAKE_BRAND, FAKE_MEMSIZE).
  kf=$(unpack "$sp1_kit" "$T/kf")
  printf '#!/bin/bash\necho "error: unrecognized subcommand %s" >&2\nexit 2\n' "'\$1'" > "$kf/zkminer"; resum "$kf"
  PF=$T/prefix-f
  for c in "Apple M5 Max:36:ON" "Apple M5 Max:32:OFF" "Apple M5 Pro:64:OFF" "Apple M5:36:OFF" "Apple M5 Max Ultra:128:OFF" "Apple M4 Max:128:OFF" "Apple M1 Ultra:128:OFF"; do
    brand=${c%%:*} rest=${c#*:}; gib=${rest%:*} want=${rest#*:}
    if inst env FAKE_BRAND="$brand" FAKE_MEMSIZE=$((gib << 30)) "$kf/install.sh" --no-aot --prefix "$PF" > "$T/i1b.log" 2>&1 \
       && grep -q "SP1 on Metal is installed and $want by default on this Mac ($brand, $gib GiB)" "$T/i1b.log" \
       && grep -q 'the installed zkminer could not say: error: unrecognized subcommand' "$T/i1b.log" \
       && grep -q "ZKMINER_SP1_METAL=$([ "$want" = ON ] && echo 0 || echo 1)" "$T/i1b.log"; then
      ok "5a: $brand with $gib GiB, zkminer cannot answer: install.sh reads the rule, $want by default, and says how to change it"
    else no "5a: $brand with $gib GiB (rule):"; tail -8 "$T/i1b.log" | sed 's/^/    /'; fi
  done
  # KS1D (U1): the user's setting decides, then the environment, as the miner reads them. The real
  # zkminer of the kit answers; ZKMINER_SP1_METAL_CHIP_NAME simulates an off default on any Mac.
  last() { # <case> <log> <pattern>...: every pattern is in the log (fixed strings)
    local c=$1 log=$2 pat; shift 2
    for pat in "$@"; do grep -qF -- "$pat" "$log" || { no "$c: no '$pat':"; tail -8 "$log" | sed 's/^/    /'; return; }; done
    ok "$c"
  }
  mkdir -p "$H/.zkminer"
  cfg() { printf '# my config\n[chain]\nrpc_url = "http://127.0.0.1:9"\n\n[prover]\nsp1_metal = %s   # mine\n' "$1" > "$H/.zkminer/config.toml"; }
  hdef=$hstate  # this Mac's default (5a)
  cfg false
  inst "$k5/install.sh" --no-aot --prefix "$P" > "$T/u1a.log" 2>&1 || true
  last "5i: [prover] sp1_metal = false: OFF, the setting named, the default here ($hdef) given" "$T/u1a.log" \
    "SP1 on Metal is installed and OFF on this Mac: RISC Zero jobs only. Your setting decides:" \
    "[prover] sp1_metal = false in ~/.zkminer/config.toml (without it, it would be $hdef by default on this Mac)." \
    "zkminer sp1-metal status: SP1 on Metal is off (prover.sp1_metal in the config)" "set ZKMINER_SP1_METAL=1 for zkminer"
  cfg true
  inst env ZKMINER_SP1_METAL_CHIP_NAME="Apple M5 Pro" "$k5/install.sh" --no-aot --prefix "$P" > "$T/u1b.log" 2>&1 || true
  last "5i: [prover] sp1_metal = true on a Mac that is off by default (simulated M5 Pro): ON, by the setting" "$T/u1b.log" \
    "SP1 on Metal is installed and ON on this Mac: RISC Zero and SP1 jobs. Your setting decides:" \
    "[prover] sp1_metal = true in ~/.zkminer/config.toml (without it, it would be off by default on this Mac)." \
    "set ZKMINER_SP1_METAL=0 for zkminer"
  inst env ZKMINER_SP1_METAL=0 "$k5/install.sh" --no-aot --prefix "$P" > "$T/u1c.log" 2>&1 || true
  last "5i: ZKMINER_SP1_METAL=0 over a config true: OFF from this shell, the config's ON named for without it" "$T/u1c.log" \
    "SP1 on Metal is installed and OFF for a zkminer started from this shell: RISC Zero jobs only." \
    "ZKMINER_SP1_METAL=0 in this shell's environment decides" "Without it: ON, by [prover] sp1_metal in ~/.zkminer/config.toml." \
    "zkminer sp1-metal status: SP1 on Metal is off (ZKMINER_SP1_METAL)" "set ZKMINER_SP1_METAL=1 (on) or 0 (off) where zkminer starts, or unset it."
  grep -q 'To turn SP1 off, set ZKMINER_SP1_METAL=0' "$T/u1c.log" && no "5i: =0 still told to set =0"
  rm -f "$H/.zkminer/config.toml"
  inst env ZKMINER_SP1_METAL=1 ZKMINER_SP1_METAL_CHIP_NAME="Apple M5 Pro" "$k5/install.sh" --no-aot --prefix "$P" > "$T/u1d.log" 2>&1 || true
  last "5i: ZKMINER_SP1_METAL=1 on a Mac that is off by default: ON from this shell, OFF by default without it" "$T/u1d.log" \
    "SP1 on Metal is installed and ON for a zkminer started from this shell: RISC Zero and SP1 jobs." \
    "Without it: OFF, by default on this Mac." "zkminer sp1-metal status: SP1 on Metal is on (ZKMINER_SP1_METAL)"
  inst env ZKMINER_SP1_METAL_CHIP_NAME="Apple M5 Pro" "$k5/install.sh" --no-aot --prefix "$P" > "$T/u1e.log" 2>&1 || true
  last "5i: nothing set, simulated M5 Pro: OFF by default, zkminer's reason names the chip" "$T/u1e.log" \
    "SP1 on Metal is installed and OFF by default on this Mac: RISC Zero jobs only." \
    "zkminer sp1-metal status: SP1 on Metal is off by default: it is on by default only on an Apple M5 Max (not an Ultra) with at least 36 GiB of memory; this Mac's chip is Apple M5 Pro" \
    "set ZKMINER_SP1_METAL=1 for zkminer"
  inst env ZKMINER_SP1_METAL=maybe "$k5/install.sh" --no-aot --prefix "$P" > "$T/u1f.log" 2>&1 || true
  last "5i: ZKMINER_SP1_METAL=maybe: OFF, neither on nor off" "$T/u1f.log" \
    "SP1 on Metal is installed and OFF for a zkminer started from this shell: RISC Zero jobs only." \
    "ZKMINER_SP1_METAL=maybe in this shell's environment is neither on (1, true) nor off (0, false)" "Without it: $(tr a-z A-Z <<<"$hdef"), by default on this Mac."
  # A config that does not parse (KS1E): zkminer (run, benchmark, the status) stops with the parse
  # error, so install.sh prints no ON/OFF headline. It says zkminer will not start until the config
  # is fixed, with the TOML error's line and message (not the blank line the error ends with), and
  # what the default would be here once fixed, from zkminer itself (a simulated M5 Pro: OFF).
  printf 'garbage = [\n' > "$H/.zkminer/config.toml"
  inst "$k5/install.sh" --no-aot --prefix "$P" > "$T/u1p.log" 2>&1 || true
  last "5i: a config that does not parse: zkminer will not start until it is fixed, the parse error, and the default here ($hup) once fixed" "$T/u1p.log" \
    "SP1 on Metal is installed, but zkminer will not start until ~/.zkminer/config.toml is fixed" \
    "TOML parse error at line 1, column 13: invalid array; expected \`]\`" \
    "Once it is fixed, SP1 on Metal will be $hup by default on this Mac, unless the fixed config" \
    "Check it then with: $P/zkminer sp1-metal status"
  grep -qE 'SP1 on Metal is installed and (ON|OFF)|could not say|by default on this Mac:' "$T/u1p.log" \
    && no "5i: a config that does not parse still gave an ON/OFF headline:" && grep -E 'installed and|could not say' "$T/u1p.log" | sed 's/^/    /'
  printf '[prover]\nsp1_metal = "yes"\n' > "$H/.zkminer/config.toml"
  inst env ZKMINER_SP1_METAL_CHIP_NAME="Apple M5 Pro" ZKMINER_SP1_METAL=1 "$k5/install.sh" --no-aot --prefix "$P" > "$T/u1q.log" 2>&1 || true
  last "5i: sp1_metal = \"yes\" (a wrong type), simulated M5 Pro, ZKMINER_SP1_METAL=1: the error, OFF by default once fixed, the environment named" "$T/u1q.log" \
    "zkminer will not start until ~/.zkminer/config.toml is fixed" \
    'TOML parse error at line 2, column 13: invalid type: string "yes", expected a boolean' \
    "Once it is fixed, SP1 on Metal will be OFF by default on this Mac" \
    "ZKMINER_SP1_METAL=1 in this shell's environment decides over both for a zkminer started from it."
  grep -qE 'SP1 on Metal is installed and (ON|OFF)' "$T/u1q.log" && no "5i: a wrong type still gave an ON/OFF headline"
  rm -f "$H/.zkminer/config.toml"
  cfg false
  inst env FAKE_BRAND="Apple M5 Max" FAKE_MEMSIZE=$((36 << 30)) "$kf/install.sh" --no-aot --prefix "$PF" > "$T/u1g.log" 2>&1 || true
  last "5i: zkminer cannot answer, config false: install.sh reads [prover] sp1_metal (OFF, on by default without it)" "$T/u1g.log" \
    "SP1 on Metal is installed and OFF on this Mac: RISC Zero jobs only. Your setting decides:" \
    "(without it, it would be on by default on this Mac)."
  inst env FAKE_BRAND="Apple M5 Max" FAKE_MEMSIZE=$((36 << 30)) ZKMINER_SP1_METAL=0 "$kf/install.sh" --no-aot --prefix "$PF" > "$T/u1h.log" 2>&1 || true
  last "5i: zkminer cannot answer, ZKMINER_SP1_METAL=0: OFF from this shell, the config's OFF for without it" "$T/u1h.log" \
    "SP1 on Metal is installed and OFF for a zkminer started from this shell" "Without it: OFF, by [prover] sp1_metal in ~/.zkminer/config.toml."
  rm -f "$H/.zkminer/config.toml"
  inst "$kf/install.sh" --uninstall --prefix "$PF" > /dev/null 2>&1 || true
  if inst env FAKE_MEMSIZE=$((16 << 30)) "$k5/install.sh" --no-aot --prefix "$P" > "$T/i2.log" 2>&1 \
     && [ ! -e "$P/provers/zkminer-prove-sp1" ] && [ ! -e "$P/provers/sp1-gpu-server-metal" ] \
     && grep -q 'needs at least 24 GB' "$T/i2.log" && [ -x "$P/provers/zkminer-prove-risc0-metal" ]; then
    ok "5b: a 16 GiB Mac: RISC Zero installed, SP1 not, the earlier SP1 install removed"
  else no "5b: 16 GiB:"; tail -6 "$T/i2.log" | sed 's/^/    /'; fi
  if inst env FAKE_MEMSIZE=$((16 << 30)) "$k5/install.sh" --no-aot --force --prefix "$P" > "$T/i3.log" 2>&1 \
     && [ -x "$P/provers/zkminer-prove-sp1" ] && grep -q 'installing it anyway' "$T/i3.log"; then
    ok "5c: --force installs SP1 on a 16 GiB Mac, with a warning"
  else no "5c: --force:"; tail -6 "$T/i3.log" | sed 's/^/    /'; fi
  if inst "$k5/install.sh" --no-aot --no-sp1 --prefix "$P" > "$T/i4.log" 2>&1 && [ ! -e "$P/provers/zkminer-prove-sp1" ]; then
    ok "5d: --no-sp1 removes the SP1 worker and server from provers/"
  else no "5d: --no-sp1:"; tail -6 "$T/i4.log" | sed 's/^/    /'; fi
  # --with-sp1-groth16, with a stand-in circuit: a small tarball, served by file://, pinned.
  mkdir -p "$T/circ"
  for f in Groth16Verifier.sol SP1VerifierGroth16.sol constraints.json groth16_circuit.bin groth16_pk.bin groth16_vk.bin groth16_witness.json; do
    head -c 4096 /dev/urandom > "$T/circ/$f"
  done
  (cd "$T/circ" && COPYFILE_DISABLE=1 tar -czf "$T/v6.1.0-groth16.tar.gz" ./*)
  k6=$(unpack "$sp1_kit" "$T/k6")
  { echo "# archive v6.1.0-groth16.tar.gz $(stat -f %z "$T/v6.1.0-groth16.tar.gz")"; echo "# unpacked $((7 * 4096))"; (cd "$T/circ" && shasum -a 256 ./* | sed 's|  \./|  |'); } > "$k6/tools/sp1-groth16.sha256"
  sed -i.bak "s|^sp1_groth16_url=.*|sp1_groth16_url=file://$T/v6.1.0-groth16.tar.gz|" "$k6/BUILDINFO"; rm "$k6/BUILDINFO.bak"
  resum "$k6"
  C=$T/circuits
  if inst env SP1_GROTH16_CIRCUIT_PATH="$C" "$k6/install.sh" --no-aot --with-sp1-groth16 --prefix "$P" > "$T/i5.log" 2>&1 \
     && [ -f "$C/v6.1.0/.complete" ] && cmp -s "$C/v6.1.0/groth16_pk.bin" "$T/circ/groth16_pk.bin" \
     && [ -z "$(find "$C" -maxdepth 1 -name '.v6.1.0*' ! -name '*.lock')" ]; then
    ok "5e: --with-sp1-groth16 downloads, checks and installs the circuit with its .complete marker, no part or staging left"
  else no "5e: --with-sp1-groth16:"; tail -8 "$T/i5.log" | sed 's/^/    /'; { ls -la "$C" "$C/v6.1.0" 2>&1 || true; } | sed 's/^/    /'; fi
  inst env SP1_GROTH16_CIRCUIT_PATH="$C" "$k6/install.sh" --no-aot --with-sp1-groth16 --prefix "$P" > "$T/i6.log" 2>&1 \
    && grep -q 'already installed' "$T/i6.log" && ok "5f: a second --with-sp1-groth16 finds it installed (checked)" \
    || { no "5f: rerun"; tail -4 "$T/i6.log" | sed 's/^/    /'; }
  head -c 4096 /dev/urandom > "$T/circ/groth16_pk.bin"
  (cd "$T/circ" && COPYFILE_DISABLE=1 tar -czf "$T/v6.1.0-groth16.tar.gz" ./*)
  if inst env SP1_GROTH16_CIRCUIT_PATH="$T/circuits2" "$k6/install.sh" --no-aot --with-sp1-groth16 --prefix "$P" > "$T/i7.log" 2>&1; then
    no "5g: a circuit that does not match the pins was installed"
  elif grep -q 'does not unpack to the pinned files' "$T/i7.log" && [ ! -e "$T/circuits2/v6.1.0" ] \
       && [ -z "$(find "$T/circuits2" -maxdepth 1 -name '.v6.1.0*' ! -name '*.lock')" ]; then
    ok "5g: a circuit that does not match the pins is refused, nothing installed or left"
  else no "5g: mismatch:"; tail -4 "$T/i7.log" | sed 's/^/    /'; fi
  if [ -n "${r0_kit:-}" ]; then
    k7=$(unpack "$r0_kit" "$T/k7")
    if inst "$k7/install.sh" --no-aot --with-sp1-groth16 --prefix "$T/prefix7" > "$T/i8.log" 2>&1; then no "5h: --with-sp1-groth16 on the RISC Zero kit accepted"
    elif grep -q 'this kit has no SP1 prover' "$T/i8.log" && [ ! -e "$T/prefix7" ]; then ok "5h: --with-sp1-groth16 on the RISC Zero kit refused, nothing installed"
    else no "5h:"; tail -3 "$T/i8.log" | sed 's/^/    /'; fi
  fi
  # --- 5j. the manifest and --uninstall (KS1D, U2) ---
  PU=$T/prefix-u
  inst "$k5/install.sh" --no-aot --prefix "$PU" > "$T/m1.log" 2>&1 || true
  want_m=$(printf '%s\n' "$PU/zkminer" "$PU/provers/zkminer-prove-risc0-metal" "$PU/provers/zkminer-prove-risc0-cpu" "$PU/provers/zkminer-prove-sp1" "$PU/provers/sp1-gpu-server-metal" "$H/.sp1/bin/sp1-gpu-server-metal")
  [ "$(grep -v '^#' "$PU/install-manifest" 2>/dev/null)" = "$want_m" ] \
    && ok "5j: install-manifest lists the 6 installed files" || { no "5j: install-manifest:"; sed 's/^/    /' "$PU/install-manifest" 2>&1; }
  mkdir -p "$H/.zkminer"; echo 'keep = true' > "$H/.zkminer/config.toml"; echo keep > "$PU/keyfile"; echo keep > "$T/outside"
  echo future > "$PU/provers/zkminer-prove-future"
  printf '%s\n' "$PU/provers/zkminer-prove-future" "$H/.zkminer/config.toml" "$PU/config.toml" "$T/outside" "$PU/../outside" >> "$PU/install-manifest"
  echo keep > "$PU/config.toml"
  inst "$k5/install.sh" --uninstall --prefix "$PU" > "$T/m2.log" 2>&1 || true
  [ -z "$(cd "$PU" && find . ! -name . ! -name config.toml ! -name keyfile)" ] && [ ! -e "$H/.sp1/bin/sp1-gpu-server-metal" ] \
    && [ -f "$PU/config.toml" ] && [ -f "$PU/keyfile" ] && [ -f "$H/.zkminer/config.toml" ] && [ -f "$T/outside" ] \
    && grep -q "removed $PU/provers/zkminer-prove-future" "$T/m2.log" && grep -q "removed $PU/install-manifest" "$T/m2.log" \
    && ok "5j: --uninstall removes the manifest's files (also one a later kit added) and itself; a listed config or a path outside the install stays" \
    || { no "5j: manifest uninstall:"; (cd "$PU" && find . | sed 's/^/    /'); tail -12 "$T/m2.log" | sed 's/^/    /'; }
  rm -f "$PU/config.toml" "$PU/keyfile" "$H/.zkminer/config.toml"
  inst "$k5/install.sh" --no-aot --prefix "$PU" > /dev/null 2>&1 || true
  rm -f "$PU/install-manifest"
  inst "$k5/install.sh" --uninstall --prefix "$PU" > "$T/m3.log" 2>&1 || true
  [ ! -e "$PU/zkminer" ] && [ ! -e "$PU/provers" ] && [ ! -e "$H/.sp1/bin/sp1-gpu-server-metal" ] \
    && ok "5j: without a manifest (an older kit's install) --uninstall removes every known file" \
    || { no "5j: no-manifest uninstall:"; cat "$T/m3.log" | sed 's/^/    /'; }
  if [ -n "${r0_kit:-}" ]; then
    k8=$(unpack "$r0_kit" "$T/k8")
    inst "$k5/install.sh" --no-aot --prefix "$PU" > /dev/null 2>&1 || true
    inst "$k8/install.sh" --uninstall --prefix "$PU" > "$T/m4.log" 2>&1 || true
    [ ! -e "$PU/provers/zkminer-prove-sp1" ] && [ ! -e "$PU/provers/sp1-gpu-server-metal" ] && [ ! -e "$H/.sp1/bin/sp1-gpu-server-metal" ] && [ ! -e "$PU/zkminer" ] \
      && ok "5j: the RISC Zero kit's --uninstall removes an SP1 kit's install, SP1 files included" \
      || { no "5j: RISC Zero kit uninstall:"; cat "$T/m4.log" | sed 's/^/    /'; }
  fi
  # --- 5k. refused while zkminer runs from the install (KS1D, U3) ---
  inst "$k5/install.sh" --no-aot --prefix "$PU" > /dev/null 2>&1 || true
  printf '#include <unistd.h>\nint main(void) { sleep(300); return 0; }\n' | cc -x c -o "$PU/provers/zkminer-prove-sleeper" -
  ino=$(stat -f %i "$PU/zkminer")
  "$PU/provers/zkminer-prove-sleeper" & busy=$!
  sleep 0.5
  inst "$k5/install.sh" --no-aot --prefix "$PU" > "$T/r1.log" 2>&1 && r=0 || r=$?
  [ $r = 1 ] && grep -q "$busy $(cd "$PU/provers" && pwd -P)/zkminer-prove-sleeper" "$T/r1.log" && grep -q 'stop zkminer run' "$T/r1.log" \
    && [ "$(stat -f %i "$PU/zkminer")" = "$ino" ] \
    && ok "5k: install.sh refuses while a zkminer-prove-* runs from the install's provers/, names it, changes nothing" \
    || { no "5k: install while running: exit $r"; tail -5 "$T/r1.log" | sed 's/^/    /'; }
  inst "$k5/install.sh" --uninstall --prefix "$PU" > "$T/r2.log" 2>&1 && r=0 || r=$?
  [ $r = 1 ] && [ -e "$PU/zkminer" ] && grep -q 'install.sh --uninstall again' "$T/r2.log" \
    && ok "5k: --uninstall refuses too, nothing removed" || { no "5k: uninstall while running: exit $r"; tail -5 "$T/r2.log" | sed 's/^/    /'; }
  inst "$k5/install.sh" --no-aot --force --prefix "$PU" > "$T/r3.log" 2>&1 && r=0 || r=$?
  [ $r = 0 ] && grep -q 'warning: zkminer is running from this install (--force' "$T/r3.log" && [ "$(stat -f %i "$PU/zkminer")" != "$ino" ] \
    && ok "5k: --force installs anyway, with a warning" || { no "5k: --force: exit $r"; tail -5 "$T/r3.log" | sed 's/^/    /'; }
  kill "$busy" 2>/dev/null; wait "$busy" 2>/dev/null || true
  # A process of the same name run from elsewhere is not this install.
  cp "$PU/provers/zkminer-prove-sleeper" "$T/zkminer-prove-sleeper"; rm -f "$PU/provers/zkminer-prove-sleeper"
  "$T/zkminer-prove-sleeper" & other=$!
  sleep 0.5
  inst "$k5/install.sh" --no-aot --prefix "$PU" > "$T/r4.log" 2>&1 && r=0 || r=$?
  [ $r = 0 ] && ! grep -q 'running from this install' "$T/r4.log" \
    && ok "5k: a zkminer-prove-* run from another dir does not stop the install (checked by path)" \
    || { no "5k: other dir: exit $r"; tail -5 "$T/r4.log" | sed 's/^/    /'; }
  # KS1E: when lsof cannot name a candidate's executable (fails, prints nothing, is missing) the
  # process may be this install's: refused like one, listed "<pid> path unknown (<name>)", the name
  # as pgrep gives it (15 characters at most); --force goes on.
  # A candidate that has exited by the re-check is ignored. The shipped install.sh always runs
  # /usr/sbin/lsof (KS1F: no variable redirects it), so these cases run a copy of the kit whose
  # install.sh has its one lsof_bin line pointed at KIT_TEST_LSOF (SHA256SUMS redone): a stub that
  # fails for the stand-in's pid only and runs the real lsof for every other, or a missing file.
  cat > "$T/lsof-stub" <<'EOF2'
#!/bin/bash
# install.sh calls: lsof -a -p <pid> -d txt -Fn
if [ "$3" = "${LSOF_STUB_PID:-}" ]; then
  case "$LSOF_STUB_MODE" in
    fail) echo "lsof: stand-in failure" >&2; exit 1 ;;
    empty) exit 0 ;;
    long) # the real answer, then more output than a pipe holds (KS1F: no SIGPIPE path loss)
      /usr/sbin/lsof "$@"; for i in $(seq 20000); do echo "n/nonexistent/padding-$i"; done; exit 0 ;;
    vanish) # the process exits (launchd reaps it) before install.sh looks again
      kill -9 "$3"; for _ in $(seq 100); do /bin/ps -p "$3" > /dev/null 2>&1 || break; sleep 0.05; done; exit 1 ;;
  esac
fi
exec /usr/sbin/lsof "$@"
EOF2
  chmod +x "$T/lsof-stub"
  # The shipped install.sh ignores the old test variable: with it set to the failing stub, the
  # stand-in run from elsewhere is still read by the real lsof (not "path unknown"), so it installs.
  inst env LSOF_STUB_MODE=fail LSOF_STUB_PID="$other" ZKMINER_INSTALL_LSOF="$T/lsof-stub" "$k5/install.sh" --no-aot --prefix "$PU" > "$T/r4b.log" 2>&1 && r=0 || r=$?
  [ $r = 0 ] && ! grep -q 'path unknown' "$T/r4b.log" && ! grep -q 'ZKMINER_INSTALL_LSOF' "$k5/install.sh" \
    && grep -qx 'lsof_bin=/usr/sbin/lsof' "$k5/install.sh" \
    && ok "5k: the shipped install.sh runs /usr/sbin/lsof whatever the environment says (ZKMINER_INSTALL_LSOF ignored, KS1F)" \
    || { no "5k: lsof redirect: exit $r"; tail -5 "$T/r4b.log" | sed 's/^/    /'; }
  k5l=$(unpack "$sp1_kit" "$T/k5l")
  sed -i.bak 's|^lsof_bin=/usr/sbin/lsof$|lsof_bin=$KIT_TEST_LSOF|' "$k5l/install.sh"; rm -f "$k5l/install.sh.bak"
  grep -qx 'lsof_bin=$KIT_TEST_LSOF' "$k5l/install.sh" || no "5k: the test copy's install.sh has no lsof_bin line to edit"
  resum "$k5l"
  lsof_case() { # <mode> <lsof> <log> [install.sh args]: the test copy's install.sh, exit status in $r
    local mode=$1 lsof=$2 log=$3; shift 3
    inst env LSOF_STUB_MODE="$mode" LSOF_STUB_PID="$other" KIT_TEST_LSOF="$lsof" "$k5l/install.sh" --no-aot "$@" --prefix "$PU" > "$log" 2>&1 && r=0 || r=$?
  }
  # KS1F: lsof output longer than a pipe's buffer, the real path first. `| sed | head -1` lost it
  # under pipefail (SIGPIPE), so this elsewhere stand-in was refused as "path unknown".
  lsof_case long "$T/lsof-stub" "$T/r4c.log"
  [ $r = 0 ] && ! grep -q 'path unknown' "$T/r4c.log" && ! grep -q 'running from this install' "$T/r4c.log" \
    && ok "5k: lsof output past a pipe's buffer: its first path is used (installed, no 'path unknown')" \
    || { no "5k: long lsof output: exit $r"; tail -5 "$T/r4c.log" | sed 's/^/    /'; }
  ino=$(stat -f %i "$PU/zkminer")
  lsof_case fail "$T/lsof-stub" "$T/r5.log"
  [ $r = 1 ] && grep -q "^    $other path unknown (zkminer-prove-s" "$T/r5.log" && grep -q 'or may be (lsof could not read the path' "$T/r5.log" \
    && [ "$(stat -f %i "$PU/zkminer")" = "$ino" ] \
    && ok "5k: lsof fails for a running zkminer-prove-*: refused, '$other path unknown' listed, nothing changed" \
    || { no "5k: lsof fails: exit $r"; tail -5 "$T/r5.log" | sed 's/^/    /'; }
  lsof_case empty "$T/lsof-stub" "$T/r6.log"
  [ $r = 1 ] && grep -q "^    $other path unknown" "$T/r6.log" \
    && ok "5k: lsof names no executable: refused as path unknown" || { no "5k: lsof empty: exit $r"; tail -5 "$T/r6.log" | sed 's/^/    /'; }
  lsof_case fail "$T/no-such-lsof" "$T/r7.log" --uninstall
  [ $r = 1 ] && [ -e "$PU/zkminer" ] && grep -q "^    $other path unknown" "$T/r7.log" && grep -q 'install.sh --uninstall again' "$T/r7.log" \
    && ok "5k: no lsof at all: --uninstall refused, path unknown listed, nothing removed" \
    || { no "5k: lsof missing: exit $r"; tail -5 "$T/r7.log" | sed 's/^/    /'; }
  lsof_case fail "$T/lsof-stub" "$T/r8.log" --force
  [ $r = 0 ] && grep -q 'warning: zkminer is running from this install, or may be' "$T/r8.log" && grep -q "$other path unknown" "$T/r8.log" \
    && [ "$(stat -f %i "$PU/zkminer")" != "$ino" ] \
    && ok "5k: path unknown with --force: installed, with the warning naming it" || { no "5k: path unknown --force: exit $r"; tail -5 "$T/r8.log" | sed 's/^/    /'; }
  kill "$other" 2>/dev/null; wait "$other" 2>/dev/null || true
  # The stand-in, orphaned (launchd reaps it), exits while lsof looks at it: ignored.
  other=$(/bin/sh -c '"$0" > /dev/null 2>&1 & echo $!' "$T/zkminer-prove-sleeper")
  sleep 0.5
  lsof_case vanish "$T/lsof-stub" "$T/r9.log"
  [ $r = 0 ] && ! /bin/ps -p "$other" > /dev/null 2>&1 && ! grep -q 'running from this install' "$T/r9.log" \
    && ok "5k: a candidate that exits before the re-check is ignored: installed, no refusal" \
    || { no "5k: vanished: exit $r"; tail -5 "$T/r9.log" | sed 's/^/    /'; }
  kill -9 "$other" 2>/dev/null || true
  inst "$k5/install.sh" --uninstall --prefix "$PU" > /dev/null 2>&1 || true
  inst "$k5/install.sh" --no-aot --prefix "$P" > /dev/null 2>&1 || true
else
  no "5: no SP1 kit from case 1"
fi

# --- 6. macos-smoke.sh ------------------------------------------------------------------------
if [ -n "$sp1_kit" ] && [ -x "$P/provers/zkminer-prove-sp1" ]; then
  if [ "${KIT_SP1_TEST_SKIP_GPU:-0}" = 1 ]; then
    echo "SKIP 6a: macos-smoke.sh --sp1 --no-proof probes the Metal device (KIT_SP1_TEST_SKIP_GPU=1)"
  elif inst "$k5/tools/macos-smoke.sh" --prefix "$P" --sp1 --no-proof > "$T/s1.log" 2>&1 \
     && grep -q 'launch: sp1-gpu-server-metal ok' "$T/s1.log" && grep -q 'launch: zkminer-prove-sp1 ok' "$T/s1.log"; then
    ok "6a: macos-smoke.sh --sp1 --no-proof: the SP1 launch checks pass ($(grep -m1 'sp1-gpu-server-metal ok' "$T/s1.log" | cut -c1-90))"
  else no "6a: smoke --sp1 --no-proof (exit $?):"; tail -8 "$T/s1.log" | sed 's/^/    /'; fi
  xattr -w com.apple.quarantine '0083;00000000;Safari;' "$H/.sp1/bin/sp1-gpu-server-metal"
  inst "$k5/tools/macos-smoke.sh" --prefix "$P" --sp1 --no-proof > "$T/s2.log" 2>&1 && r=0 || r=$?
  [ $r = 8 ] && grep -q "$H/.sp1/bin/sp1-gpu-server-metal" "$T/s2.log" && ok "6b: a quarantined ~/.sp1/bin server: exit 8, named" \
    || { no "6b: exit $r"; tail -5 "$T/s2.log" | sed 's/^/    /'; }
  inst "$k5/tools/macos-smoke.sh" --prefix "$P" --no-proof > "$T/s3.log" 2>&1 && r=0 || r=$?
  [ $r = 8 ] && ok "6c: the same without --sp1 (SP1 is installed): exit 8" || { no "6c: exit $r"; tail -5 "$T/s3.log" | sed 's/^/    /'; }
  xattr -d com.apple.quarantine "$H/.sp1/bin/sp1-gpu-server-metal"
  # ZS11: an SP1 proof is refused beside a running zkminer process (a program named zkminer that
  # sleeps stands in for the miner; a copy of /bin/sleep is killed by macOS), before anything is
  # launched; --no-proof is not.
  printf '#include <unistd.h>\nint main(void) { sleep(60); return 0; }\n' | cc -x c -o "$T/zkminer" -
  "$T/zkminer" & fake=$!
  inst "$k5/tools/macos-smoke.sh" --prefix "$P" --sp1 > "$T/s4.log" 2>&1 && r=0 || r=$?
  [ $r = 10 ] && grep -q "($fake zkminer)" "$T/s4.log" && ! grep -q '== launch' "$T/s4.log" \
    && ok "6e: --sp1 with a proof beside a running zkminer: exit 10, named, nothing launched" \
    || { no "6e: exit $r"; tail -5 "$T/s4.log" | sed 's/^/    /'; }
  kill "$fake" 2>/dev/null; wait "$fake" 2>/dev/null || true
  # KS1B (kit K2): the SP1 worker's "not enough memory available for the SP1 Metal server now"
  # refusal makes the smoke wait for memory (bounded) and try once more. Stand-ins for the CLI, both
  # workers and the server (shell scripts that prove nothing); the SP1 worker refuses its first
  # --benchmark like that, then answers with a row (6f), or refuses every time (6g, 999 GiB needed,
  # a 5 s wait).
  if [ "${KIT_SP1_TEST_SKIP_GPU:-0}" = 1 ]; then
    echo "SKIP 6f, 6g: macos-smoke.sh's SP1 retry probes the Metal device (KIT_SP1_TEST_SKIP_GPU=1)"
  else
    S=$T/smoke-standins; mkdir -p "$S/bin" "$S/g16" "$S/circ/v6.1.0"
    : > "$S/circ/v6.1.0/.complete"; echo x > "$S/circ/v6.1.0/groth16_pk.bin"; echo x > "$S/g16/stark_verify_final.zkey"
    printf '#!/bin/bash\necho "zkminer stand-in"\n' > "$S/bin/zkminer"
    cat > "$S/bin/zkminer-prove-risc0-metal" <<'EOF2'
#!/bin/bash
case "$1" in
  --metal-arch) echo applegpu_stand_in ;;
  --benchmark) echo "fibonacci: 1000 cycles (stand-in), verified"; echo x > "$ZKMINER_BENCH_RECEIPT_DIR/fibonacci.groth16.receipt" ;;
  *) exit 2 ;;
esac
EOF2
    cat > "$S/bin/sp1-gpu-server-metal" <<'EOF2'
#!/bin/bash
case "$1" in
  --version) echo 6.8.1 ;;
  --capabilities) printf 'backend=metal\nexecutor=portable\n' ;;
  *) exit 2 ;;
esac
EOF2
    cat > "$S/bin/zkminer-prove-sp1" <<'EOF2'
#!/bin/bash
case "$1" in
  --export-guest) echo "unknown guest $2" >&2; exit 2 ;;
  --benchmark)
    n=$(( $(cat "$STANDIN_COUNT" 2>/dev/null || echo 0) + 1 )); echo $n > "$STANDIN_COUNT"
    if [ "$n" -le "$STANDIN_REFUSE" ]; then
      echo "ERROR zkminer_prove_sp1::metal_tier: SP1 Metal: not starting the server: not enough memory available for the SP1 Metal server now: 1.00 GiB usable (free + inactive), $STANDIN_NEED GiB needed for the 2^27 settings (measured peaks plus the 3 GiB reserve); retry when memory is free"
      exit 1
    fi
    sleep "${STANDIN_SLEEP:-0}"
    # KS1E: the real worker's server-start and result lines (with its colour codes), one proof per
    # entry of STANDIN_TIERS ("<program>:<setting>", a new setting restarts the server).
    cur=
    for e in ${STANDIN_TIERS:-}; do
      t=${e#*:}
      [ "$t" = "$cur" ] || printf '\033[2m2026-12-02T00:00:00Z\033[0m \033[32m INFO\033[0m \033[2mzkminer_prove_sp1::metal_tier\033[0m\033[2m:\033[0m SP1 Metal: starting the server with SP1_METAL_TIER_SETTINGS=%s (chosen from the memory available now; table figures: stand-in)\n' "$t" >&2
      cur=$t
      printf '\033[2m2026-12-02T00:00:01Z\033[0m \033[32m INFO\033[0m \033[2mzkminer_prove_sp1\033[0m\033[2m:\033[0m %s: 1000 cycles \342\200\224 STARK 1.00s (1000 c/s), verified\n' "${e%%:*}" >&2
    done
    echo "zkop-mix    50000000 cycles  stand-in" ;;
  *) exit 2 ;;
esac
EOF2
    chmod +x "$S"/bin/*
    smoke_standin() { # <refusals> <GiB needed> <wait s> <log> [<s the proving run takes>]
      rm -f "$S/count"
      inst env STANDIN_COUNT="$S/count" STANDIN_REFUSE="$1" STANDIN_NEED="$2" SMOKE_SP1_MEMORY_WAIT_SECS="$3" STANDIN_SLEEP="${5:-0}" \
        RISC0_GROTH16_DIR="$S/g16" SP1_GROTH16_CIRCUIT_PATH="$S/circ" \
        "$k5/tools/macos-smoke.sh" --prefix "$P" --worker "$S/bin/zkminer-prove-risc0-metal" --cli "$S/bin/zkminer" \
        --sp1-worker "$S/bin/zkminer-prove-sp1" > "$4" 2>&1
    }
    smoke_standin 1 0.50 120 "$T/s5.log" && r=0 || r=$?
    [ $r = 0 ] && [ "$(cat "$S/count")" = 2 ] && grep -q '1.00 GiB free, 0.50 GiB needed (its own start rule)' "$T/s5.log" \
      && grep -q 'after 0 s: .* GiB free + inactive; trying again' "$T/s5.log" && grep -q 'RESULT: ok, RISC Zero and SP1' "$T/s5.log" \
      && grep -qE 'SP1 memory wait [0-9]+ s, after a refused first try of [0-9]+ s \(neither is in the SP1 wall\)' "$T/s5.log" \
      && ok "6f: the SP1 worker refused for memory once: the smoke waited (0 s: enough free) and passed on its one retry" \
      || { no "6f: exit $r, $(cat "$S/count" 2>/dev/null) tries"; tail -8 "$T/s5.log" | sed 's/^/    /'; }
    smoke_standin 9 999 5 "$T/s6.log" && r=0 || r=$?
    [ $r = 1 ] && [ "$(cat "$S/count")" = 2 ] && grep -q 'Waiting up to 5 s for memory' "$T/s6.log" \
      && grep -q 'after 5 s: ' "$T/s6.log" && grep -q 'the SP1 benchmark FAILED' "$T/s6.log" \
      && ok "6g: refused for memory again after the bounded wait (5 s): one retry only, then FAILED (exit 1)" \
      || { no "6g: exit $r, $(cat "$S/count" 2>/dev/null) tries"; tail -8 "$T/s6.log" | sed 's/^/    /'; }
    # KS1C: the SP1 wall is the proving run only. Refused once, a 5 s wait that runs out (999 GiB
    # needed), then a retry that proves in 2 s: the wait is reported apart (5 s or more), the wall
    # is under 5 s; with no refusal there is no wait line.
    smoke_standin 1 999 5 "$T/s7.log" 2 && r=0 || r=$?
    w=$(sed -n 's/.*SP1 memory wait \([0-9]*\) s, after a refused first try.*/\1/p' "$T/s7.log")
    wall=$(sed -n 's/.*SP1 wall \([0-9]*\) s$/\1/p' "$T/s7.log")
    [ $r = 0 ] && [ "$(cat "$S/count")" = 2 ] && [ -n "$w" ] && [ "$w" -ge 5 ] && [ -n "$wall" ] && [ "$wall" -ge 2 ] && [ "$wall" -lt 5 ] \
      && grep -q 'RESULT: ok, RISC Zero and SP1' "$T/s7.log" \
      && ok "6h: the SP1 wall (${wall} s) leaves out the memory wait (${w} s), which is reported on its own line" \
      || { no "6h: exit $r, $(cat "$S/count" 2>/dev/null) tries, wait '${w}', wall '${wall}'"; tail -8 "$T/s7.log" | sed 's/^/    /'; }
    smoke_standin 0 0.50 120 "$T/s8.log" 1 && r=0 || r=$?
    wall=$(sed -n 's/.*SP1 wall \([0-9]*\) s$/\1/p' "$T/s8.log")
    [ $r = 0 ] && [ "$(cat "$S/count")" = 1 ] && [ -n "$wall" ] && ! grep -q 'SP1 memory wait' "$T/s8.log" \
      && ok "6h: no refusal: one run, an SP1 wall (${wall} s) and no memory wait line" \
      || { no "6h (no refusal): exit $r, $(cat "$S/count" 2>/dev/null) tries"; tail -8 "$T/s8.log" | sed 's/^/    /'; }
    # KS1E: the smoke names the SP1 setting each proof used, from the worker's server-start lines.
    STANDIN_TIERS="fibonacci:2^28 sha256-chain:2^28 zkop-mix:2^28" smoke_standin 0 0.50 120 "$T/s9.log" && r=0 || r=$?
    [ $r = 0 ] && grep -qF 'SP1 setting: 2^28 for all 3 proofs (1 server start: chosen from the memory available now)' "$T/s9.log" \
      && ok "6i: every SP1 proof at 2^28: one 'SP1 setting' line says so" \
      || { no "6i (2^28): exit $r"; tail -8 "$T/s9.log" | sed 's/^/    /'; }
    # KS1F: one proof (the smoke's own case) is "the 1 proof", not "all 1 proofs".
    STANDIN_TIERS="fibonacci:2^28" smoke_standin 0 0.50 120 "$T/s9b.log" && r=0 || r=$?
    [ $r = 0 ] && grep -qF 'SP1 setting: 2^28 for the 1 proof (1 server start: chosen from the memory available now)' "$T/s9b.log" \
      && ok "6i: one SP1 proof: 'for the 1 proof (1 server start: ...)'" \
      || { no "6i (one proof): exit $r"; grep 'SP1 setting' "$T/s9b.log" | sed 's/^/    /'; tail -4 "$T/s9b.log" | sed 's/^/    /'; }
    STANDIN_TIERS="fibonacci:2^28 sha256-chain:2^27 zkop-mix:2^27" smoke_standin 0 0.50 120 "$T/s10.log" && r=0 || r=$?
    [ $r = 0 ] && grep -qF 'SP1 settings per proof (2 server starts; 2^27 is the smaller, slower setting): fibonacci 2^28, sha256-chain 2^27, zkop-mix 2^27' "$T/s10.log" \
      && ok "6i: a level change mid-run: the setting is named per proof" \
      || { no "6i (mixed): exit $r"; tail -8 "$T/s10.log" | sed 's/^/    /'; }
  fi
  inst "$k5/install.sh" --uninstall --prefix "$P" > "$T/u.log" 2>&1
  [ ! -e "$P/provers/zkminer-prove-sp1" ] && [ ! -e "$P/provers/sp1-gpu-server-metal" ] && [ ! -e "$H/.sp1/bin/sp1-gpu-server-metal" ] \
    && [ -f "$T/circuits/v6.1.0/.complete" ] && grep -q 'SP1.s Groth16 circuit' "$T/u.log" \
    && ok "6d: --uninstall removes the SP1 worker and both server copies, leaves the circuit and says so" \
    || { no "6d: uninstall"; cat "$T/u.log" | sed 's/^/    /'; }
else
  no "6: no installed SP1 kit from case 5"
fi

if [ -n "${KEEP_KITS:-}" ]; then
  mkdir -p "$KEEP_KITS/sp1" "$KEEP_KITS/r0"
  [ -z "$sp1_kit" ] || cp "$sp1_kit" "$KEEP_KITS/sp1/"
  [ -z "${r0_kit:-}" ] || cp "$r0_kit" "$KEEP_KITS/r0/"
fi
echo "test-macos-kit-sp1: $pass passed, $fails failed"
[ $fails = 0 ]
