#!/bin/bash
# GPU smoke test of the macOS beta kit on a real Mac (B9-M26): run it on every macOS release the kit
# supports before tagging, and in CI's metal-probe job.
#
#   macos-smoke.sh [--worker PATH] [--cli PATH] [--prefix DIR] [--receipt-dir DIR] [--try-paravirtual]
#                  [--no-proof] [--sp1] [--sp1-worker PATH]
#
#   In a downloaded kit, run it after ./install.sh --with-groth16:  tools/macos-smoke.sh
#
#   --worker PATH       the Metal worker (default: the first of provers/zkminer-prove-risc0-metal beside
#                       this script's kit, <prefix>/provers/zkminer-prove-risc0-metal (the installed
#                       copy) and target/release that is not quarantined, see exit 8)
#   --cli PATH          the zkminer CLI (default: the same places)
#   --prefix DIR        where install.sh installed the kit (default ~/.zkminer)
#   --receipt-dir DIR   keep the proof's Groth16 receipt there (for an independent verifier, e.g.
#                       risc0's tools/stock_verify31; STOCK_VERIFY=<its binary> runs it here)
#   --try-paravirtual   also prove on a paravirtual (virtual machine) Metal device
#   --no-proof          launch checks and device probe only
#   --sp1               also SP1 on Metal (a kit with SP1; SP1 Metal port ZS6): its launch checks,
#                       then, after the RISC Zero proof, the SP1 worker's own benchmark with SP1
#                       turned on for that run (ZKMINER_SP1_METAL=1): every SP1 benchmark program
#                       proved and verified on the GPU. Needs 24 GB of RAM or more, SP1's Groth16
#                       circuit (install.sh --with-sp1-groth16) and no other heavy GPU work
#                       meanwhile. Any proof (RISC Zero or SP1) is refused (exit 10) while a zkminer
#                       process of this user runs (stop zkminer run first); --no-proof is not
#   --sp1-worker PATH   the SP1 worker (default: as for --worker, zkminer-prove-sp1); the server it
#                       runs is ~/.sp1/bin/sp1-gpu-server-metal, which the worker first replaces with
#                       the sp1-gpu-server-metal beside it when they differ
#
# Steps:
#   1. launch: `zkminer --help` and `worker --metal-arch` start (dyld: missing libraries or symbols, a
#      minimum macOS above this one, a refused signature). macOS crash reports written meanwhile
#      (~/Library/Logs/DiagnosticReports) are listed.
#   2. device probe (osascript JavaScript, no developer tools needed): MTLCreateSystemDefaultDevice's
#      name, unified memory, GPU architecture, families, recommendedMaxWorkingSetSize.
#   3. one tiny proof and its verification: BENCH_ONLY=fibonacci worker --benchmark (execute, prove,
#      lift and join, Groth16 wrap, then the worker verifies the Groth16 receipt). The first run on a
#      Mac compiles the GPU pipelines unless the kit's offline archives cover this Mac (about a
#      minute on an M5 Max, longer on smaller Macs); the risc0-groth16 component must be installed (install.sh --with-groth16).
#   4. (--sp1) SP1: the server's --version and --capabilities (backend=metal) and the worker's start
#      (--export-guest of no guest: it answers before it does anything) in step 1; after step 3, the
#      stripped Groth16 circuit (built once, as the worker's warm-up does), then
#      ZKMINER_SP1_METAL=1 zkminer-prove-sp1 --benchmark: exit 0 and no FAILED row. When the worker
#      does not start its server because too little memory is free yet ("not enough memory available
#      for the SP1 Metal server now", its own start rule, unchanged), the smoke waits for memory to
#      come back (vm_stat free + speculative + inactive, polled every 5 s, at most
#      SMOKE_SP1_MEMORY_WAIT_SECS, default 120) and tries once more: right after the RISC Zero proof
#      on a fresh install the Mac can briefly hold back a few GiB (SP1-KIT-36GB.md, K2). The
#      reported "SP1 wall" is the run that went to the end only; the memory wait (and the refused
#      first try) are reported on their own line, "SP1 memory wait" (KS1C). "SP1 setting" names
#      the SP1_METAL_TIER_SETTINGS (2^28, or the smaller and slower 2^27) each proof ran with, from
#      the worker's own server-start lines (KS1E).
#   Whenever an SP1 worker is installed (or --sp1), its server copies are checked for the quarantine
#   flag too (exit 8): macOS kills a quarantined sp1-gpu-server-metal at its start, with no message.
#
# Exit status:
#   0  launched, an Apple Silicon GPU, the proof verified
#   1  the proof failed or did not verify (a real failure: report it with the log)
#   2  usage error, or no worker / CLI found
#   3  no Metal device at all
#   4  a paravirtual (virtual machine) or otherwise non-Apple-Silicon Metal device: launch and probe
#      passed; the proof was skipped (or, with --try-paravirtual, its result is informational). GPU
#      results from such a device say nothing about a real Mac.
#   5  the worker refuses this Mac (e.g. less than 12 GiB of RAM; with --sp1, less than 24 GiB for
#      SP1): launch and probe passed, no proof (no SP1 proof)
#   6  a binary did not launch (dyld, signature, minimum macOS): a blocker for this macOS release
#   7  the risc0-groth16 component is missing (install.sh --with-groth16); with --sp1, or SP1's
#      Groth16 circuit (install.sh --with-sp1-groth16)
#   8  the chosen worker or CLI is quarantined (com.apple.quarantine, set on every file of a kit
#      downloaded with a browser; macOS kills such an unsigned binary): nothing was launched. Run the
#      kit's ./install.sh (it clears the flag on the installed copies) and run this script again, or
#      pass --worker/--cli. Not a launch failure of this macOS release.
#   9  run from inside a kit, the binary picked in place of the kit's own (the installed copy in
#      --prefix, or target/release) is another build than this kit's: nothing was launched, so no
#      other build's result is reported as this kit's. Run this kit's ./install.sh first, or pass
#      --worker/--cli to test that build on purpose.
#  10  --sp1 with a proof while zkminer processes of this user run (zkminer run or benchmark, a
#      prover worker, an sp1-gpu-server): nothing was launched. The SP1 proof needs the unified
#      memory they use (SP1 Metal port ZS11); stop zkminer run first.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
worker= cli= receipts= try_pv=0 proof=1 prefix=$HOME/.zkminer
worker_given=0 cli_given=0 sp1=0 sp1_worker='' sp1_worker_given=0
while [ $# -gt 0 ]; do
  case "$1" in
    --worker) worker=${2:?}; worker_given=1; shift ;;
    --cli) cli=${2:?}; cli_given=1; shift ;;
    --prefix) prefix=${2:?}; shift ;;
    --receipt-dir) receipts=${2:?}; shift ;;
    --try-paravirtual) try_pv=1 ;;
    --no-proof) proof=0 ;;
    --sp1) sp1=1 ;;
    --sp1-worker) sp1_worker=${2:?}; sp1_worker_given=1; sp1=1; shift ;;
    -h|--help) sed -n '2,/^set -uo/p' "$0" | sed '$d; s/^# \{0,1\}//'; exit 0 ;;
    *) echo "macos-smoke.sh: unknown option $1 (--help)" >&2; exit 2 ;;
  esac
  shift
done
quarantined() { xattr -p com.apple.quarantine "$1" > /dev/null 2>&1; }
# The first executable candidate without the quarantine flag; if every one has it, the first
# quarantined one (reported as exit 8 below, never launched).
pick() {
  local f q=
  for f in "$@"; do
    [ -f "$f" ] && [ -x "$f" ] || continue
    if quarantined "$f"; then [ -n "$q" ] || q=$f; else echo "$f"; return; fi
  done
  [ -z "$q" ] || echo "$q"
}
kit_worker= kit_cli=
for d in "$here/.." "$here"; do
  [ -f "$d/BUILDINFO" ] && [ -x "$d/provers/zkminer-prove-risc0-metal" ] && { kit_worker=$(cd "$d" && pwd)/provers/zkminer-prove-risc0-metal; kit_cli=$(cd "$d" && pwd)/zkminer; break; }
done
[ -n "$worker" ] || worker=$(pick "$kit_worker" "$prefix/provers/zkminer-prove-risc0-metal" "$here/../../target/release/zkminer-prove-risc0-metal")
[ -n "$cli" ] || cli=$(pick "$kit_cli" "$prefix/zkminer" "$here/../../target/release/zkminer")
[ -n "$worker" ] && [ -x "$worker" ] || { echo "macos-smoke.sh: no worker found (--worker)" >&2; exit 2; }
[ -n "$cli" ] && [ -x "$cli" ] || { echo "macos-smoke.sh: no zkminer CLI found (--cli)" >&2; exit 2; }
# SP1: the worker the same way; its server is the one beside it, which the worker installs as
# ~/.sp1/bin/sp1-gpu-server-metal (bundled_server.rs) and then runs from there.
kit_sp1_worker=
[ -n "$kit_worker" ] && [ -x "$(dirname "$kit_worker")/zkminer-prove-sp1" ] && kit_sp1_worker=$(dirname "$kit_worker")/zkminer-prove-sp1
[ -n "$sp1_worker" ] || sp1_worker=$(pick "$kit_sp1_worker" "$prefix/provers/zkminer-prove-sp1" "$here/../../target/sp1/release/zkminer-prove-sp1")
sp1_home_server=$HOME/.sp1/bin/sp1-gpu-server-metal
sp1_check=$sp1
[ -x "$prefix/provers/zkminer-prove-sp1" ] && sp1_check=1
if [ $sp1 = 1 ]; then
  [ -n "$sp1_worker" ] && [ -x "$sp1_worker" ] || { echo "macos-smoke.sh: --sp1: no SP1 worker found (--sp1-worker; a kit with SP1 installs provers/zkminer-prove-sp1)" >&2; exit 2; }
  [ -x "$(dirname "$sp1_worker")/sp1-gpu-server-metal" ] || [ -x "$sp1_home_server" ] \
    || { echo "macos-smoke.sh: --sp1: no sp1-gpu-server-metal beside $sp1_worker nor in $(dirname "$sp1_home_server")" >&2; exit 2; }
fi
# SP1 Metal port ZS11: never beside the miner's own work. Its RISC Zero and SP1 workers and their
# servers use the same unified memory the SP1 proof needs (two heavy GPU workloads at once on one
# Mac), so the proof is refused before anything is launched. Names, not command lines: this
# script's own command line may name the SP1 worker.
# The RISC Zero proof likewise: a full GPU proof beside a running miner takes the memory and the GPU
# its claimed jobs are proved with.
if [ $proof = 1 ]; then
  busy=$(pgrep -l -u "$(id -u)" '^(zkminer|sp1-gpu-server)' 2>/dev/null | tr '\n' ' ' | sed 's/ *$//')
  if [ -n "$busy" ]; then
    what="the proof needs the GPU and the memory they use"
    [ $sp1 = 1 ] && what="--sp1: the SP1 proof needs the memory they use"
    echo "macos-smoke.sh: zkminer processes of this user are running ($busy): stop zkminer run (or the benchmark) first; $what; --no-proof checks the launch only (exit 10)" >&2
    exit 10
  fi
fi
log=$(mktemp -d "${TMPDIR:-/tmp}/zkminer-smoke.XXXXXX")
stamp=$log/.start; : > "$stamp"
say() { printf '%s\n' "$*"; }
crashes() {
  local d
  for d in "$HOME/Library/Logs/DiagnosticReports" /Library/Logs/DiagnosticReports; do
    [ -d "$d" ] && find "$d" -newer "$stamp" -type f \( -name 'zkminer*' -o -name '*prove-risc0*' -o -name '*prove-sp1*' -o -name 'sp1-gpu-server*' -o -name 'osascript*' \) 2>/dev/null
  done
}
say "== macOS $(sw_vers -productVersion) ($(sw_vers -buildVersion)), $(uname -m), $(( $(sysctl -n hw.memsize) >> 30 )) GiB RAM, $(sysctl -n hw.ncpu) CPUs"
say "   model $(sysctl -n hw.model 2>/dev/null), chip $(sysctl -n machdep.cpu.brand_string 2>/dev/null)"
say "   worker $worker"
say "   cli    $cli"
say "   sp1    ${sp1_worker:-none}$([ $sp1 = 1 ] || echo ' (not tested; --sp1 tests it)')"
q=
for f in "$cli" "$worker"; do quarantined "$f" && q="$q $f"; done
if [ $sp1_check = 1 ]; then
  for f in ${sp1_worker:+"$sp1_worker" "$(dirname "$sp1_worker")/sp1-gpu-server-metal"} "$sp1_home_server"; do
    [ -f "$f" ] && quarantined "$f" && q="$q $f"
  done
fi
if [ -n "$q" ]; then
  say "== quarantined (com.apple.quarantine; macOS would kill these unsigned binaries, so none was launched):"
  for f in $q; do say "   $f: $(xattr -p com.apple.quarantine "$f" 2>/dev/null)"; done
  if [ -n "$kit_worker" ]; then
    say "   run this kit's ./install.sh --with-groth16 (it clears the flag on the installed copies in $prefix),"
    say "   then $0 again; or pass --worker/--cli."
  else
    say "   pass --worker/--cli of installed copies (the kit's install.sh clears the flag on those)."
  fi
  rm -rf "$log"
  say "RESULT: quarantined binaries, nothing launched (exit 8; not a launch failure of this macOS)"
  exit 8
fi
# Run from inside a kit, a binary picked in place of the kit's own (the installed copy, or
# target/release) must be this kit's build: otherwise another build's verdict would be reported as
# this kit's (e.g. an older beta still installed when the new kit's smoke script runs before its
# install.sh). Nothing is launched (exit 9). --worker/--cli test another build on purpose.
other=
[ "$worker_given" = 1 ] || { [ -n "$kit_worker" ] && [ "$worker" != "$kit_worker" ] && ! cmp -s "$worker" "$kit_worker" && other="$other worker:$worker"; }
[ "$cli_given" = 1 ] || { [ -n "$kit_cli" ] && [ -f "$kit_cli" ] && [ "$cli" != "$kit_cli" ] && ! cmp -s "$cli" "$kit_cli" && other="$other cli:$cli"; }
if [ $sp1 = 1 ] && [ "$sp1_worker_given" = 0 ] && [ -n "$kit_sp1_worker" ] && [ "$sp1_worker" != "$kit_sp1_worker" ]; then
  cmp -s "$sp1_worker" "$kit_sp1_worker" || other="$other sp1-worker:$sp1_worker"
  cmp -s "$(dirname "$sp1_worker")/sp1-gpu-server-metal" "$(dirname "$kit_sp1_worker")/sp1-gpu-server-metal" \
    || other="$other sp1-server:$(dirname "$sp1_worker")/sp1-gpu-server-metal"
fi
if [ -n "$other" ]; then
  say "== not this kit's build (nothing was launched):"
  for f in $other; do say "   ${f%%:*} ${f#*:} differs from this kit's $(basename "${f#*:}")"; done
  say "   this kit's own binaries are quarantined or missing, and the copies found instead are another build:"
  say "   run this kit's ./install.sh --with-groth16, then $0 again; or pass --worker/--cli to test that build."
  rm -rf "$log"
  say "RESULT: installed copies are another build than this kit's, nothing launched (exit 9)"
  exit 9
fi

# --- 1. launch ----------------------------------------------------------------------------------
launch_fail=0 killed=0
"$cli" --help > "$log/cli-help.log" 2>&1; rc=$?; [ $rc != 137 ] || killed=1
if [ $rc = 0 ]; then say "== launch: zkminer --help ok"; else
  say "== launch: zkminer --help FAILED (exit $rc):"; sed 's/^/   /' "$log/cli-help.log" | head -20; launch_fail=1; fi
arch=$("$worker" --metal-arch 2> "$log/metal-arch.log"); rc=$?; [ $rc != 137 ] || killed=1
case $rc in
  0) say "== launch: worker --metal-arch ok: $arch" ;;
  2) say "== launch: worker started; it found no Metal device architecture ($(head -1 "$log/metal-arch.log"))" ;;
  *) say "== launch: worker --metal-arch FAILED (exit $rc):"; sed 's/^/   /' "$log/metal-arch.log" | head -20; launch_fail=1 ;;
esac
if [ $sp1 = 1 ]; then
  sp1_srv=$(dirname "$sp1_worker")/sp1-gpu-server-metal
  [ -x "$sp1_srv" ] || sp1_srv=$sp1_home_server
  v=$("$sp1_srv" --version 2> "$log/sp1-server.log"); rc=$?; [ $rc != 137 ] || killed=1
  caps=$("$sp1_srv" --capabilities 2>> "$log/sp1-server.log"); rc2=$?; [ $rc2 != 137 ] || killed=1
  if [ $rc = 0 ] && [ $rc2 = 0 ] && grep -qx 'backend=metal' <<<"$caps"; then
    say "== launch: sp1-gpu-server-metal ok: $v, $(echo $caps)"
  else
    say "== launch: $sp1_srv FAILED (--version exit $rc, --capabilities exit $rc2: $(echo $caps)):"; sed 's/^/   /' "$log/sp1-server.log" | head -20; launch_fail=1
  fi
  # `--export-guest` of an unknown guest answers (exit 2) before the worker does anything else.
  "$sp1_worker" --export-guest no-such-guest /dev/null > "$log/sp1-worker.log" 2>&1; rc=$?; [ $rc != 137 ] || killed=1
  if [ $rc = 2 ] && grep -q 'unknown guest' "$log/sp1-worker.log"; then
    say "== launch: zkminer-prove-sp1 ok"
  else
    say "== launch: $sp1_worker FAILED (exit $rc):"; sed 's/^/   /' "$log/sp1-worker.log" | head -20; launch_fail=1
  fi
  if grep -qE 'dyld|Library not loaded|Symbol not found|built for macOS|code signature' "$log/sp1-server.log" "$log/sp1-worker.log"; then launch_fail=1; fi
fi
if grep -qE 'dyld|Library not loaded|Symbol not found|built for macOS|code signature' "$log/cli-help.log" "$log/metal-arch.log"; then launch_fail=1; fi
if [ $launch_fail = 1 ]; then
  say "crash reports: $(crashes | tr '\n' ' ')"
  [ $killed = 0 ] || say "   exit 137 = killed by macOS (SIGKILL): a refused code signature, or Gatekeeper; see the crash reports"
  say "RESULT: a binary did not launch on this macOS (exit 6); logs in $log"
  exit 6
fi

# --- 2. device probe ----------------------------------------------------------------------------
cat > "$log/probe.js" <<'EOF'
ObjC.import('Metal');
function run() {
  var d = $.MTLCreateSystemDefaultDevice();
  if (!d || d.isNil()) return "device=none";
  var out = ["device=yes"];
  out.push("name=" + ObjC.unwrap(d.name));
  out.push("unified=" + d.hasUnifiedMemory);
  out.push("recommendedMaxWorkingSetSize=" + d.recommendedMaxWorkingSetSize);
  out.push("maxBufferLength=" + d.maxBufferLength);
  out.push("architecture=" + (d.respondsToSelector('architecture') ? ObjC.unwrap(d.architecture.name) : "?"));
  var names = {1001:"apple1",1002:"apple2",1003:"apple3",1004:"apple4",1005:"apple5",1006:"apple6",1007:"apple7",
               1008:"apple8",1009:"apple9",1010:"apple10",1011:"apple11",5001:"metal3",5002:"metal4"};
  var fams = [];
  for (var k in names) { if (d.supportsFamily(parseInt(k))) fams.push(names[k]); }
  out.push("families=" + fams.join(","));
  return out.join("\n");
}
EOF
osascript -l JavaScript "$log/probe.js" > "$log/probe.txt" 2> "$log/probe.err"; rc=$?
p() { sed -n "s/^$1=//p" "$log/probe.txt"; }
if [ $rc != 0 ]; then
  say "== device probe: osascript failed (exit $rc): $(head -3 "$log/probe.err")"
fi
if [ "$(p device)" != yes ]; then
  say "RESULT: no Metal device (exit 3)"; exit 3
fi
ws=$(p recommendedMaxWorkingSetSize)
say "== Metal device: $(p name)"
say "   architecture $(p architecture), unified memory $(p unified), families $(p families)"
say "   recommendedMaxWorkingSetSize $ws ($(awk -v b="$ws" 'BEGIN{printf "%.2f GiB", b/1073741824}')), maxBufferLength $(p maxBufferLength)"
paravirtual=0
case "$(p name)" in *aravirtual*|*irtual*) paravirtual=1 ;; esac
case "$(p architecture)" in applegpu_*) ;; *) paravirtual=1 ;; esac
[ "$(p unified)" = true ] || paravirtual=1
if [ $paravirtual = 1 ]; then
  say "   NOTE: this is not an Apple Silicon GPU (a virtual machine's paravirtual device, or a discrete GPU)."
  say "         The kit's GPU results here say nothing about a real Mac; run this script on Apple Silicon."
fi

# --- 4. SP1 (--sp1): the worker's own benchmark, SP1 on for this run --------------------------------
# The memory the SP1 worker counts as usable, in GiB to two decimals: free (with speculative) +
# inactive pages (metal_tier::mach_vm_bytes; vm_stat lists speculative apart from free). Empty when
# vm_stat cannot be read.
sp1_available_gib() {
  vm_stat 2>/dev/null | awk '
    /page size of/ { for (i = 1; i <= NF; i++) if ($i == "of") ps = $(i + 1) }
    /^Pages (free|speculative|inactive):/ { gsub(/\./, "", $NF); pages += $NF }
    END { if (ps > 0) printf "%.2f", pages * ps / 1073741824 }'
}
# Which SP1 setting (SP1_METAL_TIER_SETTINGS, 2^28 or the smaller 2^27) each SP1 proof in the
# worker's log <log> used (KS1E), so a slower run can be explained. From the worker's own lines: a
# proof ran on the server of the last "SP1 Metal: starting the server with SP1_METAL_TIER_SETTINGS=…"
# line before its result line ("<program>: <n> cycles — STARK …"); the server is only restarted
# between proofs. Prints nothing when the log has no proof.
sp1_settings() {
  awk '
    { gsub(/\033?\[[0-9;]*m/, "") } # colour codes, also as the miner relays them (no ESC)
    /SP1 Metal: starting the server with SP1_METAL_TIER_SETTINGS=/ {
      s = $0; sub(/.*SP1_METAL_TIER_SETTINGS=/, "", s); how = s; sub(/[ (].*$/, "", s); set = s
      sub(/^[^(]*\(/, "", how); sub(/[;)].*$/, "", how); starts++; next
    }
    /zkminer_prove_sp1[^ ]*: [a-z0-9-]+: [0-9]+ cycles/ {
      p = $0; sub(/.*zkminer_prove_sp1[^ ]*: /, "", p); sub(/:.*$/, "", p)
      a = (set == "" ? "unknown" : set); n++; list = list (n > 1 ? ", " : "") p " " a
      if (!(a in cnt)) kinds++
      cnt[a]++; last = a; lasthow = how
    }
    END {
      if (n == 0) exit
      proofs = (n == 1 ? "the 1 proof" : "all " n " proofs")
      servers = starts " server start" (starts == 1 ? "" : "s")
      if (kinds == 1 && last == "unknown")
        print "   SP1 setting: unknown for " proofs " (no \"starting the server with SP1_METAL_TIER_SETTINGS\" line in the log)"
      else if (kinds == 1)
        print "   SP1 setting: " last " for " proofs " (" servers ": " lasthow ")"
      else
        print "   SP1 settings per proof (" servers "; 2^27 is the smaller, slower setting): " list
    }' "$1"
}
sp1_proof() {
  local cdir ver mem srv rc secs short need have wait_max waited now first_secs wait_secs t1
  mem=$(sysctl -n hw.memsize)
  if [ "$mem" -lt $((24 << 30)) ]; then
    say "RESULT: RISC Zero ok; SP1 on Metal needs 24 GB of RAM or more, this Mac has $((mem >> 30)) GiB (exit 5)"; exit 5
  fi
  ver=
  for d in "$(dirname "$sp1_worker")/.." "$here/.."; do
    [ -f "$d/BUILDINFO" ] && ver=$(sed -n 's/^sp1_circuit_version=//p' "$d/BUILDINFO") && [ -n "$ver" ] && break
  done
  ver=${ver:-v6.1.0}
  cdir=${SP1_GROTH16_CIRCUIT_PATH:-$HOME/.sp1/circuits/groth16}/$ver
  if [ ! -f "$cdir/.complete" ] || [ ! -s "$cdir/groth16_pk.bin" ]; then
    say "RESULT: RISC Zero ok; SP1's Groth16 circuit $ver is not in $cdir: run the kit's install.sh --with-sp1-groth16 first (exit 7)"; exit 7
  fi
  srv=$(dirname "$sp1_worker")/sp1-gpu-server-metal
  [ -x "$srv" ] || srv=$sp1_home_server
  if "$srv" --sp1-groth16-cpu-helper --help 2>/dev/null | grep -q "Runs gnark's CPU Groth16 prover"; then
    say "== SP1: the stripped Groth16 circuit (built once: ~30 s, up to ~14 GiB; then cached)"
    if ! "$srv" --sp1-groth16-cpu-helper --prepare --build-dir "$cdir" > "$log/sp1-prepare.log" 2>&1 < /dev/null; then
      say "   building it failed:"; tail -15 "$log/sp1-prepare.log" | sed 's/^/   /'
      say "RESULT: RISC Zero ok; SP1's Groth16 preparation FAILED (exit 1; logs in $log)"; exit 1
    fi
  fi
  say "== SP1 proof: ZKMINER_SP1_METAL=1 $sp1_worker --benchmark (log $log/sp1.log)"
  # The SP1 wall is the try that ran to the end (KS1C): a refused first try and the memory wait are
  # timed and reported apart, so the wall does not grow with the wait.
  first_secs= wait_secs=
  t0=$(date +%s)
  ZKMINER_SP1_METAL=1 "$sp1_worker" --benchmark > "$log/sp1.log" 2>&1 < /dev/null; rc=$?
  # The worker's server-start rule refused for memory (it does not wait): wait for it, try once more.
  short=$(sed 's/\x1b\[[0-9;]*m//g' "$log/sp1.log" \
    | grep -oE 'not enough memory available for the SP1 Metal server now: [0-9.]+ GiB usable \(free \+ inactive\), [0-9.]+ GiB needed' | head -1)
  if [ $rc != 0 ] && [ -n "$short" ]; then
    need=$(sed -E 's/.*, ([0-9.]+) GiB needed$/\1/' <<<"$short")
    have=$(sed -E 's/.*: ([0-9.]+) GiB usable.*/\1/' <<<"$short")
    wait_max=${SMOKE_SP1_MEMORY_WAIT_SECS:-120}
    say "   the SP1 worker did not start its server: $have GiB free, $need GiB needed (its own start rule)."
    say "   Waiting up to ${wait_max} s for memory to come back (the RISC Zero proof just ended), then trying once more."
    t1=$(date +%s); first_secs=$((t1 - t0))
    waited=0
    while [ $waited -lt "$wait_max" ]; do
      now=$(sp1_available_gib)
      [ -n "$now" ] && awk -v a="$now" -v n="$need" 'BEGIN{exit !(a >= n)}' && break
      sleep 5; waited=$((waited + 5))
    done
    say "   after ${waited} s: $(sp1_available_gib) GiB free + inactive; trying again (first try's log: $log/sp1-first.log)"
    mv "$log/sp1.log" "$log/sp1-first.log"
    t0=$(date +%s); wait_secs=$((t0 - t1))
    ZKMINER_SP1_METAL=1 "$sp1_worker" --benchmark > "$log/sp1.log" 2>&1 < /dev/null; rc=$?
  fi
  secs=$(( $(date +%s) - t0 ))
  [ -z "$wait_secs" ] \
    || say "   SP1 memory wait ${wait_secs} s, after a refused first try of ${first_secs} s (neither is in the SP1 wall)"
  sed 's/\x1b\[[0-9;]*m//g' "$log/sp1.log" | grep -E '^[a-z0-9-]+ +[0-9]+ cycles|^FAILED' | sed 's/^/   /'
  sp1_settings "$log/sp1.log" | while IFS= read -r l; do say "$l"; done
  if [ $rc = 0 ] && ! grep -q '^FAILED' "$log/sp1.log" && grep -qE ' cycles ' "$log/sp1.log"; then
    say "   SP1 wall ${secs} s"
    [ -z "$(crashes | tr '\n' ' ')" ] || say "   crash reports: $(crashes | tr '\n' ' ')"
    rm -rf "$log"
    say "RESULT: ok, RISC Zero and SP1 (exit 0)"; exit 0
  fi
  say "   last lines of the log:"; sed 's/\x1b\[[0-9;]*m//g' "$log/sp1.log" | tail -15 | sed 's/^/   /'
  say "RESULT: RISC Zero ok; the SP1 benchmark FAILED (worker exit $rc; exit 1; logs in $log)"
  exit 1
}

# --- 3. one tiny proof --------------------------------------------------------------------------
if [ $proof = 0 ] || { [ $paravirtual = 1 ] && [ $try_pv = 0 ]; }; then
  [ $paravirtual = 1 ] && { say "RESULT: paravirtual device, proof skipped (exit 4; --try-paravirtual proves anyway)"; exit 4; }
  rm -rf "$log"
  say "RESULT: launch and device probe ok (--no-proof)"; exit 0
fi
g16=${RISC0_GROTH16_DIR:-${RISC0_HOME:-$HOME/.risc0}/extensions/v0.3.0-risc0-groth16}
if [ ! -s "$g16/stark_verify_final.zkey" ]; then
  say "RESULT: the risc0-groth16 component is not in $g16: run the kit's install.sh --with-groth16 first (exit 7)"
  exit 7
fi
rdir=${receipts:-$log/receipts}
mkdir -p "$rdir"
say "== proof: BENCH_ONLY=fibonacci $worker --benchmark (log $log/proof.log)"
t0=$(date +%s)
BENCH_ONLY=fibonacci ZKMINER_BENCH_RECEIPT_DIR=$rdir "$worker" --benchmark > "$log/proof.log" 2>&1 < /dev/null; rc=$?
secs=$(( $(date +%s) - t0 ))
clean() { sed 's/\x1b\[[0-9;]*m//g' "$log/proof.log"; }
clean | grep -E 'Metal device|Metal budget|PSOs in|offline Metal archives' | sed 's/^.*Z  *//; s/^/   /' | cut -c1-200
ok=0
if [ $rc = 0 ] && clean | grep -q 'fibonacci: .* cycles .* verified' && [ -s "$rdir/fibonacci.groth16.receipt" ]; then ok=1; fi
if [ $ok = 1 ] && [ -n "${STOCK_VERIFY:-}" ]; then
  if "$STOCK_VERIFY" verify "$rdir/fibonacci.groth16.receipt" "$(cat "$rdir/fibonacci.image_id")" > "$log/stock.log" 2>&1; then
    say "   independent verifier: $(grep '^STOCK' "$log/stock.log")"
  else
    say "   independent verifier REJECTED the receipt: $(grep '^STOCK' "$log/stock.log")"; ok=0
  fi
fi
cr=$(crashes | tr '\n' ' ')
[ -z "$cr" ] || say "   crash reports: $cr"
if [ $ok = 1 ]; then
  say "   $(clean | grep -o 'fibonacci: .* verified' | head -1)"
  pso=$(clean | sed -n 's/.* Metal: [0-9]* PSOs in \([0-9.]*\) s.*/\1/p' | awk '{t += $1} END {printf "%.1f", t}')
  if awk -v t="$pso" 'BEGIN{exit !(t >= 5)}'; then
    say "   wall ${secs} s, of it ${pso} s compiling the GPU pipelines (no offline archive for this Mac; later runs use macOS's shader cache)"
  else
    say "   wall ${secs} s (GPU pipelines from the offline archives or macOS's shader cache: ${pso} s)"
  fi
  [ $paravirtual = 1 ] && { say "RESULT: proof verified on a paravirtual device (exit 4: informational)"; exit 4; }
  [ $sp1 = 0 ] || sp1_proof
  rm -rf "$log"
  say "RESULT: ok (exit 0)"; exit 0
fi
if clean | grep -qE 'needs at least 16 GB|not an Apple Silicon GPU|Rosetta|no Metal device'; then
  say "   the worker refuses this Mac: $(clean | grep -oE '(this Mac has|Metal device|the Metal risc0 worker)[^"]*' | head -1)"
  [ $paravirtual = 1 ] && { say "RESULT: paravirtual device, the worker refuses it (exit 4)"; exit 4; }
  say "RESULT: the worker refuses this Mac (exit 5)"; exit 5
fi
say "   last lines of the log:"; clean | tail -15 | sed 's/^/   /'
[ $paravirtual = 1 ] && { say "RESULT: the proof failed on a paravirtual device (exit 4: informational; logs in $log)"; exit 4; }
say "RESULT: the proof FAILED (worker exit $rc; exit 1; logs in $log)"
exit 1
