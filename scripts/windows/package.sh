#!/usr/bin/env bash
# Assemble one vendor's Windows zip from build-windows.yml's parts, in the layout the miner runs
# from: zkminer.exe with the workers beside it (each worker's DLLs beside it too), the SP1
# server the SP1 worker installs, with `<server>-lib/` (its sp1gnark.dll among them), beside that,
# and the witness sandbox's binaries (which must import no DLL from beside them: checked below).
#
# Usage: package.sh <nvidia|amd|intel> <parts dir> <out dir>
set -euo pipefail
vendor=$1 parts=$2 out=$3

case "$vendor" in
  nvidia) server=sp1-gpu-server      risc0=cuda ;;
  amd)    server=sp1-gpu-server-hip  risc0=rocm ;;
  intel)  server=sp1-gpu-server-sycl risc0=intel ;;
  *) echo "unknown vendor $vendor" >&2; exit 2 ;;
esac

# A vendor whose builds this run skipped or lost gets no zip, rather than one without workers.
for part in "part-cli" "part-witness" "part-sp1-worker" "part-risc0-$vendor" "part-sp1-server-$vendor"; do
  if [ ! -d "$parts/$part" ]; then
    echo "::warning title=$vendor package::$part is missing; no $vendor zip"
    exit 0
  fi
done

name="zkminer-windows-$vendor-x86_64"
dir="$out/$name"
mkdir -p "$dir/LICENSES"

# Copy a part's files into the package. A file two parts both ship (the MSVC runtime) must be the
# same file in each.
merge() {
  local from=$1
  (cd "$from" && find . -type f) | while read -r f; do
    local to="$dir/${f#./}"
    if [ -e "$to" ]; then
      cmp -s "$from/$f" "$to" || { echo "$f differs between parts" >&2; exit 1; }
    else
      mkdir -p "$(dirname "$to")"
      cp "$from/$f" "$to"
    fi
  done
}

cp "$parts/part-cli/zkminer.exe" "$dir/"
merge "$parts/part-witness"
merge "$parts/part-risc0-$vendor"
merge "$parts/part-sp1-worker"
merge "$parts/part-sp1-server-$vendor"
cp LICENSE "$dir/LICENSES/zkminer-LICENSE"

test -f "$dir/$server.exe"
# Its own build of gnark's prover, in its own directory: never one beside it in ~/.sp1/bin, which
# every vendor's server shares (see bundled_server.rs).
test -f "$dir/$server-lib/sp1gnark.dll"
# The CUDA build's GPU Groth16 prover, which the worker points the server at, and the sp1gnark.dll
# beside it that it loads: without the helper the final wrap runs on gnark's CPU prover, and
# without the DLL the helper cannot start.
if [ "$vendor" = nvidia ]; then
  test -f "$dir/groth16_gpu_helper.exe"
  test -f "$dir/sp1gnark.dll"
fi
test -f "$dir/zkminer-prove-sp1.exe"
# The CPU worker: the Keccak STARK stage's CPU unit (without it no Keccak STARK job is claimed) and
# the witness executor.
test -f "$dir/zkminer-prove-risc0-cpu.exe"
# By name: the witness part ships zkminer-prove-risc0-cpu.exe, which a wildcard would also match.
test -f "$dir/zkminer-prove-risc0-$risc0.exe"
# The sandbox refuses a program that loads a DLL from its own directory (the workers' MSVC runtime
# is there): each of these must link the C runtime statically. Its win32k is off, so none may
# import a DLL that needs win32k at load either. The SP1 worker runs SP1 jobs' witness executes.
python3 scripts/windows/check_sandboxed_imports.py "$dir" zkminer-witness-builder.exe \
  zkminer-witness-broker.exe zkminer-witness-winsandbox-probe.exe zkminer-prove-risc0-cpu.exe \
  zkminer-prove-sp1.exe

(cd "$dir" && find . -type f ! -name SHA256SUMS | sort | xargs sha256sum > SHA256SUMS && cat SHA256SUMS)
(cd "$out" && zip -qr "$name.zip" "$name")
ls -l "$out/$name.zip"
