#!/bin/bash
# Tests scripts/mac/sp1-groth16.sh (SP1 Metal port ZS6) with small stand-in circuits served by
# file:// URLs, in a scratch SP1_GROTH16_CIRCUIT_PATH: no network, no GPU, a few seconds.
#
#   test-sp1-groth16.sh [--real]
#
# --real also checks this Mac's own install (~/.sp1/circuits/groth16/<version>) against the committed
# pins (scripts/mac/sp1-groth16-v6.1.0.sha256): about 20 s of hashing 8.4 GB.
#
# Cases: an install (files, .complete, no part or staging file left, the worker's lock file name); a
# rerun finds it installed; a torn directory (no marker) and a staging directory of a dead installer
# are replaced; a download that does not match the pins, one with an extra file and one with a member
# outside the directory are refused with nothing installed and the download removed; an interrupted
# download is resumed (curl -C -); while another process holds the worker's lock and completes the
# install, the script waits and then downloads nothing (its URL does not exist); a sums file with a
# bad line and a bad version are refused; too little free disk is refused before the download;
# `verify` and `status` on good and bad directories.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
tool=$here/sp1-groth16.sh
T=$(mktemp -d "${TMPDIR:-/tmp}/zkminer-test-sp1-groth16.XXXXXX")
trap 'rm -rf "$T"' EXIT
pass=0 fails=0
ok() { echo "PASS $*"; pass=$((pass + 1)); }
no() { echo "FAIL $*"; fails=$((fails + 1)); }
V=v6.1.0
files="Groth16Verifier.sol SP1VerifierGroth16.sol constraints.json groth16_circuit.bin groth16_pk.bin groth16_vk.bin groth16_witness.json"

mkcircuit() { # <dir>: random stand-in files
  rm -rf "$1"; mkdir -p "$1"
  local f; for f in $files; do head -c 65536 /dev/urandom > "$1/$f"; done
}
mksums() { # <circuit dir> <archive> <sums out>
  { echo "# test pins"; echo "# archive $V-groth16.tar.gz $(stat -f %z "$2")"; echo "# unpacked $((7 * 65536))"
    (cd "$1" && for f in $files; do shasum -a 256 "$f"; done); } > "$3"
}
mkarchive() { # <circuit dir> <archive>
  (cd "$1" && COPYFILE_DISABLE=1 tar -czf "$2" ./*)
}
run() { SP1_GROTH16_CIRCUIT_PATH=$B "$tool" "$@"; }
leftovers() { find "$B" -maxdepth 1 -name ".$V*" ! -name "*.zkminer-install.lock" | sed "s|^$B/||"; }

mkcircuit "$T/c"; mkarchive "$T/c" "$T/a.tar.gz"; mksums "$T/c" "$T/a.tar.gz" "$T/sums"

# 1. install, rerun
B=$T/b1
if run install $V "file://$T/a.tar.gz" "$T/sums" > "$T/o1" 2>&1 && [ -f "$B/$V/.complete" ] \
   && cmp -s "$B/$V/groth16_pk.bin" "$T/c/groth16_pk.bin" && [ -z "$(leftovers)" ] && [ -f "$B/.$V.zkminer-install.lock" ]; then
  ok "1: installs, writes .complete, leaves no part or staging file, uses the worker's lock file"
else no "1: install:"; sed 's/^/    /' "$T/o1"; fi
run install $V "file://$T/nonexistent" "$T/sums" > "$T/o2" 2>&1 && grep -q 'already installed' "$T/o2" \
  && ok "1b: a rerun finds it installed and downloads nothing" || { no "1b:"; sed 's/^/    /' "$T/o2"; }
run status $V "$T/sums" > "$T/o3" 2>&1 && ok "1c: status says installed" || { no "1c:"; cat "$T/o3"; }
run verify "$B/$V" "$T/sums" > /dev/null 2>&1 && ok "1d: verify passes" || no "1d: verify"

# 2. a torn install and dead staging dirs are replaced
B=$T/b2; mkdir -p "$B/$V" "$B/.$V.staging.99999"
echo torn > "$B/$V/groth16_pk.bin"
if run install $V "file://$T/a.tar.gz" "$T/sums" > "$T/o4" 2>&1 && grep -q 'incomplete install' "$T/o4" \
   && cmp -s "$B/$V/groth16_pk.bin" "$T/c/groth16_pk.bin" && [ -z "$(leftovers)" ]; then
  ok "2: a torn directory and a dead installer's staging dir are replaced"
else no "2:"; sed 's/^/    /' "$T/o4"; fi

# 3. downloads that do not match
refused() { # <case> <archive> <pattern>
  B=$T/b-$1
  if run install $V "file://$2" "$T/sums" > "$T/o-$1" 2>&1; then no "$1: installed"
  elif grep -qE "$3" "$T/o-$1" && [ ! -e "$B/$V" ] && [ -z "$(leftovers)" ]; then ok "$1: refused, nothing installed, download removed"
  else no "$1: refused, but:"; sed 's/^/    /' "$T/o-$1"; ls -la "$B" | sed 's/^/    /'; fi
}
cp -R "$T/c" "$T/c2"; head -c 65536 /dev/urandom > "$T/c2/groth16_pk.bin"; mkarchive "$T/c2" "$T/bad.tar.gz"
refused 3a "$T/bad.tar.gz" 'groth16_pk.bin has SHA-256'
cp -R "$T/c" "$T/c3"; echo x > "$T/c3/extra.bin"; mkarchive "$T/c3" "$T/extra.tar.gz"
refused 3b "$T/extra.tar.gz" 'files the pins do not name: extra.bin'
python3 -I - "$T/c" "$T/evil.tar.gz" <<'PY'
import os, sys, tarfile
src, out = sys.argv[1], sys.argv[2]
with tarfile.open(out, 'w:gz') as t:
    for f in sorted(os.listdir(src)):
        t.add(os.path.join(src, f), arcname=f)
    ti = tarfile.TarInfo('../escaped.bin'); data = b'x'; ti.size = 1
    import io; t.addfile(ti, io.BytesIO(data))
PY
refused 3c "$T/evil.tar.gz" 'cannot unpack|do not name|does not unpack'
[ ! -e "$T/b-3c/../escaped.bin" ] && [ ! -e "$T/escaped.bin" ] && ok "3c: the '..' member was not written outside" || no "3c: ../escaped.bin written"
printf 'not gzip' > "$T/garbage.tar.gz"
refused 3d "$T/garbage.tar.gz" 'cannot unpack'

# 4. an interrupted download is resumed
B=$T/b4; mkdir -p "$B"
head -c 20000 "$T/a.tar.gz" > "$B/.$V-groth16.tar.gz.part"
if run install $V "file://$T/a.tar.gz" "$T/sums" > "$T/o5" 2>&1 && cmp -s "$B/$V/groth16_vk.bin" "$T/c/groth16_vk.bin" && [ -z "$(leftovers)" ]; then
  ok "4: a partial download is completed (curl -C -) and installed"
else no "4:"; sed 's/^/    /' "$T/o5"; fi

# 5. the worker's lock: another holder installs meanwhile; this one waits, then downloads nothing
B=$T/b5; mkdir -p "$B"
perl -e 'use Fcntl qw(:flock); open(my $f, ">", $ARGV[0]) or die; flock($f, LOCK_EX) or die;
  sleep 3; system("cp", "-R", $ARGV[1], $ARGV[2]) == 0 or die; open(my $m, ">", "$ARGV[2]/.complete") or die; close $m; sleep 1' \
  "$B/.$V.zkminer-install.lock" "$T/c" "$B/$V" &
holder=$!
sleep 1
t0=$(date +%s)
if run install $V "file://$T/nonexistent" "$T/sums" > "$T/o6" 2>&1 && grep -q 'installed meanwhile' "$T/o6"; then
  ok "5: waits on the worker's lock ($(( $(date +%s) - t0 )) s) and takes the holder's install, no download"
else no "5:"; sed 's/^/    /' "$T/o6"; fi
wait "$holder" || true

# 6. bad inputs
B=$T/b6
printf 'nonsense line\n' > "$T/badsums"
run install $V "file://$T/a.tar.gz" "$T/badsums" > "$T/o7" 2>&1 && no "6a: a bad sums file accepted" \
  || { grep -q 'is not a sums file' "$T/o7" && ok "6a: a bad sums file is refused" || { no "6a:"; cat "$T/o7"; }; }
run install 6.1 "file://$T/a.tar.gz" "$T/sums" > "$T/o8" 2>&1 && no "6b: version 6.1 accepted" \
  || { grep -q 'is not v<major>' "$T/o8" && ok "6b: a bad version is refused" || { no "6b:"; cat "$T/o8"; }; }
B=$T/b6c
{ echo "# archive $V-groth16.tar.gz 999999999999999"; grep -v '^#' "$T/sums"; } > "$T/hugesums"
run install $V "file://$T/a.tar.gz" "$T/hugesums" > "$T/o9" 2>&1 && no "6c: no disk check" \
  || { grep -q 'GB free in' "$T/o9" && [ ! -e "$B/.$V-groth16.tar.gz.part" ] && ok "6c: too little disk is refused before the download" || { no "6c:"; cat "$T/o9"; }; }
run verify "$T/c2" "$T/sums" > /dev/null 2>&1 && no "6d: verify passed a changed file" || ok "6d: verify fails a changed file"
B=$T/b6e; run status $V "$T/sums" > /dev/null 2>&1 && no "6e: status of nothing passed" || ok "6e: status fails when not installed"

# 7. the real pins on this Mac's own install
if [ "${1:-}" = --real ]; then
  pins=$here/sp1-groth16-v6.1.0.sha256
  if SP1_GROTH16_CIRCUIT_PATH=${SP1_GROTH16_CIRCUIT_PATH:-$HOME/.sp1/circuits/groth16} "$tool" status v6.1.0 "$pins" > "$T/o10" 2>&1; then
    ok "7: this Mac's installed circuit v6.1.0 matches the committed pins ($(cat "$T/o10"))"
  else no "7: the installed circuit does not match the pins:"; sed 's/^/    /' "$T/o10"; fi
fi

echo "test-sp1-groth16: $pass passed, $fails failed"
[ $fails = 0 ]
