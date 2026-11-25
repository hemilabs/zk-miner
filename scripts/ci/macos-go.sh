#!/usr/bin/env bash
# Installs the Go toolchain the macOS SP1 build needs (SP1 Metal port ZS7; build-macos.yml's sp1
# job). sp1-gpu-server always builds gnark-ffi's native Groth16 prover, whose build script runs
# `go build` (cgo) for libsp1gnark.a (hemilabs/sp1 PLAN errata E-W0-5; RELEASE-DEPS.md):
#
#   macos-go.sh <tools dir>
#
# Go 1.26.11, the official go1.26.11.darwin-arm64.tar.gz checked against its pinned SHA-256 (the
# value go.dev/dl lists), unpacked into <tools dir>/go: the version every Metal server build of the
# port was made and measured with (~/zkminer/env.sh on the dev Mac; go.mod asks for 1.24 or newer).
# Skipped when <tools dir>/go already holds that version. Nothing goes to the runner user's HOME:
# GOPATH (the module cache) and GOCACHE (the build cache) are under <tools dir>, GOFLAGS=-modcacherw
# keeps the module cache deletable, and GOTOOLCHAIN=local stops `go` from fetching another
# toolchain a go.mod names. In a GitHub Actions step <tools dir>/go/bin goes to GITHUB_PATH and the
# variables to GITHUB_ENV; elsewhere the export lines are printed.
set -euo pipefail
tools=${1:?usage: $0 <tools dir>}
mkdir -p "$tools"; tools=$(cd "$tools" && pwd)
die() { echo "::error::macos-go: $*" >&2; exit 1; }
sha() { shasum -a 256 "$1" | cut -d' ' -f1; }

GO_VERSION=1.26.11
GO_SHA256=e3a42e67a7a8acf450ebada2b074c7ca863000ca514907b7185b45e8f5cdff57
GO_URL=${GO_URL:-https://go.dev/dl/go$GO_VERSION.darwin-arm64.tar.gz}

[ "$(uname -s)/$(uname -m)" = Darwin/arm64 ] || die "this is $(uname -s)/$(uname -m), not an Apple Silicon Mac"
go=$tools/go/bin/go
if [ "$("$go" env GOVERSION 2>/dev/null || true)" != "go$GO_VERSION" ]; then
  echo "== Go $GO_VERSION ($GO_URL)"
  rm -rf "$tools/go" "$tools/go.tar.gz"
  curl -fsSL --connect-timeout 30 --speed-limit 102400 --speed-time 60 --retry 5 --retry-delay 5 \
    --retry-all-errors -o "$tools/go.tar.gz" "$GO_URL" || { rm -f "$tools/go.tar.gz"; die "download failed: $GO_URL"; }
  got=$(sha "$tools/go.tar.gz")
  [ "$got" = "$GO_SHA256" ] || { rm -f "$tools/go.tar.gz"; die "$GO_URL: SHA-256 $got, want $GO_SHA256"; }
  tar -xzf "$tools/go.tar.gz" -C "$tools"
  rm -f "$tools/go.tar.gz"
fi
vars=("GOPATH=$tools/gopath" "GOCACHE=$tools/go-cache" "GOFLAGS=-modcacherw" "GOTOOLCHAIN=local")
for v in "${vars[@]}"; do export "${v?}"; done
[ "$("$go" env GOVERSION)" = "go$GO_VERSION" ] || die "$go is $("$go" env GOVERSION), want go$GO_VERSION"
"$go" version
if [ -n "${GITHUB_PATH:-}" ]; then
  echo "$tools/go/bin" >> "$GITHUB_PATH"
  printf '%s\n' "${vars[@]}" >> "$GITHUB_ENV"
else
  printf 'export PATH="%s:$PATH"\n' "$tools/go/bin"
  printf 'export %s\n' "${vars[@]}"
fi
