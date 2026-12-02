# Build environment of Makefile.mac's SP1 recipes (SP1 Metal port, item ZS5; hemilabs/sp1 PLAN
# errata E-W0-5 and E-W0-9). Source it from bash after env.sh:
#
#     source scripts/mac/sp1-build-env.sh [--go]
#
# It sets the minimum macOS from ZKMINER_MACOS_MIN (default 26.0, the kit's minimum,
# docs/macos-beta.md; `sdk` sets nothing) in every place a build records one, the same flags as
# hemilabs/sp1's sp1-gpu/scripts/metal-env.sh (which the server build sources) and the kit's
# scripts/ci/assemble-macos.sh:
#   - C/C++ objects of the `cc` crate (ring, blake3, mimalloc): CFLAGS/CXXFLAGS_aarch64_apple_darwin;
#   - cgo objects of gnark-ffi's Go archive (libsp1gnark.a, in the server): CGO_CFLAGS/CGO_LDFLAGS;
#   - the Rust link (LC_BUILD_VERSION minos): CARGO_TARGET_AARCH64_APPLE_DARWIN_RUSTFLAGS, with no
#     strip step (`-C strip=none`, the linker's -S instead; assemble-macos.sh says why).
# Without it, cc and cgo objects target the SDK (27.2 here) while Rust links for 11.0, which gives
# "built for newer macOS version" warnings in the link. Each flag is added once, so a kit build
# that already set the Rust flags (assemble-macos.sh) is not given them twice.
#
# With --go it also requires Go 1.24 or newer on PATH: gnark-ffi's build script runs `go build`
# (cgo, CGO_ENABLED=1) for the server's native Groth16 prover, and the server links that archive
# with the CoreFoundation and Security frameworks. zkminer-prove-sp1 itself needs no Go (its
# gnark-ffi has no `native` feature).
#
# It refuses MACOSX_DEPLOYMENT_TARGET (the kit sets the minimum through ZKMINER_MACOS_MIN only) and
# a set RUSTFLAGS (it would replace the target rustflags). The status of `source` is nonzero when it
# refused.

_zk_sp1_build_env() {
  local min="${ZKMINER_MACOS_MIN:-26.0}" flag rf want_go=0 gov
  [ "${1:-}" = --go ] && want_go=1
  if [ -n "${MACOSX_DEPLOYMENT_TARGET:-}" ]; then
    echo "sp1-build-env.sh: unset MACOSX_DEPLOYMENT_TARGET (ZKMINER_MACOS_MIN sets the minimum macOS)" >&2
    return 1
  fi
  case "$min" in
    sdk) ;;
    *[!0-9.]* | .* | *. | *.*.* | [!0-9]*)
      echo "sp1-build-env.sh: ZKMINER_MACOS_MIN must be <major>.<minor> or sdk (got '$min')" >&2
      return 1 ;;
    *.*) ;;
    *)
      echo "sp1-build-env.sh: ZKMINER_MACOS_MIN must be <major>.<minor> or sdk (got '$min')" >&2
      return 1 ;;
  esac
  export ZKMINER_MACOS_MIN="$min"
  if [ "$min" != sdk ]; then
    if [ -n "${RUSTFLAGS:-}" ]; then
      echo "sp1-build-env.sh: RUSTFLAGS is set; it would replace CARGO_TARGET_AARCH64_APPLE_DARWIN_RUSTFLAGS" >&2
      return 1
    fi
    flag="-mmacosx-version-min=$min"
    case " ${CFLAGS_aarch64_apple_darwin:-} " in *" $flag "*) ;; *)
      export CFLAGS_aarch64_apple_darwin="${CFLAGS_aarch64_apple_darwin:+$CFLAGS_aarch64_apple_darwin }$flag" ;;
    esac
    case " ${CXXFLAGS_aarch64_apple_darwin:-} " in *" $flag "*) ;; *)
      export CXXFLAGS_aarch64_apple_darwin="${CXXFLAGS_aarch64_apple_darwin:+$CXXFLAGS_aarch64_apple_darwin }$flag" ;;
    esac
    # Go's defaults for these are "-g -O2"; setting them replaces the defaults, so keep them.
    case " ${CGO_CFLAGS:-} " in *" $flag "*) ;; *)
      export CGO_CFLAGS="${CGO_CFLAGS:--g -O2} $flag" ;;
    esac
    case " ${CGO_LDFLAGS:-} " in *" $flag "*) ;; *)
      export CGO_LDFLAGS="${CGO_LDFLAGS:--g -O2} $flag" ;;
    esac
    rf="-C strip=none -C link-arg=-Wl,-S -C link-arg=$flag"
    case " ${CARGO_TARGET_AARCH64_APPLE_DARWIN_RUSTFLAGS:-} " in *" link-arg=$flag "*) ;; *)
      export CARGO_TARGET_AARCH64_APPLE_DARWIN_RUSTFLAGS="${CARGO_TARGET_AARCH64_APPLE_DARWIN_RUSTFLAGS:+$CARGO_TARGET_AARCH64_APPLE_DARWIN_RUSTFLAGS }$rf" ;;
    esac
  fi
  if [ "$want_go" = 1 ]; then
    gov=$(go version 2>/dev/null | sed -n 's/^go version go\([0-9]*\)\.\([0-9]*\).*/\1 \2/p')
    if [ -z "$gov" ] || [ "${gov% *}" -lt 1 ] || { [ "${gov% *}" -eq 1 ] && [ "${gov#* }" -lt 24 ]; }; then
      echo "sp1-build-env.sh: Go 1.24 or newer is not on PATH ($(go version 2>/dev/null || echo 'no go')); the SP1 server's gnark-ffi runs \`go build\` (RELEASE-DEPS.md)" >&2
      return 1
    fi
    # A reproducible gnark-ffi Go archive (libsp1gnark.a, linked into the server;
    # docs/metal-port-notes/SP1-KS1C-REPRO.md): -trimpath keeps the GOROOT and GOPATH paths out of
    # it (GOROOT follows the build HOME through env.sh), and ZERO_AR_DATE=1 keeps the ar/ranlib time
    # out of the archive and so out of Go's build ID. gnark-ffi's build.rs runs `go build` with this
    # environment; it reruns only when its Go sources change, so a rebuild with other settings needs
    # a fresh server target dir.
    case " ${GOFLAGS:-} " in *" -trimpath "*) ;; *)
      export GOFLAGS="${GOFLAGS:+$GOFLAGS }-trimpath" ;;
    esac
    export ZERO_AR_DATE=1
  fi
  echo "sp1-build-env.sh: minimum macOS $min${gov:+, $(go version | awk '{print $3}')}" >&2
}
if _zk_sp1_build_env "$@"; then unset -f _zk_sp1_build_env; else unset -f _zk_sp1_build_env; false; fi
