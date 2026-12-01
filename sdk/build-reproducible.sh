#!/bin/sh
# Builds the SDK workspace's modules reproducibly: locked dependencies, the pinned toolchain
# (rust-toolchain.toml, checked), the pinned target features, every host path remapped, and nothing
# from the environment that could swap the compiler, wrap it, or change the flags or the profile; so
# the bytes (and the builderId = sha256 of them) do not depend on the host. Then it puts every module
# through the runner's own pre-pass. Extra arguments go to cargo, e.g. `-p latest-block` or
# `--target-dir DIR`. The modules land in target/wasm32-unknown-unknown/release/ (or under DIR).
#
# The pre-pass runs `zkminer-builder-check`: $ZKMINER_BUILDER_CHECK if set, else built from the
# zkminer repository this directory sits in.
set -eu
cd "$(dirname "$0")"

# The commit of the toolchain rust-toolchain.toml names (rustc 1.97.1, 2026-07-14).
pinned_commit=8bab26f4f68e0e26f0bb7960be334d5b520ea452
pinned_release=$(sed -n 's/^channel *= *"\(.*\)"$/\1/p' rust-toolchain.toml)

# Nothing in the environment chooses the toolchain, the compiler, a wrapper, the flags or the
# profile. (An empty RUSTC_WRAPPER also overrides a wrapper set in a cargo config file.)
unset RUSTUP_TOOLCHAIN RUSTC RUSTDOC RUSTFLAGS CARGO_BUILD_RUSTFLAGS CARGO_ENCODED_RUSTFLAGS \
    CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUSTFLAGS CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_LINKER \
    CARGO_BUILD_TARGET CARGO_INCREMENTAL CARGO_BUILD_INCREMENTAL
for v in $(env | sed -n 's/^\(CARGO_PROFILE_[A-Za-z0-9_]*\)=.*/\1/p; s/^\(CARGO_BUILD_RUSTC[A-Za-z0-9_]*\)=.*/\1/p'); do
    unset "$v"
done
export RUSTC_WRAPPER= RUSTC_WORKSPACE_WRAPPER=

# The pinned toolchain, and cargo uses exactly the rustc checked here.
rustc_bin=$(rustup which rustc 2>/dev/null || command -v rustc)
info=$("$rustc_bin" -vV)
release=$(printf '%s\n' "$info" | sed -n 's/^release: //p')
commit=$(printf '%s\n' "$info" | sed -n 's/^commit-hash: //p')
if [ "$release" != "$pinned_release" ] || [ "$commit" != "$pinned_commit" ]; then
    echo "build-reproducible.sh: $rustc_bin is rustc $release ($commit); the pinned toolchain is" \
        "$pinned_release ($pinned_commit)" >&2
    exit 1
fi
cargo_release=$(cargo -V | cut -d' ' -f2)
if [ "$cargo_release" != "$pinned_release" ]; then
    echo "build-reproducible.sh: cargo is $cargo_release; the pinned toolchain is $pinned_release" >&2
    exit 1
fi
export RUSTC="$rustc_bin"

# The complete flag list. CARGO_ENCODED_RUSTFLAGS replaces every other source of rustflags (config
# files included), so the target features of .cargo/config.toml are repeated here, followed by
# --remap-path-prefix for every host path that can reach a module through panic locations: the
# toolchain's rust-src, the cargo home (registry dependencies) and this directory.
sysroot=$("$rustc_bin" --print sysroot)
cargo_home=${CARGO_HOME:-$HOME/.cargo}
sep=$(printf '\037')
CARGO_ENCODED_RUSTFLAGS="-C${sep}target-cpu=mvp${sep}-C${sep}target-feature=+bulk-memory,+multivalue,+mutable-globals,+nontrapping-fptoint,+reference-types,+sign-ext,-simd128,-relaxed-simd,-tail-call,-extended-const"
case "$(uname -s)" in
MINGW* | MSYS* | CYGWIN*)
    # Windows (git-bash). rustc sees Windows paths, and after a remapped prefix it joins the rest
    # with '\', so a prefix remap alone would leave '/cargo\registry\…\lib.rs' in panic locations.
    # Every source file of the build is therefore remapped whole, to the path a Linux build embeds,
    # through an argument file (no length limit). This makes a build reproducible between Windows
    # hosts and checkouts; it is not byte-identical to a Linux build (cargo hashes path dependencies'
    # paths with the host's separator into their metadata).
    win() { cygpath -w "$1"; }
    sdk_w=$(win "$PWD")
    cargo_home_w=$(win "$cargo_home")
    CARGO_ENCODED_RUSTFLAGS="$CARGO_ENCODED_RUSTFLAGS${sep}--remap-path-prefix=$sysroot\\lib\\rustlib\\src\\rust=/rustc/$commit"
    CARGO_ENCODED_RUSTFLAGS="$CARGO_ENCODED_RUSTFLAGS${sep}--remap-path-prefix=$cargo_home_w=/cargo"
    CARGO_ENCODED_RUSTFLAGS="$CARGO_ENCODED_RUSTFLAGS${sep}--remap-path-prefix=$sdk_w=/sdk"
    remaps=$(mktemp)
    # This SDK's sources: as cargo passes them (relative to the workspace) and absolute; `-L`
    # follows the `reference` junction (git checks the symlink out as one on Windows).
    find -L . -name target -prune -o -name '*.rs' -print | sed 's#^\./##' | while IFS= read -r rel; do
        printf '%s\n' "--remap-path-prefix=$(printf '%s' "$rel" | tr '/' '\\')=$rel"
        printf '%s\n' "--remap-path-prefix=$sdk_w\\$(printf '%s' "$rel" | tr '/' '\\')=/sdk/$rel"
    done >>"$remaps"
    # Registry dependencies: every package directory under the cargo home.
    cargo metadata --locked --format-version 1 --filter-platform wasm32-unknown-unknown \
        | grep -o '"manifest_path":"[^"]*"' | sed 's/"manifest_path":"//; s/"$//; s#\\\\#/#g' \
        | while IFS= read -r manifest; do
            dir=$(cygpath -u "$(dirname "$manifest")")
            case "$dir" in "$(cygpath -u "$cargo_home")"/*) ;; *) continue ;; esac
            find "$dir" -name target -prune -o -name '*.rs' -print
        done | sort -u | while IFS= read -r f; do
            rel=${f#"$(cygpath -u "$cargo_home")"/}
            printf '%s\n' "--remap-path-prefix=$(win "$f")=/cargo/$rel"
        done >>"$remaps"
    # Named by its content, so that cargo, which compares the flags and not the file, rebuilds
    # whenever the list changes.
    argfile="$(cygpath -u "${TMP:-/tmp}")/zkminer-sdk-remaps-$(cksum <"$remaps" | cut -d' ' -f1).args"
    mv "$remaps" "$argfile"
    CARGO_ENCODED_RUSTFLAGS="$CARGO_ENCODED_RUSTFLAGS${sep}@$(win "$argfile")"
    ;;
*)
    CARGO_ENCODED_RUSTFLAGS="$CARGO_ENCODED_RUSTFLAGS${sep}--remap-path-prefix=$sysroot/lib/rustlib/src/rust=/rustc/$commit"
    CARGO_ENCODED_RUSTFLAGS="$CARGO_ENCODED_RUSTFLAGS${sep}--remap-path-prefix=$cargo_home=/cargo"
    CARGO_ENCODED_RUSTFLAGS="$CARGO_ENCODED_RUSTFLAGS${sep}--remap-path-prefix=$PWD=/sdk"
    ;;
esac
export CARGO_ENCODED_RUSTFLAGS

messages=$(mktemp)
trap 'rm -f "$messages"' EXIT
cargo build --locked --release --target wasm32-unknown-unknown --message-format=json-render-diagnostics "$@" >"$messages"
modules=$(sed -n 's/.*"filenames":\["\([^"]*\.wasm\)".*/\1/p' "$messages")
if [ -z "$modules" ]; then
    echo "build-reproducible.sh: cargo built no .wasm module" >&2
    exit 1
fi

# The runner's pre-pass, on every module (with the host's own flags: none of the above applies).
check() {
    if [ -n "${ZKMINER_BUILDER_CHECK:-}" ]; then
        "$ZKMINER_BUILDER_CHECK" "$@"
    elif [ -f ../crates/zkminer-witness-builder/Cargo.toml ]; then
        (cd .. && env -u CARGO_ENCODED_RUSTFLAGS -u RUSTC -u RUSTC_WRAPPER -u RUSTC_WORKSPACE_WRAPPER \
            cargo run --locked --release --quiet -p zkminer-witness-builder --bin zkminer-builder-check -- "$@")
    else
        echo "build-reproducible.sh: set ZKMINER_BUILDER_CHECK to a zkminer-builder-check binary" >&2
        return 2
    fi
}
# One argument per line of cargo's output (paths may hold spaces, not newlines).
old_ifs=$IFS
IFS='
'
# shellcheck disable=SC2086
set -- $modules
IFS=$old_ifs
check "$@"
