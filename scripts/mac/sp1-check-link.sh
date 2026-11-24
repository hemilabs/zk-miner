#!/bin/bash
# The minimum-macOS gate of Makefile.mac's SP1 builds (SP1 Metal port, item ZS5; hemilabs/sp1 PLAN
# erratum E-W0-9): no object linked into the binary may be built for a newer macOS than the kit's
# minimum, and the binary itself must say that minimum.
#
#     sp1-check-link.sh <min> <binary> <cargo-messages.json> [<target-dir>]
#
# <cargo-messages.json> is the stdout of the `cargo build --message-format=json-render-diagnostics`
# that produced <binary>. Cargo prints a `compiler-artifact` message for every crate and a
# `build-script-executed` message for every build script in the graph, fresh or not, so this checks
# what the binary links even when cargo relinked nothing (a rerun after a failed gate checks the
# same objects again).
#
# Why not the linker's warnings: rustc hides ld's "object file ... was built for newer 'macOS'
# version" on a successful link (the allow-by-default `linker-info` lint), so a grep of cargo's
# output never sees it. This reads the objects instead:
#   - the binary's LC_BUILD_VERSION minos must equal <min>;
#   - every .rlib and .a of the crate graph (compiler-artifact filenames: the Rust objects, and the
#     native archives rustc bundles into an rlib for `#[link(kind = "static")]` or a build script's
#     static lib) and every static library a build script links (`cargo:rustc-link-lib=static=...`
#     or a plain name that resolves to lib<name>.a in its `rustc-link-search` dirs: the cc crate's
#     archives, gnark-ffi's cgo libsp1gnark.a) is read with `otool -l`, and no member's minos
#     (LC_BUILD_VERSION) or version (LC_VERSION_MIN_MACOSX) may be newer than <min>.
# Not seen: an object handed to the linker some other way (`cargo:rustc-link-arg`, a -l in
# RUSTFLAGS); the kit's builds have none today. Proc-macro dylibs run in rustc and are not linked.
# With <target-dir>, a link-search dir outside it is reported (a target dir copied from another
# checkout links that checkout's archives; the check still reads them).
# Exit 0: all checked; 1: an object is too new, the binary's minos is wrong, a named static library
# was not found, or the messages are not those of the binary's build; 2: usage.
set -uo pipefail
[ $# -ge 3 ] && [ $# -le 4 ] || { echo "usage: sp1-check-link.sh <min> <binary> <cargo-messages.json> [<target-dir>]" >&2; exit 2; }
min=$1 bin=$2 msgs=$3 tdir=${4:-}
command -v jq >/dev/null || { echo "sp1-check-link: needs jq (/usr/bin/jq on macOS 15 and later)" >&2; exit 1; }
[ -f "$bin" ] || { echo "sp1-check-link: no binary $bin" >&2; exit 1; }
[ -f "$msgs" ] || { echo "sp1-check-link: no cargo messages $msgs" >&2; exit 1; }

# newer A B: true when version A > version B (major.minor[.patch]).
newer() { awk -v a="$1" -v b="$2" 'BEGIN { na = split(a, x, "."); nb = split(b, y, ".");
  for (i = 1; i <= 3; i++) { p = (i <= na) ? x[i] + 0 : 0; q = (i <= nb) ? y[i] + 0 : 0;
    if (p > q) exit 0; if (p < q) exit 1 } exit 1 }'; }

# Deployment targets in an object, archive or binary: one "<version> TAB <member>" line per object
# (the version first, so a member path with spaces stays whole in `read -r v member`).
versions() {
  otool -l "$1" 2>/dev/null | awk '
    /^Archive :/ { next }
    /:$/ { m = $0; sub(/:$/, "", m); next }
    $1 == "cmd" { cmd = $2; next }
    cmd == "LC_BUILD_VERSION" && $1 == "minos" { print $2 "\t" m; cmd = "" }
    cmd == "LC_VERSION_MIN_MACOSX" && $1 == "version" { print $2 "\t" m; cmd = "" }'
}

# A path with its dir resolved physically (symlinks, . and ..), for comparing two spellings of a file.
phys() { local d; d=$(cd "$(dirname "$1")" 2>/dev/null && pwd -P) || { printf '%s\n' "$1"; return; }; printf '%s/%s\n' "$d" "$(basename "$1")"; }

fail=0
# The messages must be the ones of this binary's build: cargo names it in a compiler-artifact
# message (fresh or not). An empty or foreign file (an interrupted build truncates it) would
# otherwise list no archives and pass. Compared physically: cargo prints its normalized absolute
# path, which another spelling of the same file (a symlinked or relative target dir) would miss.
want=$(phys "$bin") named=
while IFS= read -r exe; do
  [ "$(phys "$exe")" = "$want" ] && { named=1; break; }
done < <(jq -r 'select(.reason == "compiler-artifact" and .executable != null) | .executable' "$msgs" 2>/dev/null)
if [ -z "$named" ]; then
  echo "sp1-check-link: $msgs does not name $bin in a compiler-artifact message: not the messages of its build" >&2; exit 1
fi
bmin=$(versions "$bin" | awk -F'\t' 'NR == 1 { print $1 }')
if [ "$bmin" != "$min" ]; then
  echo "sp1-check-link: $bin has minos '${bmin:-none}', want $min" >&2; fail=1
fi

libs=0 objs=0 maxv=0 outside=
# check <archive> <package>: every member's deployment target.
check() {
  local v member
  while IFS=$'\t' read -r v member; do
    objs=$((objs + 1))
    newer "$v" "$maxv" && maxv=$v
    if newer "$v" "$min"; then echo "sp1-check-link: $member is built for macOS $v, newer than the minimum $min ($2)" >&2; fail=1; fi
  done < <(versions "$1")
}

# The crate graph's own archives (Rust objects, and native ones bundled into rlibs).
rlibs=0
while IFS=$'\x1f' read -r pkg f; do
  [ -f "$f" ] || { echo "sp1-check-link: $pkg: $f, named by cargo, is missing" >&2; fail=1; continue; }
  rlibs=$((rlibs + 1)); check "$f" "$pkg"
done < <(jq -r 'select(.reason == "compiler-artifact") | .package_id as $p
  | .filenames[] | select(endswith(".rlib") or endswith(".a")) | $p + "\u001f" + .' "$msgs")

# One line per build script: package id, linked libs, linked paths, split by US (0x1f), the list
# items by RS (0x1e); not tabs, which read would merge for a script that links nothing.
while IFS=$'\x1f' read -r pkg ll lp; do
  IFS=$'\x1e' read -r -a names <<<"$ll"
  IFS=$'\x1e' read -r -a dirs <<<"$lp"
  for spec in ${names[@]+"${names[@]}"}; do
    [ -n "$spec" ] || continue
    kind=; name=$spec
    case "$spec" in *=*) kind=${spec%%=*}; name=${spec#*=} ;; esac
    kind=${kind%%:*}            # static:+whole-archive -> static
    name=${name%%:*}            # name:rename -> name
    case "$kind" in ''|static) ;; *) continue ;; esac
    found=
    for d in ${dirs[@]+"${dirs[@]}"}; do
      [ -n "$d" ] || continue
      case "$d" in framework=*) continue ;; *=*) d=${d#*=} ;; esac
      if [ -f "$d/lib$name.a" ]; then found="$d/lib$name.a"; break; fi
    done
    if [ -z "$found" ]; then
      if [ "$kind" = static ]; then echo "sp1-check-link: $pkg links static $name, not found in its search dirs" >&2; fail=1; fi
      continue      # a plain name with no archive is a dylib
    fi
    libs=$((libs + 1))
    if [ -n "$tdir" ]; then
      case "$found" in "$tdir"/*) ;; *) outside="$outside $found" ;; esac
    fi
    check "$found" "$pkg"
  done
done < <(jq -r 'select(.reason == "build-script-executed")
  | [.package_id, (.linked_libs | join("\u001e")), (.linked_paths | join("\u001e"))] | join("\u001f")' "$msgs")

if [ -n "$outside" ]; then
  echo "sp1-check-link: note: archives outside $tdir were linked (a copied target dir; checked all the same):$outside" >&2
fi
if [ "$fail" = 0 ]; then
  echo "sp1-check-link: $bin minos $min; $rlibs crate archives and $libs native archives, $objs objects, none newer than $min (newest $maxv)" >&2
fi
exit $fail
