#!/usr/bin/env bash
# The SP1 fork build check (hemilabs/sp1 sp1-gpu/docs/metal-port/C1.md; Metal port plan item C1,
# owner decision X7): every change on the fork's Metal branch ships to the CUDA, HIP and SYCL users
# on Linux and Windows too, so at each wave gate, and before Cargo.lock is moved to a new fork
# commit, the fork's sp1-gpu-server must still build for them in this repository's own builds:
#
#   Linux, Docker (Dockerfile.build):  dist-sp1-server (CUDA), dist-sp1-server-hip, dist-sp1-server-sycl
#   Windows (build-windows.yml):       sp1-server-windows, for nvidia (CUDA), amd (HIP), intel (SYCL)
#
# Each builds the commit with exactly the recipe a release uses; only the commit (and, for a local
# checkout, the repository it is fetched from) differs from Cargo.lock's.
#
#   sp1-fork-check.sh [options] linux    the three Docker builds here, from a local checkout: nothing
#                                        is pushed. Needs Docker with buildx; an x86_64 Linux host
#                                        (each is a release build: hours for CUDA and SYCL).
#   sp1-fork-check.sh [options] ci       the same three on GitHub (build-docker.yml) plus the Windows
#                                        builds (build-windows.yml, sp1_server_only), for a commit
#                                        already in a repository GitHub can fetch. Prints the `gh`
#                                        commands; --dispatch runs them.
#
# Options:
#   --fork DIR       the hemilabs/sp1 checkout (linux; ci uses it only to resolve --rev). Default: $SP1_FORK.
#   --rev REV        the commit, as anything `git rev-parse` takes in --fork, or 40 hex digits. Default: HEAD.
#   --only LIST      backends, comma-separated, from cuda,hip,sycl. Default: all three.
#   --out DIR        linux: logs, the extracted binaries and summary.txt. Default:
#                    ./sp1-fork-check/<first 12 digits of the commit>.
#   --work DIR       linux: where the bare git repository handed to Docker is kept between runs.
#                    Default: ${XDG_CACHE_HOME:-$HOME/.cache}/zkminer-sp1-fork-check.
#   --build-arg A=B  linux: passed to every `docker buildx build` (e.g. SP1_CUDA_ARCHS=89 for a quicker,
#                    partial check; the gate itself uses the defaults). Repeatable.
#   --git URL        ci: the repository holding the commit. Default: https://github.com/hemilabs/sp1.
#   --repo O/N       ci: the zk-miner repository to dispatch in. Default: hemilabs/zk-miner.
#   --ref REF        ci: the zk-miner branch to dispatch on; it must have these workflows' sp1_server_*
#                    inputs. Default: the current branch here. build-windows.yml cancels a run already in
#                    progress on the same branch.
#   --dispatch       ci: run the `gh workflow run` commands instead of printing them.
#   --prepare-only   linux: make the snapshot repository (below) and stop; no Docker needed.
#   --dry-run        print every command instead of running it (no Docker, git writes or gh needed).
#
# Exit status: 0 when every build asked for passed (linux) or was dispatched or printed (ci); 1 when
# one failed; 2 for a usage or setup error.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
repo_root=$(cd "$here/../.." && pwd)

usage() { sed -n '2,/^set -euo/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//' >&2; exit 2; }
die() { echo "sp1-fork-check: $*" >&2; exit 2; }

fork=${SP1_FORK:-}
rev=HEAD
only=cuda,hip,sycl
out=
work=${XDG_CACHE_HOME:-$HOME/.cache}/zkminer-sp1-fork-check
git_url=
gh_repo=hemilabs/zk-miner
gh_ref=
dispatch=false
dry=false
prepare_only=false
extra=()
modes=()
while [ $# -gt 0 ]; do
  case "$1" in
    --fork) fork=${2:?}; shift 2 ;;
    --rev) rev=${2:?}; shift 2 ;;
    --only) only=${2:?}; shift 2 ;;
    --out) out=${2:?}; shift 2 ;;
    --work) work=${2:?}; shift 2 ;;
    --build-arg) extra+=(--build-arg "${2:?}"); shift 2 ;;
    --git) git_url=${2:?}; shift 2 ;;
    --repo) gh_repo=${2:?}; shift 2 ;;
    --ref) gh_ref=${2:?}; shift 2 ;;
    --dispatch) dispatch=true; shift ;;
    --dry-run) dry=true; shift ;;
    --prepare-only) prepare_only=true; shift ;;
    -h|--help) usage ;;
    linux|ci) modes+=("$1"); shift ;;
    *) echo "sp1-fork-check: unknown argument: $1" >&2; usage ;;
  esac
done
[ ${#modes[@]} -gt 0 ] || usage

# Backend -> Docker target, the binary it exports, and the Windows vendor input.
target_of() { case "$1" in cuda) echo dist-sp1-server ;; hip) echo dist-sp1-server-hip ;; sycl) echo dist-sp1-server-sycl ;; esac; }
binary_of() { case "$1" in cuda) echo sp1-gpu-server ;; hip) echo sp1-gpu-server-hip ;; sycl) echo sp1-gpu-server-sycl ;; esac; }
vendor_of() { case "$1" in cuda) echo nvidia ;; hip) echo amd ;; sycl) echo intel ;; esac; }
backends=()
IFS=, read -r -a asked <<< "$only"
for b in "${asked[@]}"; do
  case "$b" in cuda|hip|sycl) backends+=("$b") ;; *) die "--only: unknown backend '$b' (cuda, hip, sycl)" ;; esac
done
[ ${#backends[@]} -gt 0 ] || die "--only names no backend"
want() { local b; for b in "${backends[@]}"; do [ "$b" = "$1" ] && return 0; done; return 1; }

sha256_of() { { sha256sum "$1" 2>/dev/null || shasum -a 256 "$1"; } | cut -d' ' -f1; }

# Prints a command, quoted so it can be pasted, then runs it unless --dry-run.
run() {
  printf '+'; printf ' %q' "$@"; printf '\n'
  $dry || "$@"
}

# The commit, as 40 hex digits.
sha=
if printf '%s\n' "$rev" | grep -qx '[0-9a-f]\{40\}'; then
  sha=$rev
elif [ -n "$fork" ]; then
  sha=$(git -C "$fork" rev-parse --verify --quiet "$rev^{commit}") || die "--rev $rev: not a commit in $fork"
else
  die "--rev $rev is not 40 hex digits: name the checkout with --fork (or SP1_FORK)"
fi
echo "sp1-fork-check: hemilabs/sp1 commit $sha (--rev $rev)"

check_linux() {
  [ -n "$fork" ] || die "linux: name the hemilabs/sp1 checkout with --fork (or SP1_FORK)"
  git -C "$fork" cat-file -e "$sha^{commit}" 2>/dev/null || die "linux: $sha is not in $fork"
  if [ "$rev" = HEAD ] && [ -n "$(git -C "$fork" status --porcelain --untracked-files=no)" ]; then
    echo "sp1-fork-check: note: $fork has uncommitted changes; only the commit is built" >&2
  fi
  if ! $dry && ! $prepare_only; then
    command -v docker > /dev/null || die "linux: no docker on PATH"
    docker buildx version > /dev/null 2>&1 || die "linux: docker has no buildx"
    case "$(uname -s)/$(uname -m)" in
      Linux/x86_64) ;;
      *) echo "sp1-fork-check: note: $(uname -s)/$(uname -m) builds linux/amd64 under emulation, many times slower than an x86_64 Linux host" >&2 ;;
    esac
  fi
  out=${out:-$PWD/sp1-fork-check/${sha:0:12}}

  # The commit's tree, in a bare repository that becomes the sp1-fork build context, which the
  # server stages mount at /sp1-fork: cargo fetches it from file:///sp1-fork/sp1.git as it fetches
  # GitHub's otherwise. It holds one parentless commit of exactly that tree (the "snapshot"), not the
  # history: checkouts are often shallow, which cargo cannot fetch from, and the history is not
  # built. The snapshot's name is a function of the commit's (fixed identity and date), and it is
  # the commit the built server records (`--capabilities`); summary.txt gives both.
  local mirror=$work/sp1.git tree objects snap
  tree=$(git -C "$fork" rev-parse --verify "$sha^{tree}")
  objects=$(git -C "$fork" rev-parse --path-format=absolute --git-common-dir)/objects
  run mkdir -p "$work"
  [ -d "$mirror" ] || run git init --quiet --bare "$mirror"
  if $dry; then
    snap=SNAPSHOT
    echo "+ (borrow $objects; commit tree $tree as $mirror's sp1-fork-check; repack self-contained)"
  else
    printf '%s\n' "$objects" > "$mirror/objects/info/alternates"
    snap=$(GIT_AUTHOR_NAME=sp1-fork-check GIT_AUTHOR_EMAIL=sp1-fork-check@localhost \
      GIT_COMMITTER_NAME=sp1-fork-check GIT_COMMITTER_EMAIL=sp1-fork-check@localhost \
      GIT_AUTHOR_DATE='1970-01-01T00:00:00Z' GIT_COMMITTER_DATE='1970-01-01T00:00:00Z' \
      git -C "$mirror" commit-tree "$tree" -m "sp1-fork-check snapshot of hemilabs/sp1 $sha")
    git -C "$mirror" update-ref refs/heads/sp1-fork-check "$snap"
    git -C "$mirror" symbolic-ref HEAD refs/heads/sp1-fork-check
    # Every object the snapshot needs, copied in (repack without -l takes the borrowed ones), the
    # previous snapshots dropped; then no more borrowing, so Docker gets all it needs.
    git -C "$mirror" repack -a -d -q
    rm "$mirror/objects/info/alternates"
    git -C "$mirror" fsck --connectivity-only --no-dangling --no-progress "$snap" \
      || die "linux: the snapshot repository $mirror is incomplete"
  fi
  if $prepare_only; then
    echo "sp1-fork-check: $mirror holds $sha as the snapshot commit $snap (tree $tree)"
    return 0
  fi

  local b target bin start secs status summary=$out/summary.txt.new
  run mkdir -p "$out"
  $dry && summary=/dev/stdout
  {
    echo "sp1-fork-check linux $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "hemilabs/sp1 commit: $sha (--rev $rev, from $fork)"
    echo "built as the snapshot commit $snap (the same tree, $tree)"
    echo "zk-miner: $(git -C "$repo_root" rev-parse HEAD 2>/dev/null || echo unknown) ($(git -C "$repo_root" rev-parse --abbrev-ref HEAD 2>/dev/null || echo unknown))"
    echo "extra build args: ${extra[*]+${extra[*]}}"
  } > "$summary"
  for b in "${backends[@]}"; do
    target=$(target_of "$b")
    bin=$(binary_of "$b")
    echo "::group::$target ($b)"
    start=$(date +%s)
    status=pass
    cmd=(docker buildx build -f Dockerfile.build --platform linux/amd64 --progress plain
      --target "$target"
      --build-context "sp1-fork=$work"
      --build-arg SP1_SERVER_GIT=file:///sp1-fork/sp1.git
      --build-arg "SP1_SERVER_REV=$snap"
      ${extra[@]+"${extra[@]}"}
      --output "type=local,dest=$out/$target" .)
    if $dry; then
      (cd "$repo_root" && run "${cmd[@]}")
    elif ! (cd "$repo_root" && run "${cmd[@]}") > "$out/$target.log" 2>&1; then
      status=fail
    elif [ ! -s "$out/$target/$bin" ]; then
      status="fail (no $bin in the output)"
    fi
    secs=$(( $(date +%s) - start ))
    echo "::endgroup::"
    if $dry; then
      continue
    fi
    if [ "$status" = pass ]; then
      echo "$target: pass in ${secs}s, sha256 $(sha256_of "$out/$target/$bin")" | tee -a "$summary"
    else
      rc=1
      echo "$target: $status after ${secs}s; log: $out/$target.log" | tee -a "$summary"
      tail -n 30 "$out/$target.log" >&2 || true
    fi
  done
  $dry && return 0
  mv "$summary" "$out/summary.txt"
  echo "sp1-fork-check: summary in $out/summary.txt"
}

check_ci() {
  local url=${git_url:-https://github.com/hemilabs/sp1}
  local ref=${gh_ref:-$(git -C "$repo_root" rev-parse --abbrev-ref HEAD)}
  [ "$ref" != HEAD ] || die "ci: this checkout is on no branch: name one with --ref"
  if $dispatch && ! $dry; then
    command -v gh > /dev/null || die "ci: no gh on PATH"
    # GitHub must be able to fetch the commit: check it is there when it is a GitHub repository.
    case "$url" in
      https://github.com/*)
        local slug=${url#https://github.com/}
        slug=${slug%.git}
        gh api "repos/$slug/commits/$sha" --jq .sha > /dev/null 2>&1 \
          || die "ci: $sha is not in $url (push it first: the workflows fetch it from there)"
        ;;
    esac
  fi
  local gitarg=()
  [ -z "$git_url" ] || gitarg=(-f "sp1_server_git=$git_url")
  local targets=() b
  for b in "${backends[@]}"; do targets+=("$(target_of "$b")"); done
  local docker=(gh workflow run build-docker.yml --repo "$gh_repo" --ref "$ref"
    -f "targets=${targets[*]}" -f "sp1_server_rev=$sha" ${gitarg[@]+"${gitarg[@]}"})
  local windows=(gh workflow run build-windows.yml --repo "$gh_repo" --ref "$ref"
    -f sp1_server_only=true -f "sp1_server_rev=$sha" ${gitarg[@]+"${gitarg[@]}"})
  for b in cuda hip sycl; do
    if want "$b"; then windows+=(-f "build_$(vendor_of "$b")=true"); else windows+=(-f "build_$(vendor_of "$b")=false"); fi
  done
  if $dispatch && ! $dry; then
    run "${docker[@]}"
    run "${windows[@]}"
    echo "sp1-fork-check: dispatched; follow them with: gh run list --repo $gh_repo --branch $ref --limit 4"
  else
    echo "sp1-fork-check: the CI builds (run with --dispatch, after $sha is in $url and $ref has these workflows):"
    printf ' '; printf ' %q' "${docker[@]}"; printf '\n'
    printf ' '; printf ' %q' "${windows[@]}"; printf '\n'
  fi
}

# rc: 1 once a linux build failed (check_linux sets it and goes on to the next build).
rc=0
for mode in "${modes[@]}"; do
  case "$mode" in
    linux) check_linux ;;
    ci) check_ci ;;
  esac
done
exit $rc
