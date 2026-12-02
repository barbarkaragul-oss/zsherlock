#!/usr/bin/env bash
# One command for every number: fetch pinned corpora, build, test, measure, report.
# Usage: zsh-eval/run.sh [fetch lists build reference test zsh bash speed report]   (default: all)
#        zsh-eval/run.sh ztst   compare with `zsh -n` (needs zsh here, and a built candidate)
#        zsh-eval/run.sh candidate ...   rebuild only the candidate, reusing the base build
#        zsh-eval/run.sh reference speed report   time the candidate side by side (criterion 7)
# Environment: WORK (output directory), CABAL_CACHE, MEM (4g), CPUS (3),
#              REF (the build that speed compares with; default: the end of stage 2)
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); REPO=$(cd "$HERE/.." && pwd)
WORK=${WORK:-$REPO/../zsh-eval-work}
mkdir -p "$WORK/bin" "$WORK/out"; WORK=$(cd "$WORK" && pwd)
CABAL=${CABAL_CACHE:-$WORK/cabal}; mkdir -p "$CABAL"
MEM=${MEM:-4g}; CPUS=${CPUS:-3}
IMAGE=haskell:9.6.6
BASE=$(awk '$1=="base"{print $4}' "$HERE/corpus.lock")
REF=${REF:-c0c1a3b2e9c4eca8f68f1c1ede1c17eb676be55e}

need_space() {
  local free_kb; free_kb=$(df -Pk "$WORK" | awk 'NR==2{print $4}')
  [ "$free_kb" -gt 2097152 ] || { echo "less than 2 GB free, stopping" >&2; exit 1; }
}
box() { # box CPUS [docker options] -- command
  local cpus=$1; shift
  local options=(); while [ "$1" != -- ]; do options+=("$1"); shift; done; shift
  docker run --rm --memory="$MEM" --memory-swap="$MEM" --cpus="$cpus" "${options[@]}" "$IMAGE" "$@"
}
build() { # build SOURCE_DIR NAME
  need_space
  # cabal update must not run in the read-only source directory
  # The program is called shellcheck in upstream and older commits, zsherlock from the rename on
  box "$CPUS" -v "$1:/src:ro" -v "$CABAL:/root/.cabal" -v "$WORK:/work" -w /work -- bash -ec "
    cabal update > /work/out/cabal-update-$2.log 2>&1
    cd /src
    exe=\$(awk '/^executable /{print \$2; exit}' ShellCheck.cabal)
    cabal build --builddir=/work/dist-$2 exe:\$exe > /work/out/build-$2.log 2>&1
    cp \"\$(cabal list-bin --builddir=/work/dist-$2 exe:\$exe)\" /work/bin/$2" || {
      echo "build of $2 failed:" >&2
      tail -n 20 "$WORK/out/build-$2.log" "$WORK/out/cabal-update-$2.log" >&2 || true
      exit 1
    }
}

stage_fetch() { "$HERE/fetch.sh" "$WORK"; }
stage_lists() { python3 -I "$HERE/lists.py" "$WORK"; }
stage_build() {
  build "$REPO" candidate
  rm -rf "$WORK/base-src"; mkdir -p "$WORK/base-src"
  git -C "$REPO" cat-file -e "$BASE^{commit}" 2>/dev/null ||
    git -C "$REPO" fetch -q https://github.com/koalaman/shellcheck "$BASE"
  git -C "$REPO" archive "$BASE" | tar -x -C "$WORK/base-src"
  build "$WORK/base-src" base
  git -C "$REPO" rev-parse HEAD > "$WORK/out/candidate.commit"
}
stage_candidate() {
  [ -x "$WORK/bin/base" ] || { echo "no base build yet, run the build stage" >&2; exit 1; }
  build "$REPO" candidate
  git -C "$REPO" rev-parse HEAD > "$WORK/out/candidate.commit"
}
stage_test() {
  need_space
  local status=0
  box "$CPUS" -v "$REPO:/src:ro" -v "$CABAL:/root/.cabal" -v "$WORK:/work" -w /src -- \
    bash -c 'cabal test --builddir=/work/dist-candidate > /work/out/test.log 2>&1' || status=$?
  echo "$status" > "$WORK/out/tests.status"
}
stage_zsh() {
  local name
  for name in zsh-main zsh-holdout; do
    box 2 --network none -v "$HERE:/eval:ro" -v "$WORK:/work" -- \
      bash /eval/scan.sh /work/bin/candidate "/work/$name" "/work/$name.list" "/work/out/$name"
  done
}
stage_bash() {
  box "$CPUS" --network none -v "$HERE:/eval:ro" -v "$WORK:/work" -- \
    bash /eval/compare.sh /work/bash /work/bash.list /work/out
}
stage_reference() {
  rm -rf "$WORK/ref-src"; mkdir -p "$WORK/ref-src"
  git -C "$REPO" cat-file -e "$REF^{commit}" 2>/dev/null ||
    git -C "$REPO" fetch -q https://github.com/barbarkaragul-oss/shellcheck-zsh-fork "$REF"
  git -C "$REPO" archive "$REF" | tar -x -C "$WORK/ref-src"
  build "$WORK/ref-src" reference
  git -C "$REPO" rev-parse "$REF^{commit}" > "$WORK/out/reference.commit"
}
stage_speed() {
  # Runs outside Docker, one process per file, the two builds alternating file by file.
  # The heaviest zsh files need about 500 MB of memory.
  [ -x "$WORK/bin/reference" ] || { echo "no reference build yet, run the reference stage" >&2; exit 1; }
  python3 -I "$HERE/speed.py" sample "$WORK/bash.list" "$WORK/out/speed-bash.list" 1500
  python3 -I "$HERE/speed.py" ab "$WORK/out/speed-zsh-main" "$WORK/bin/reference" "-s zsh" \
    "$WORK/bin/candidate" "-s zsh" "$WORK/zsh-main" "$WORK/zsh-main.list"
  python3 -I "$HERE/speed.py" ab "$WORK/out/speed-bash" "$WORK/bin/base" "" \
    "$WORK/bin/candidate" "" "$WORK/bash" "$WORK/out/speed-bash.list"
  printf 'reference %s\ncandidate %s\nbase %s\n' "$(cat "$WORK/out/reference.commit")" \
    "$(cat "$WORK/out/candidate.commit")" "$BASE" > "$WORK/out/speed.commits"
}
stage_report() { python3 -I "$HERE/report.py" "$WORK"; }
stage_ztst() { python3 -I "$HERE/ztst.py" "$WORK"; }

stages=("$@"); [ ${#stages[@]} -gt 0 ] || stages=(fetch lists build reference test zsh bash speed report)
for stage in "${stages[@]}"; do
  echo "== $stage $(date -u +%H:%M:%S)"
  "stage_$stage"
done
