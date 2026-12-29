#!/usr/bin/env bash
# Copyright (c) 2026 Vadim Smirnov (doing business as WireSock). All rights reserved.
# SPDX-License-Identifier: BSD-3-Clause
#
# An unchanged version 1 C host against the version 2 library (stage 7.F):
#
#   sudo -E bash tests/pmtu/task7_v1_host_compat.sh --candidate FULL_SHA \
#       --base BASE_SHA --repo REPO --evidence-dir ABS_DIR
#
# The header and the C host are the BASE commit's Git objects; the library is
# the candidate's. Every Task 5 row then runs as it always has: this script
# only prepares the commit, in a private clone, that task5_ffi_conformance.sh
# builds -- the candidate's tree with those two files put back -- and checks
# that nothing else differs. The repository itself is not written.
#
# Exit: 0 every row passed, 1 a row failed, 3 the check could not be made.
set -uo pipefail

candidate="" base="" repo="" evidence=""
while [ $# -gt 0 ]; do
  [ $# -ge 2 ] || { echo "INVALID: $1 needs a value" >&2; exit 3; }
  case "$1" in
    --candidate) candidate="$2" ;;
    --base) base="$2" ;;
    --repo) repo="$2" ;;
    --evidence-dir) evidence="$2" ;;
    *) echo "INVALID: unknown argument $1" >&2; exit 3 ;;
  esac
  shift 2
done
for sha in "$candidate" "$base"; do
  printf '%s' "$sha" | grep -Eq '^[0-9a-f]{40}$' \
    || { echo "INVALID: --candidate and --base must be full commit SHAs" >&2; exit 3; }
done
case "$evidence" in /*) ;; *) echo "INVALID: --evidence-dir must be absolute" >&2; exit 3 ;; esac
if [ -e "$evidence" ] && [ -n "$(ls -A "$evidence" 2>/dev/null)" ]; then
  echo "INVALID: $evidence exists and is not empty" >&2; exit 3
fi
here="$(cd "$(dirname "$0")" && pwd)"
files="boringtun/src/wireguard_ffi.h
tests/pmtu/task5_ffi_host.c"

incomplete() { echo "INCOMPLETE: $*" >&2; exit 3; }
work="$(mktemp -d /var/tmp/task7-v1-compat-XXXXXXXX)" || exit 3
trap 'rm -rf --one-file-system -- "$work"' EXIT
trap 'exit 130' INT TERM HUP
git clone --quiet --no-local --no-checkout "$repo" "$work/repo" || incomplete "no clone of $repo"
g() { git -C "$work/repo" "$@"; }
export GIT_INDEX_FILE="$work/index"
g read-tree "$candidate" || incomplete "$candidate is not in $repo"
for f in $files; do
  blob="$(g rev-parse --verify --quiet "$base:$f")" || incomplete "$f is not in $base"
  g update-index --add --cacheinfo "100644,$blob,$f" || incomplete "cannot stage $f"
done
tree="$(g write-tree)" || incomplete "no tree"
unset GIT_INDEX_FILE
mixed="$(GIT_AUTHOR_NAME=compat GIT_AUTHOR_EMAIL=compat@example.invalid \
         GIT_COMMITTER_NAME=compat GIT_COMMITTER_EMAIL=compat@example.invalid \
         git -C "$work/repo" commit-tree "$tree" -p "$candidate" -m 'v1 caller, v2 library')" \
  || incomplete "no commit"
# Only the caller's two files may differ from the candidate.
changed="$(g diff --name-only "$candidate" "$mixed")"
[ -z "$(comm -23 <(sort <<<"$changed" | sed '/^$/d') <(sort <<<"$files"))" ] \
  || incomplete "more than the caller differs: $changed"
g update-ref refs/heads/compat "$mixed"

bash "$here/task5_ffi_conformance.sh" --candidate "$mixed" --repo "$work/repo" \
  --evidence-dir "$evidence"
status=$?
{
  echo "candidate=$candidate"
  echo "base=$base"
  echo "built=$mixed"
  echo "differs_from_candidate=$(tr '\n' ' ' <<<"$changed")"
  for f in $files; do
    echo "caller $f base_blob=$(g rev-parse "$base:$f") built_blob=$(g rev-parse "$mixed:$f")"
  done
  nm -D --defined-only "$evidence/target/debug/libboringtun.so" \
    | awk '$3 ~ /^wireguard_pmtu_/ {print "library exports", $3}' | sort
} | tee "$evidence/compat.txt"
# A library without the version 2 entry points would prove nothing here.
v2="$(grep -c 'library exports wireguard_pmtu_.*_v2$' "$evidence/compat.txt")"
[ "$v2" = 7 ] || { echo "INCOMPLETE: the library exports $v2 version 2 entry points, not 7"; exit 3; }
echo "compat exit=$status"
exit $status
