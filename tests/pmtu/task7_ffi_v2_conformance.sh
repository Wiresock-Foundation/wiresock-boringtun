#!/usr/bin/env bash
# Copyright (c) 2026 Vadim Smirnov (doing business as WireSock). All rights reserved.
# SPDX-License-Identifier: BSD-3-Clause
#
# Version 2 PMTU FFI conformance (stage 7.F), Linux lab wrapper:
#
#   sudo -E bash tests/pmtu/task7_ffi_v2_conformance.sh --candidate FULL_SHA \
#       --base BASE_SHA --repo REPO --host V2_HOST --host-abi v2 \
#       --features hints,echo,responder \
#       --scenarios tests/pmtu/task7_ffi_v2_scenarios.json --awg-go AWG_GO \
#       --responder tests/pmtu/task7_responder.py --evidence-dir ABS_DIR
#
# Bounded lab setup and cleanup only; every verdict comes from
# task7_ffi_v2_conformance.py, whose exit status this script returns: 0 every
# mandatory instance passed, 1 a proven failure, 3 missing or invalid
# qualification. A changed host network state turns any result into 3.
#
# It runs only in the approved disposable lab, under the rules of
# task7_matrix.sh, whose own functions take the host snapshots, remove
# exactly what this run recorded and write the final record. The build tree
# and the disposable secrets live in a new directory of /var/tmp, removed at
# the end; nothing secret is written to the evidence directory.
set -uo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
args=("$@")
evidence=""
while [ $# -gt 0 ]; do
  case "$1" in
    --evidence-dir)
      [ $# -ge 2 ] || { echo "INVALID: $1 needs a directory" >&2; exit 3; }
      evidence="$2"; shift 2 ;;
    --work-dir) echo "INVALID: this script makes its own work directory" >&2; exit 3 ;;
    *) shift ;;
  esac
done
case "$evidence" in /*) ;; *) echo "INVALID: --evidence-dir must be absolute" >&2; exit 3 ;; esac
if [ -e "$evidence" ] && [ -n "$(ls -A "$evidence" 2>/dev/null)" ]; then
  echo "INVALID: $evidence exists and is not empty" >&2; exit 3
fi
if [ "$(id -u)" != 0 ]; then
  echo "INCOMPLETE: the lab needs root for its own namespaces (sudo -E)" >&2; exit 3
fi
export PATH="$PATH:/usr/sbin:/sbin"
for tool in git cargo gcc go readelf ip nft tcpdump python3 ping sha256sum tar unshare mount stat; do
  command -v "$tool" >/dev/null || { echo "INCOMPLETE: missing $tool" >&2; exit 3; }
done
[ -c /dev/net/tun ] || { echo "INCOMPLETE: no /dev/net/tun" >&2; exit 3; }
for f in host_state uapi_state final_disposition host_verdict cleanup; do
  eval "$(sed -n "/^$f() {\$/,/^}\$/p" "$here/task7_matrix.sh")"
  declare -F "$f" >/dev/null || { echo "INCOMPLETE: task7_matrix.sh has no $f" >&2; exit 3; }
done
mkdir -p "$evidence"
work="$(mktemp -d /var/tmp/task7-ffi-v2-XXXXXXXX)" || exit 3
log="$evidence/harness.log"
exec > >(tee -a "$log") 2>&1
finish() {
  cleanup
  # Only the directory this run made.
  case "$work" in /var/tmp/task7-ffi-v2-*) rm -rf --one-file-system -- "$work" ;; esac
}
trap finish EXIT
trap 'exit 130' INT TERM HUP

host_state > "$evidence/host-state-before.txt"
{
  echo "date=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "uname=$(uname -a)"
  echo "rustc=$(rustc +stable --version 2>&1)"
  echo "cargo=$(cargo +stable --version 2>&1)"
  echo "gcc=$(gcc --version 2>&1 | head -1)"
  echo "ip=$(ip -V 2>&1)"
  echo "nft=$(nft --version 2>&1)"
  echo "tcpdump=$(tcpdump --version 2>&1 | head -1)"
  echo "python=$(python3 --version 2>&1)"
  echo "work_fs=$(stat -f -c %T "$work")"
} | tee "$evidence/environment.txt"

python3 -B "$here/task7_ffi_v2_conformance.py" --run "${args[@]}" --work-dir "$work"
status=$?
echo "conformance exit=$status"
finish
host_state > "$evidence/host-state-after.txt"
final_disposition "$evidence" "$status"
status=$?
echo "harness exit=$status"
exit $status
