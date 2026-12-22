#!/usr/bin/env bash
# Copyright (c) 2026 Vadim Smirnov (doing business as WireSock). All rights reserved.
# SPDX-License-Identifier: BSD-3-Clause
#
# DPLPMTUD stage 7.L (Linux OS hints), stage 7.I (configured inner echo) and
# stage 7.R (configured responder) matrix, Linux lab wrapper. Stage 7.I adds
# the unchanged peers, stage 7.R the pinned amneziawg-go and the test service:
#   --stage echo ... --awg-go AWG_GO --awg31-go AWG31_GO --old-boringtun OLD_BT_CLI
#   --stage responder ... --awg-go AWG_GO --awg31-go AWG31_GO \
#       --responder tests/pmtu/task7_responder.py
#
#   sudo -E bash tests/pmtu/task7_matrix.sh --stage hints --candidate FULL_SHA #        --base BASE_SHA --repo REPO --scenarios tests/pmtu/task7_scenarios.json #        --evidence-dir ABS_DIR --work-dir ABS_DIR
#
# Bounded lab setup and cleanup only; every verdict comes from
# task7_matrix.py, whose exit status this script returns unchanged:
# 0 every mandatory cell, Q-L question and named test passed, 1 a proven
# failure, 3 missing prerequisites, coverage or invalid input. A changed
# host network state turns any result into 3: such a run qualifies nothing.
# The work directory must be new or empty local storage (ext4): the
# error-queue probe, the candidate export and the build trees live there.
#
# It runs only in the dedicated, approved disposable lab. Every namespace
# and UAPI socket directory the run creates is recorded in the evidence
# directory as it is created, and exactly those are removed on exit, error
# or signal; a directory is removed only while it is still the one recorded
# (device and inode). Device children publish UAPI sockets only in that
# directory from a private mount namespace: the host's /var/run/wireguard
# and /var/run/amneziawg are never written or created
# (task6_lab.private_uapi). The snapshot compares those directories' own
# nodes as well as their entries.
# Nothing else is enumerated or deleted, no host module is loaded, and no
# host route, firewall rule, sysctl or interface is changed (compared before
# and after).
set -uo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
args=("$@")
evidence=""
work=""
while [ $# -gt 0 ]; do
  case "$1" in
    --evidence-dir|--work-dir)
      # A missing operand would leave `shift 2` failing and the loop stuck.
      [ $# -ge 2 ] || { echo "INVALID: $1 needs a directory" >&2; exit 3; }
      if [ "$1" = --evidence-dir ]; then evidence="$2"; else work="$2"; fi
      shift 2 ;;
    *) shift ;;
  esac
done
for d in "$evidence" "$work"; do
  case "$d" in /*) ;; *) echo "INVALID: --evidence-dir and --work-dir must be absolute" >&2; exit 3 ;; esac
  if [ -e "$d" ] && [ -n "$(ls -A "$d" 2>/dev/null)" ]; then
    echo "INVALID: $d exists and is not empty" >&2; exit 3
  fi
done
if [ "$(id -u)" != 0 ]; then
  echo "INCOMPLETE: the lab needs root for its own namespaces (sudo -E)" >&2; exit 3
fi
export PATH="$PATH:/usr/sbin:/sbin"
for tool in git cargo ip nft tcpdump python3 ping sha256sum tar unshare mount stat; do
  command -v "$tool" >/dev/null || { echo "INCOMPLETE: missing $tool" >&2; exit 3; }
done
[ -c /dev/net/tun ] || { echo "INCOMPLETE: no /dev/net/tun" >&2; exit 3; }
mkdir -p "$evidence" "$work"
log="$evidence/harness.log"
exec > >(tee -a "$log") 2>&1

host_state() {
  {
    ip -o link show
    ip -o addr show
    ip route show table all
    ip -6 route show table all
    sysctl net.ipv4.ip_forward net.ipv6.conf.all.forwarding
    nft -s list ruleset 2>&1 | sha256sum
    ip netns list
    uapi_state /var/run/wireguard /var/run/amneziawg
  } 2>&1 | sed -E 's/ (qlen|link-netnsid) [0-9]+//g'
}
# The host UAPI directories themselves -- absent, a directory, a link with
# its target, anything else, each with its identity and owner -- and every
# entry under a directory (socket, alias link with its target, anything
# else) with its inode, owner and mode. No time field: a routine access is
# no change; a directory or entry created, removed, replaced or retargeted
# is one.
uapi_state() {
  local d
  for d in "$@"; do
    if [ -L "$d" ]; then
      echo "node $d link $(stat -c '%d:%i %u:%g' -- "$d") -> $(readlink -- "$d")"
    elif [ -d "$d" ]; then
      echo "node $d dir $(stat -c '%d:%i %u:%g %a' -- "$d")"
      find "$d" -mindepth 1 -printf 'entry %p %y %i %U:%G %m %l\n' 2>&1 | sort
    elif [ -e "$d" ]; then
      echo "node $d other $(stat -c '%F %d:%i %u:%g %a' -- "$d")"
    else
      echo "node $d absent"
    fi
  done
  return 0
}
# The run's final disposition, once cleanup ran and both snapshots exist:
# the host verdict, then a record of that completed check bound to this
# run's results.json by hash (final-cleanup.json, written atomically), which
# the offline evaluator requires for a qualification PASS. A run interrupted
# before this point leaves no record. $1 the evidence directory, $2 the
# matrix's own exit; returns the final status.
final_disposition() {
  local status="$2" host=unchanged
  if ! host_verdict "$1/host-state-before.txt" "$1/host-state-after.txt" "$1/host-state.diff"; then
    host=changed
    status=3
  fi
  python3 -B -c '
import hashlib, json, os, sys
ev, matrix, final, host = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), sys.argv[4]
def digest(name):
    try:
        with open(os.path.join(ev, name), "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()
    except OSError:
        return None
rec = {"schema": 1, "completed": True, "host_state": host, "matrix_exit": matrix,
       "harness_exit": final, "results_sha256": digest("results.json"),
       "before_sha256": digest("host-state-before.txt"),
       "after_sha256": digest("host-state-after.txt")}
tmp = os.path.join(ev, "final-cleanup.json.tmp")
with open(tmp, "w") as f:
    json.dump(rec, f, indent=1, sort_keys=True)
os.replace(tmp, os.path.join(ev, "final-cleanup.json"))
' "$1" "$2" "$status" "$host" || { echo "INCOMPLETE: the final host check could not be recorded"; status=3; }
  case "$status" in
    0) echo "QUALIFICATION: PASS (every mandatory cell, and the final host check)" ;;
    *) echo "QUALIFICATION: no full PASS (harness exit $status)" ;;
  esac
  return "$status"
}
# 0 when the before and after snapshots are identical; otherwise 3, which
# turns any result into INCOMPLETE: such a run qualifies nothing. The
# difference is written to $3.
host_verdict() {
  if diff -u "$1" "$2" > "$3"; then
    echo "host state unchanged"
    return 0
  fi
  echo "HOST STATE CHANGED: this run qualifies nothing"
  return 3
}
cleanup() {
  if [ -f "$evidence/namespaces.txt" ]; then
    while read -r ns; do
      [ -n "$ns" ] || continue
      ip netns pids "$ns" 2>/dev/null | xargs -r kill -9 2>/dev/null
      ip netns del "$ns" 2>/dev/null && echo "cleanup: deleted namespace $ns"
    done < "$evidence/namespaces.txt"
  fi
  # This run's own UAPI directories only: still a directory named t6uapi-*
  # with the recorded identity and holding the recorded token (an inode
  # number alone can be reused), else left alone (removed earlier, or since
  # taken by something else). rm does not follow the links inside.
  if [ -f "$evidence/uapi-dirs.txt" ]; then
    while read -r dir ident token; do
      [ -n "$dir" ] && [ -n "$token" ] || continue
      case "$(basename -- "$dir")" in t6uapi-*) ;; *) echo "cleanup: $dir is not a run directory; left alone"; continue ;; esac
      mark="$dir/.t6uapi-owner"
      if [ -d "$dir" ] && [ ! -L "$dir" ] && [ "$(stat -c '%d:%i' -- "$dir")" = "$ident" ] \
         && [ -f "$mark" ] && [ ! -L "$mark" ] && [ "$(cat -- "$mark")" = "$token" ]; then
        rm -rf --one-file-system -- "$dir" && echo "cleanup: removed $dir"
      else
        echo "cleanup: $dir is absent or not this run's; left alone"
      fi
    done < "$evidence/uapi-dirs.txt"
  fi
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP

host_state > "$evidence/host-state-before.txt"
{
  echo "date=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "uname=$(uname -a)"
  echo "rustc=$(rustc +stable --version 2>&1)"
  echo "cargo=$(cargo +stable --version 2>&1)"
  echo "ip=$(ip -V 2>&1)"
  echo "nft=$(nft --version 2>&1)"
  echo "tcpdump=$(tcpdump --version 2>&1 | head -1)"
  echo "python=$(python3 --version 2>&1)"
  echo "work_fs=$(stat -f -c %T "$work")"
  echo "harness_sha256=$(sha256sum "$here/task7_matrix.py" "$here/task7_lab.py" "$here/task7_errqueue_probe.py" "$here/task7_echo.py" "$here/task7_echo_lab.py" "$here/task7_responder_stage.py" "$here/task7_responder_lab.py" "$here/task7_responder.py" "$here/task7_vectors.py" "$here/task7_matrix.sh" "$here/task6_lab.py" "$here/task6_pcap.py" | tr '\n' ' ')"
} | tee "$evidence/environment.txt"

python3 -B "$here/task7_matrix.py" --run "${args[@]}"
status=$?
echo "matrix exit=$status"
cleanup
host_state > "$evidence/host-state-after.txt"
final_disposition "$evidence" "$status"
status=$?
echo "harness exit=$status"
exit $status
