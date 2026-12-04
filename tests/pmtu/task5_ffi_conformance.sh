#!/usr/bin/env bash
# Copyright (c) 2026 Vadim Smirnov (doing business as WireSock). All rights reserved.
# SPDX-License-Identifier: BSD-3-Clause
#
# DPLPMTUD Task 5 C-host conformance on Linux.
#
#   sudo -E bash tests/pmtu/task5_ffi_conformance.sh --candidate FULL_SHA --evidence-dir /abs/dir
#        [--repo PATH] [--base BASE_SHA] [--only GROUP]
#
# --only runs one row group (development); the summary then lists every
# other required row as MISSING and the run fails, so a partial run is
# never a pass.
#
# 1. Clones the repository into the evidence directory with no line-ending
#    conversion, checks out exactly FULL_SHA and audits every tracked file's
#    bytes against its committed blob.
# 2. Builds that tree's library (ffi-bindings), the C host
#    (tests/pmtu/task5_ffi_host.c, with the documented gcc command) and an
#    old caller compiled against the BASE commit's wireguard_ffi.h; hashes
#    every binary and runs the old caller against the new library.
# 3. Creates its own namespaces A -- R -- B (veths, addresses, MTUs, routes,
#    router-local forwarding) and runs two independent host processes, each
#    with a qualified UDP socket and its own TUN, through every required row
#    (task5_ffi_conformance.py). Captures and decisions are independent of
#    the library: host JSON logs, pcaps and the inner applications' own
#    observations. Attached hosts are deadline-only: they wake at the
#    deadlines the library advertises and on events, never on a timer of
#    their own (R23 loses a first initiation on the real path to show it).
# 4. Deletes exactly the namespaces it created; logs and captures stay.
#
# Nothing outside those namespaces is changed: no host route, firewall rule,
# sysctl or interface (checked before and after). A missing tool is an
# incomplete gate and fails the run; no row is skipped as passing.
set -uo pipefail

candidate=""
evidence=""
repo=""
# The old caller's header: master before DPLPMTUD (byte-identical to the
# header at the Task 5 base de27f03f, which only the PR branch holds).
base=ea0f5f85946ed69fcb0ad2f4dadfb46a672e1c0d
only=()
while [ $# -gt 0 ]; do
  case "$1" in
    --candidate) candidate="${2:-}"; shift 2 ;;
    --evidence-dir) evidence="${2:-}"; shift 2 ;;
    --base) base="${2:-}"; shift 2 ;;
    --repo) repo="${2:-}"; shift 2 ;;
    --only) only=(--only "${2:-}"); shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
case "$evidence" in /*) ;; *) echo "--evidence-dir must be absolute" >&2; exit 2 ;; esac
if ! printf '%s' "$candidate" | grep -Eq '^[0-9a-f]{40}$'; then
  echo "--candidate must be a full commit SHA" >&2; exit 2
fi
if [ "$(id -u)" != 0 ]; then
  echo "needs root for its own network namespaces (sudo -E)" >&2; exit 2
fi
# Namespace setup needs the administrator tools wherever the caller's PATH
# leaves them out.
export PATH="$PATH:/usr/sbin:/sbin"
for tool in git cargo gcc ip tcpdump python3 sha256sum sysctl; do
  command -v "$tool" >/dev/null || { echo "INCOMPLETE: missing $tool" >&2; exit 3; }
done
[ -c /dev/net/tun ] || { echo "INCOMPLETE: no /dev/net/tun" >&2; exit 3; }
mkdir -p "$evidence"
here="$(cd "$(dirname "$0")" && pwd)"
# The repository to clone the candidate from: this checkout, unless --repo
# names another (a Git worktree checked out on another OS cannot be cloned).
repo="${repo:-$(cd "$here/../.." && pwd)}"
git -C "$repo" rev-parse --verify --quiet "$candidate^{commit}" >/dev/null   || { echo "INCOMPLETE: $candidate is not readable in $repo (use --repo)" >&2; exit 3; }
log="$evidence/harness.log"
exec > >(tee -a "$log") 2>&1
tag="t5ffi-$$"
nsa="$tag-a"; nsr="$tag-r"; nsb="$tag-b"
created=()
cleanup() {
  for ns in "${created[@]}"; do
    ip netns pids "$ns" 2>/dev/null | xargs -r kill 2>/dev/null
    sleep 0.2
    ip netns del "$ns" 2>/dev/null && echo "cleanup: deleted namespace $ns"
  done
}
trap cleanup EXIT
trap 'exit 130' INT TERM
host_state() {
  {
    ip -o link show
    ip -o addr show
    ip route show table all
    ip -6 route show table all
    sysctl net.ipv4.ip_forward net.ipv6.conf.all.forwarding
    ip netns list
  } 2>&1 | grep -v "$tag" | sed -E 's/ (qlen|link-netnsid) [0-9]+//g'
}
host_state > "$evidence/host-state-before.txt"

echo "== environment"
{
  echo "date=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "uname=$(uname -a)"
  echo "gcc=$(gcc --version | head -1)"
  echo "rustc=$(rustc +stable --version 2>&1)"
  echo "cargo=$(cargo +stable --version 2>&1)"
  echo "ip=$(ip -V 2>&1)"
  echo "tcpdump=$(tcpdump --version 2>&1 | head -1)"
  echo "python=$(python3 --version 2>&1)"
  echo "candidate=$candidate"
  echo "base_header=$base"
  echo "tag=$tag"
} | tee "$evidence/environment.txt"

echo "== isolated clone of the exact candidate"
src="$evidence/src"
rm -rf "$src"
git clone --quiet --no-local --no-checkout "$repo" "$src" || { echo "clone failed"; exit 1; }
git -C "$src" -c core.autocrlf=false -c core.eol=lf checkout --quiet --detach "$candidate" \
  || { echo "checkout failed"; exit 1; }
[ "$(git -C "$src" rev-parse HEAD)" = "$candidate" ] || { echo "HEAD is not the candidate"; exit 1; }
python3 - "$src" "$evidence/byte-audit.json" <<'PY' || { echo "byte audit failed"; exit 1; }
import hashlib, json, subprocess, sys
src, out = sys.argv[1], sys.argv[2]
tree = subprocess.run(["git", "-C", src, "ls-tree", "-r", "HEAD"], capture_output=True, text=True, check=True).stdout
bad, n = [], 0
for line in tree.splitlines():
    meta, path = line.split("\t", 1)
    mode, kind, blob = meta.split()
    if kind != "blob" or mode == "120000":
        continue
    data = open(f"{src}/{path}", "rb").read()
    got = hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()
    n += 1
    if got != blob:
        bad.append(path)
json.dump({"files": n, "mismatches": bad}, open(out, "w"), indent=1)
print(f"byte audit: {n} files, {len(bad)} mismatches")
sys.exit(1 if bad else 0)
PY
[ -z "$(git -C "$src" status --porcelain)" ] || { echo "clone is dirty"; exit 1; }

echo "== build"
export CARGO_TARGET_DIR="$evidence/target"
(cd "$src" && cargo +stable build --locked -p boringtun --no-default-features --features ffi-bindings) \
  || { echo "BUILD FAILED"; exit 1; }
lib="$CARGO_TARGET_DIR/debug/libboringtun.so"
host="$evidence/task5-ffi-host"
(cd "$src" && gcc -std=c11 -Wall -Wextra -Wpedantic -Werror tests/pmtu/task5_ffi_host.c \
  -Iboringtun/src -L"$CARGO_TARGET_DIR/debug" -Wl,-rpath,"$CARGO_TARGET_DIR/debug" -lboringtun \
  -o "$host") || { echo "HOST BUILD FAILED"; exit 1; }
mkdir -p "$evidence/base-include"
git -C "$src" show "$base:boringtun/src/wireguard_ffi.h" > "$evidence/base-include/wireguard_ffi.h"
legacy="$evidence/task5-legacy-caller"
gcc -std=c11 -Wall -Wextra -Wpedantic -Werror "$src/tests/pmtu/task5_legacy_caller.c" \
  -I"$evidence/base-include" -L"$CARGO_TARGET_DIR/debug" -Wl,-rpath,"$CARGO_TARGET_DIR/debug" \
  -lboringtun -o "$legacy" || { echo "LEGACY CALLER BUILD FAILED"; exit 1; }
{
  sha256sum "$lib" "$host" "$legacy" "$evidence/base-include/wireguard_ffi.h"
  echo "exports:"
  nm -D --defined-only "$lib" | grep -E ' T (wireguard_pmtu_|wireguard_|new_tunnel|tunnel_free)' | sort
  echo "host links:"
  nm -u "$host" | grep -E 'wireguard_pmtu_' | sort
  ldd "$host" | grep boringtun
} | tee "$evidence/identities.txt"
results="$evidence/results.jsonl"
: > "$results"
legacy_out=$("$legacy"); legacy_rc=$?
echo "$legacy_out" | tee "$evidence/legacy-caller.json"
if [ $legacy_rc -eq 0 ] && echo "$legacy_out" | grep -q '"result":"PASS"'; then r=PASS; else r=FAILED; fi
echo "{\"row\":\"R22_legacy_caller_binary_compat\",\"result\":\"$r\",\"exit\":$legacy_rc}" >> "$results"

echo "== namespaces"
for ns in "$nsa" "$nsr" "$nsb"; do
  ip netns add "$ns" || exit 1
  created+=("$ns")
  ip -n "$ns" link set lo up
done
ip link add eth0 netns "$nsa" type veth peer name ra netns "$nsr" || exit 1
ip link add rb netns "$nsr" type veth peer name eth0 netns "$nsb" || exit 1
for spec in "$nsa eth0" "$nsr ra" "$nsr rb" "$nsb eth0"; do
  set -- $spec
  ip -n "$1" link set "$2" mtu 1500 up
done
ip -n "$nsa" addr add 10.241.1.1/24 dev eth0
ip -n "$nsr" addr add 10.241.1.2/24 dev ra
ip -n "$nsr" addr add 10.241.2.1/24 dev rb
ip -n "$nsb" addr add 10.241.2.2/24 dev eth0
ip -n "$nsa" -6 addr add fd41:5:1::1/64 dev eth0 nodad
ip -n "$nsr" -6 addr add fd41:5:1::2/64 dev ra nodad
ip -n "$nsr" -6 addr add fd41:5:2::1/64 dev rb nodad
ip -n "$nsb" -6 addr add fd41:5:2::2/64 dev eth0 nodad
ip -n "$nsa" route add default via 10.241.1.2
ip -n "$nsb" route add default via 10.241.2.1
ip -n "$nsa" -6 route add default via fd41:5:1::2
ip -n "$nsb" -6 route add default via fd41:5:2::1
ip netns exec "$nsr" sysctl -q -w net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1   || { echo "INCOMPLETE: router forwarding could not be set"; exit 3; }
sleep 1
# A lab whose own paths do not work cannot qualify anything: incomplete,
# never a row result.
ip netns exec "$nsa" ping -c1 -W2 10.241.2.2 >/dev/null   || { echo "INCOMPLETE: ipv4 reachability check failed"; exit 3; }
ip netns exec "$nsa" ping -6 -c1 -W2 fd41:5:2::2 >/dev/null   || { echo "INCOMPLETE: ipv6 reachability check failed"; exit 3; }

echo "== rows"
python3 "$src/tests/pmtu/task5_ffi_conformance.py" run --evidence "$evidence" --host "$host" \
  --nsa "$nsa" --nsr "$nsr" --nsb "$nsb" "${only[@]}"
echo "orchestrator exit=$?"

echo "== summary"
python3 "$src/tests/pmtu/task5_ffi_conformance.py" summary "$results" | tee "$evidence/summary.txt"
status=${PIPESTATUS[0]}
cleanup
created=()
host_state > "$evidence/host-state-after.txt"
if diff -u "$evidence/host-state-before.txt" "$evidence/host-state-after.txt" > "$evidence/host-state.diff"; then
  echo "host state unchanged"
else
  echo "HOST STATE CHANGED"; status=1
fi
echo "harness exit=$status"
exit $status
