#!/usr/bin/env bash
# Copyright (c) 2026 Vadim Smirnov (doing business as WireSock). All rights reserved.
# SPDX-License-Identifier: BSD-3-Clause
#
# DPLPMTUD Task 4 isolated real-socket qualification smoke.
#
#   sudo -E bash tests/pmtu/task4_socket_smoke.sh --evidence-dir /abs/dir
#
# Runs ONLY inside network namespaces this invocation creates and deletes:
# A -- R -- B, with its own addresses, veths, MTUs, routes, namespace-local
# forwarding sysctls and captures. Nothing outside those namespaces is read
# for configuration or changed: no host route, firewall rule, sysctl or TUN.
# Cleanup deletes exactly the namespaces created here (veths go with them).
#
# For IPv4 and IPv6, and for the production qualified shared (unconnected)
# and connected sockets, it:
#   1. primes a smaller kernel PMTU in A toward B through an isolated
#      bottleneck (R's B-side link at 1280), proves the cache took effect
#      (`ip route get` shows mtu 1280, and a PMTUDISC_DO control send of a
#      larger datagram is refused locally), then restores the link to 1500
#      without clearing A's cached estimate and proves it is still stale;
#   2. runs the one authorized ignored Rust test,
#      device::pmtu_socket::tests::pmtu_socket_namespace_smoke, which uses
#      the production qualified-socket factory and single-attempt send
#      boundary, to send the exact candidate U (the local-interface ceiling),
#      a candidate above the stale cache, and one byte above the local
#      interface ceiling (which must be refused, never fragmented);
#   3. captures at B and independently decodes the capture and the receiver
#      lengths: every accepted send arrives as one whole UDP datagram of the
#      same length, with no IPv4 fragment and no IPv6 Fragment header.
# A legacy (default-policy) socket is run once per family as a contrast.
# Unavailable combinations are recorded as unavailable, never as passing.
set -uo pipefail

evidence=""
while [ $# -gt 0 ]; do
  case "$1" in
    --evidence-dir)
      # A missing operand would leave `shift 2` failing and the loop stuck.
      [ $# -ge 2 ] || { echo "--evidence-dir needs a directory" >&2; exit 2; }
      evidence="$2"; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
case "$evidence" in
  /*) ;;
  *) echo "--evidence-dir must be an absolute path" >&2; exit 2 ;;
esac
if [ "$(id -u)" != 0 ]; then
  echo "this harness needs root for its own network namespaces (sudo -E)" >&2
  exit 2
fi
mkdir -p "$evidence"
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
py="$here/task4_socket_smoke.py"
tag="dplpmtud-task4-$$"
nsa="$tag-a"; nsr="$tag-r"; nsb="$tag-b"
log="$evidence/harness.log"
results="$evidence/results.jsonl"
: > "$results"
exec > >(tee -a "$log") 2>&1

created=()
cleanup() {
  for ns in "${created[@]}"; do
    ip netns pids "$ns" 2>/dev/null | xargs -r kill 2>/dev/null
    ip netns del "$ns" 2>/dev/null && echo "cleanup: deleted namespace $ns"
  done
}
# An interrupt exits, and the exit runs the cleanup exactly once.
trap cleanup EXIT
trap 'exit 130' INT TERM

step() { echo "+ $*"; "$@"; local rc=$?; echo "  exit=$rc"; return $rc; }
in_a() { ip netns exec "$nsa" "$@"; }
in_r() { ip netns exec "$nsr" "$@"; }
in_b() { ip netns exec "$nsb" "$@"; }

echo "== environment"
{
  echo "date=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "uname=$(uname -a)"
  echo "ip=$(ip -V 2>&1)"
  echo "tcpdump=$(tcpdump --version 2>&1 | head -1)"
  echo "python=$(python3 --version 2>&1)"
  echo "rustc=$(rustc +stable --version 2>&1)"
  echo "cargo=$(cargo +stable --version 2>&1)"
  echo "head=$(git -C "$repo" rev-parse HEAD 2>&1)"
  echo "dirty=$(git -C "$repo" status --porcelain | wc -l)"
  echo "tag=$tag"
} | tee "$evidence/environment.txt"

echo "== build the exact candidate's test binary"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$evidence/target}"
build_json="$evidence/build.json"
step cargo +stable test --locked -p boringtun --lib --no-default-features --features device \
  --no-run --message-format=json --manifest-path "$repo/Cargo.toml" > "$build_json" || {
  echo "BUILD FAILED"; exit 1; }
bin=$(python3 "$py" testbin "$build_json") || { echo "no test binary in build output"; exit 1; }
echo "binary=$bin sha256=$(sha256sum "$bin" | cut -d' ' -f1)" | tee -a "$evidence/environment.txt"

echo "== namespaces"
for ns in "$nsa" "$nsr" "$nsb"; do
  step ip netns add "$ns" || exit 1
  created+=("$ns")
  ip -n "$ns" link set lo up
done
# Each veth end is created directly inside its namespace (the names only
# need to be unique there, and are limited to 15 bytes); none ever exists in
# the namespace this script was started from.
step ip link add eth0 netns "$nsa" type veth peer name ra netns "$nsr" || exit 1
step ip link add rb netns "$nsr" type veth peer name eth0 netns "$nsb" || exit 1
for spec in "$nsa eth0" "$nsr ra" "$nsr rb" "$nsb eth0"; do
  set -- $spec
  ip -n "$1" link set "$2" mtu 1500 up
done
ip -n "$nsa" addr add 10.231.1.1/24 dev eth0
ip -n "$nsr" addr add 10.231.1.2/24 dev ra
ip -n "$nsr" addr add 10.231.2.1/24 dev rb
ip -n "$nsb" addr add 10.231.2.2/24 dev eth0
ip -n "$nsa" -6 addr add fd31:4:1::1/64 dev eth0 nodad
ip -n "$nsr" -6 addr add fd31:4:1::2/64 dev ra nodad
ip -n "$nsr" -6 addr add fd31:4:2::1/64 dev rb nodad
ip -n "$nsb" -6 addr add fd31:4:2::2/64 dev eth0 nodad
ip -n "$nsa" route add default via 10.231.1.2
ip -n "$nsb" route add default via 10.231.2.1
ip -n "$nsa" -6 route add default via fd31:4:1::2
ip -n "$nsb" -6 route add default via fd31:4:2::1
# Namespace-local forwarding on the router only.
in_r sysctl -q -w net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
sleep 1
step in_a ping -c1 -W2 10.231.2.2 >/dev/null || echo "ipv4 reachability check failed"
step in_a ping -6 -c1 -W2 fd31:4:2::2 >/dev/null || echo "ipv6 reachability check failed"

run_family() {
  local fam="$1" dst="$2" hdr="$3"
  local port=39000
  local exact=$((1500 - hdr - 8))
  local above_stale=1400
  local over=$((exact + 1))
  echo "== family $fam: exact U $exact, above-stale U $above_stale, over-interface U $over"

  # 1. Prime a smaller PMTU through the bottleneck, then restore it.
  ip -n "$nsr" link set rb mtu 1280
  in_b python3 "$py" sink --bind "$dst" --port 38999 --seconds 3 > /dev/null &
  local prime_sink=$!
  sleep 0.5
  step in_a python3 "$py" prime --dst "$dst" --port 38999 --size 1400 | tee "$evidence/$fam-prime.json"
  # A specific PID: a bare `wait` would also wait for the logging `tee`.
  wait "$prime_sink"
  ip -n "$nsa" route get "$dst" | tee "$evidence/$fam-route-primed.txt"
  if ! grep -q "mtu 1280" "$evidence/$fam-route-primed.txt"; then
    echo "{\"family\":\"$fam\",\"check\":\"cache_primed\",\"result\":\"FAILED\"}" >> "$results"
    echo "cache priming did not take effect for $fam"
    return 1
  fi
  ip -n "$nsr" link set rb mtu 1500
  ip -n "$nsa" route get "$dst" | tee "$evidence/$fam-route-restored.txt"
  step in_a python3 "$py" control --dst "$dst" --port 38999 --size "$above_stale" \
    | tee "$evidence/$fam-control.json"
  if grep -q "mtu 1280" "$evidence/$fam-route-restored.txt" \
     && grep -q '"result": "emsgsize"' "$evidence/$fam-control.json"; then
    echo "{\"family\":\"$fam\",\"check\":\"cache_still_stale\",\"result\":\"PASS\"}" >> "$results"
  else
    echo "{\"family\":\"$fam\",\"check\":\"cache_still_stale\",\"result\":\"FAILED\"}" >> "$results"
    return 1
  fi

  # 2/3. Qualified shared, qualified connected, and a legacy contrast.
  for mode in shared connected legacy; do
    port=$((port + 1))
    local pcap="$evidence/$fam-$mode.pcap"
    # Started with `ip netns exec` directly, not through a shell function,
    # so `$!` is the capture's own PID and this mode's capture really ends.
    ip netns exec "$nsb" tcpdump -i eth0 -n -s 0 -U -w "$pcap" \
      "udp port $port or (ip[6:2] & 0x3fff != 0) or (ip6 and ip6[6] == 44)" \
      > "$evidence/$fam-$mode.tcpdump.txt" 2>&1 &
    local tpid=$!
    ip netns exec "$nsb" python3 "$py" sink --bind "$dst" --port "$port" --seconds 4 \
      > "$evidence/$fam-$mode.received.json" &
    local spid=$!
    sleep 1
    local sizes expect
    if [ "$mode" = legacy ]; then
      sizes="$above_stale"; expect="sent"
    else
      sizes="$exact,$above_stale,$over"; expect="sent,sent,emsgsize"
    fi
    step in_a env BORINGTUN_PMTU_SMOKE_NETNS="$tag" PMTU_SMOKE_MODE="$mode" \
      PMTU_SMOKE_REMOTE="$(python3 "$py" sockaddr "$dst" "$port")" \
      PMTU_SMOKE_SIZES="$sizes" PMTU_SMOKE_EXPECT="$expect" \
      "$bin" device::pmtu_socket::tests::pmtu_socket_namespace_smoke \
      --ignored --exact --test-threads=1 --nocapture > "$evidence/$fam-$mode.rust.log" 2>&1
    local rc=$?
    echo "rust test exit=$rc"
    wait "$spid"
    sleep 0.5
    kill "$tpid" 2>/dev/null; wait "$tpid" 2>/dev/null
    python3 "$py" verify --family "$fam" --mode "$mode" --port "$port" --rust-exit "$rc" \
      --rust-log "$evidence/$fam-$mode.rust.log" \
      --received "$evidence/$fam-$mode.received.json" --pcap "$pcap" \
      --sizes "$sizes" --expect "$expect" | tee -a "$results"
  done
}

run_family ipv4 10.231.2.2 20 || echo "ipv4 family incomplete"
run_family ipv6 fd31:4:2::2 40 || echo "ipv6 family incomplete"

echo "== summary"
python3 "$py" summary "$results" | tee "$evidence/summary.txt"
status=$?
echo "harness exit=$status"
exit $status
