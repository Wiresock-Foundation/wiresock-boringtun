# DPLPMTUD qualification (plan Task 6)

Status: the plan Task 6 integration, robustness and qualification matrix for the approved R3 contract (`docs/superpowers/specs/2026-10-30-dplpmtud-wire-contract.md`). **DPLPMTUD stays disabled by default.** Nothing here enables it, changes a default, or approves a release or rollout. The independent protocol/security review of this work and the owner's rollout decision are still **pending**. Each supported cell below is a measured observation for one exact source revision, kernel, socket profile and lab, not a general platform promise.

Operator documentation for each surface: [Linux Device](DPLPMTUD_DEVICE.md), [owning C API](DPLPMTUD_FFI.md), [inner-packet handling](DPLPMTUD_INNER.md).

## Support table

| Surface | Status | Evidence |
| --- | --- | --- |
| Linux CLI (`boringtun-cli` Device), direct UDP, IPv4 and IPv6, shared and connected qualified sockets | **Measured** on the Task 6 lab (Ubuntu 24.04 on WSL2, kernel 6.18), for the profiles listed under *Known limitations* | `tests/pmtu/task6_matrix.sh`, real-kernel rows T6-01, T6-03..T6-06, T6-09, T6-12, T6-13, T6-15 |
| Linux C host (`wireguard_pmtu_*_v1`), direct UDP | **Measured** by the retained Task 5 conformance suite on the same lab | `tests/pmtu/task5_ffi_conformance.sh` |
| Windows i686 and x86_64 (FFI) | **Unqualified.** Rust 1.75 library builds and portable tests only; no approved isolated Windows host lab | build and portable gates |
| macOS | **Unqualified.** The Device owner is Linux-only (the `pmtu_*` keys are refused elsewhere); no host evidence | none |
| SOCKS, TCP, relays, UDP GSO/GRO, jumbograms, receiver reassembly | **Unsupported for E.** A transport that fragments, splits or reassembles cannot qualify; the qualified socket factory refuses such settings | T6-09 negative controls |
| R and I tiers (one-sided responders, inner echo), OS/ICMP error-queue hints as evidence | **Deferred** to plan Task 7 | `DEFERRED_TASK7` cells |
| JNI | Guards only: attached tunnels refuse JNI driving (error 20); driving an attached tunnel from Java is unsupported | `tests/pmtu/task5_jni_guard.sh` |

The matrix exits 0 only when every mandatory initial-Linux cell passes. Its per-platform table always lists Windows and macOS as unqualified, whatever Linux shows.

## How the matrix runs

```bash
# Validate the scenario manifest (no network, no claim):
python3 tests/pmtu/task6_matrix.py --validate --scenarios tests/pmtu/task6_scenarios.json
# Harness unit tests (no root):
python3 -B -m unittest discover -s tests -p test_pmtu_task6_harness.py
# In-process Device scenarios (no root):
cargo +stable test --locked -p boringtun --lib --no-default-features \
  --features device,ffi-bindings,mock-instant task6_ -- --test-threads=1 --nocapture
# The whole matrix, only in the approved disposable Linux lab, as root:
bash tests/pmtu/task6_matrix.sh --candidate FULL_SHA --base BASE_SHA --repo REPO \
  --scenarios tests/pmtu/task6_scenarios.json --evidence-dir ABS_DIR --work-dir ABS_DIR2 \
  --platform linux --all --awg-go AMNEZIAWG_GO --awg31-go PINNED_AMNEZIAWG_GO_V3_1
```

- `tests/pmtu/task6_scenarios.json` (schema 1) maps every row of the plan's integration matrix to rows T6-01..T6-18 or to Task 7, and binds every cell to one exactly named test, lab scenario or retained script with explicit bounds. It declares intent only; a cell's outcome comes from observations.
- In-process cells (`device::integration_tests::pmtu`) run two production Devices end to end (UAPI, TUN, receive, timer, due and writable handlers, qualified sockets) without root, joined by a loopback relay that is the network. The relay forwards whole datagrams, drops anything above its per-direction ceiling silently (every outer ICMP blocked), applies scripted or seeded loss, duplication, reordering and replay, and logs every datagram's length and verdict independently of product state. One manual process clock drives the profile's real 16/30/600-second timers in steps of at most one second.
- Real-kernel cells run the candidate `boringtun-cli` processes on their own TUNs in namespaces A -- R -- B that the run creates and deletes. R forwards with every ICMP/ICMPv6 error dropped (neighbor discovery and echo allowed). Each datagram is judged three ways: from the UAPI status the product reports, from router captures decoded by `tests/pmtu/task6_pcap.py` (standard library only, no product code), and from the receiving application's own log and hashes.
- Retained gates (`task4_socket_smoke.sh`, `task5_ffi_conformance.sh`, the WG/AWG interoperability scripts) run against the same exact candidate.
- Exit 0 means every mandatory initial-Linux cell passed; 1 a proven failure; 3 missing prerequisites, coverage or invalid input, a changed host network state, or a partial (`--only`) selection. A missing oracle, a missing capture or zero selected tests is never a pass.

## Operating guidance

**Opt in, per peer.** Default is `pmtu_policy=disabled` and existing behavior. `endpoint_preferred` tries E with a remote BoringTun that also opts in and, when E is unavailable, falls back only to an explicitly configured finite `pmtu_fallback_u` (tier `l`, state `local_fallback`, no confirmed U). `endpoint_required` never falls back: application data waits, per direction, for that direction's confirmation. Keys, units and status lines: [DPLPMTUD_DEVICE.md](DPLPMTUD_DEVICE.md); C hosts: [DPLPMTUD_FFI.md](DPLPMTUD_FFI.md).

**Units.** U is the complete BoringTun UDP payload including any AWG S4 prefix; outer packet = U + 28 (IPv4) or U + 48 (IPv6). The inner MTU the peer can carry is U - 32 - S4. With standard headers a 1500/1420/1280 path is U 1472/1392/1252 (IPv4) and 1452/1372/1232 (IPv6).

**Reading status.** `pmtu_confirmed_u` is set only from this peer's own authenticated, size-matched probe acknowledgments and is never a remote peer's inbound observation; `pmtu_operational_u` is the cap actually applied. `capability` (negotiating), `base` and `search` are provisional; `complete` means the search ended with less than one 8-byte step left; `recovery` follows a lost confirmation. `capability_unconfirmed` is silence (a legacy or disabled peer, or every acknowledgment lost) and differs from `unsupported_version`. A fallback never raises the cap a path already ran under: a peer that had provisionally used base 1200 and then falls back to a configured 1300 runs at 1200.

**Timing.** With the default profile and a timely scheduler, discovery on a quiet path finishes in at most 37 accepted requests and 37 x (16 s + 1 s + RTT); observed searches took 6 s (1500 path) to about 316 s (IPv6 1280 path). A path that shrinks under a confirmed size is clamped within 82 s and revalidated at base at once; the search above base resumes at the raise deadline of the last completed search (600..660 s), and a path that grows is searched again by the same deadline. **Discovery continues only while the application writes at least once per T (16 s)**: see finding T6-F1.

**Source feedback.** A Device sends ICMP fragmentation-needed or ICMPv6 Packet Too Big toward an oversized packet's source from the TUN interface's own address. On Linux the receiving stack drops a packet whose source is a local address unless the TUN accepts local sources (`net.ipv4.conf.<tun>.accept_local=1`, with reverse-path filtering relaxed for that interface); the lab sets this inside its namespaces only. Without TUN facts (a descriptor handed to the Device) feedback is suppressed and counted, never guessed.

**Disable and roll back.** `pmtu_policy=disabled` for the peer restores legacy behavior at once (owned outputs canceled, retained input released, the qualified connected socket closed); a later opt-in starts a fresh negotiation. A latched stop (`pmtu_stopped`) clears only through that disable and a fresh opt-in. There is no global switch to roll back: removing the per-peer keys from configuration and restarting, or sending the disable section, is the rollback. A C host destroys its context, which detaches and restores legacy calls.

## Known limitations and findings

The Task 6 run found the following in accepted code. They are recorded here and in the Task 6 report for separate, bounded repair decisions; Task 6 did not change product behavior.

- **T6-F1 (liveness, Task 1 controller / R3 section 6 wording).** When the 16 s readiness handoff after a base confirmation lapses without an application write, the controller treats the peer as idle at once, whatever its 30 s application-idle deadline says. An application that writes every 17..29 s therefore never searches above base, and each later write re-runs a base probe. Safe (the cap stays at base) but discovery and overhead suffer.
- **T6-F2 (availability, Task 1 controller + Task 4 Device + Task 5 FFI owner).** The capability request is sized to the largest mandatory datagram instead of the fixed CAP_REQ size. A profile whose initiation (148 + S1) or response (92 + S2) is larger than 160 + S4 -- for example AmneziaWG 1.x profiles with S1 > 12 + S4 -- never negotiates E: every attempt is refused locally (`encode_refused`), preferred then falls back and required blocks. Measured boundary: S1 = 12, S4 = 0 negotiates; S1 = 13 does not.
- **T6-F3 (fairness, Task 5 FFI owner / shared admission).** FFI contexts receive initiation grants in the order a host polls them; unlike the Device's first-come-first-served order, the library does not arbitrate between contexts. The budgets themselves hold exactly. With 2000 contexts, a 10/s budget and every demand ending at its 9T activation deadline, 1448 grants existed. A host that rotated its starting context spread them over 1440 contexts, a seeded random order over 1080, and a host that served contexts in the same fixed order every round over only 729: the first contexts finished capability and base while the rest got nothing before their demand ended. Which contexts progress under budget pressure is therefore the host's choice. This is reported for a decision, not repaired here.
- The plan's quantitative bounds hold under its stated assumptions (no rekey, timely ticks, no deferral). Real-network runs report latency and deferral separately; 1000 peers cannot all be confirmed at 10 probes per second, and evidence then expires rather than being extended.

## Review and rollout gates

- Independent protocol/security and implementation review of Task 6: pending.
- Owner rollout/release decision: pending. No deployment has been enabled.
- Release intent stays schema 1, minor, base 0.8.0, version 0.9.0 for the full DPLPMTUD stack; it grants no release permission.
