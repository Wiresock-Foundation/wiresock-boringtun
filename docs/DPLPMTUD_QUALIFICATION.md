# DPLPMTUD qualification (plan Task 6)

Status: the plan Task 6 integration, robustness and qualification matrix for the approved R3 contract (`docs/superpowers/specs/2026-10-30-dplpmtud-wire-contract.md`). **DPLPMTUD stays disabled by default.** Nothing here enables it or changes a default: each deployment opts in per peer or per tunnel. Each supported cell below is a measured observation for one exact source revision, kernel, socket profile and lab, not a general platform promise.

Operator documentation for each surface: [Linux Device](DPLPMTUD_DEVICE.md), [owning C API](DPLPMTUD_FFI.md), [inner-packet handling](DPLPMTUD_INNER.md).

## Support table

| Surface | Status | Evidence |
| --- | --- | --- |
| Linux CLI (`boringtun-cli` Device), direct UDP, IPv4 and IPv6, shared and connected qualified sockets | **Measured** on the Task 6 lab with the plain WireGuard profile only; see *Measured scope* below for the exact environment and what the AWG evidence covers | `tests/pmtu/task6_matrix.sh`, real-kernel rows T6-01, T6-03..T6-06, T6-09, T6-12, T6-13, T6-15 |
| Linux C host (`wireguard_pmtu_*_v1`), direct UDP | **Measured** by the retained Task 5 conformance suite on the same lab | `tests/pmtu/task5_ffi_conformance.sh` |
| Windows i686 and x86_64 (FFI) | **Unqualified.** Rust 1.75 library builds and portable tests only; no approved isolated Windows host lab | build and portable gates |
| macOS | **Unqualified.** The Device owner is Linux-only (the `pmtu_*` keys are refused elsewhere); no host evidence | none |
| SOCKS, TCP, relays, UDP GSO/GRO, jumbograms, receiver reassembly | **Unsupported for E.** A transport that fragments, splits or reassembles cannot qualify; the qualified socket factory refuses such settings | T6-09 negative controls |
| Linux OS size hints (`pmtu_os_hints=on`), IPv4, qualified connected sockets | **Stage 7.L**: measured only by the stage runner's record for one exact candidate (see *Stage 7.L* below); bounded hints, never delivery evidence | `tests/pmtu/task7_matrix.sh --stage hints` |
| Linux OS size hints over IPv6; shared sockets; C host hint reports | **Rejected / excluded**: IPv6 reports are `unqualified_family` until a 7.0 amendment; shared sockets never carry the option; the C host route is stage 7.F | stage 7.L cells and Device tests |
| R and I tiers (one-sided responders, inner echo) | **Deferred** to later Task 7 stages | Task 6 `DEFERRED_TASK7` cells (unchanged) |
| JNI | Guards only: attached tunnels refuse JNI driving (error 20); driving an attached tunnel from Java is unsupported | `tests/pmtu/task5_jni_guard.sh` |

The matrix exits 0 only when every mandatory initial-Linux cell passes. Its per-platform table always lists Windows and macOS as unqualified, whatever Linux shows.

### Measured scope

| Evidence | What it covers | What it does not |
| --- | --- | --- |
| Real-kernel Task 6 cells (`boringtun-cli` processes in network namespaces) | Plain WireGuard profile (no AmneziaWG keys configured); direct UDP over IPv4 and IPv6; qualified shared and connected sockets; path ceilings 1500/1420/1280, decrease and increase, asymmetry, ACK outage, inner feedback, the legacy peers below. Environment of the recorded runs: Ubuntu 24.04.4 LTS on WSL2, kernel `6.18.33.2-microsoft-standard-WSL2`, x86_64 | Any AmneziaWG profile on real sockets; other kernels, distributions or hosts |
| In-process production integration (`device::integration_tests::pmtu`, row T6-11) | AWG framing boundaries and E negotiation through two production Devices over a loopback relay: S1/S2 around the CAP_REQ size, AWG v1/v2/v3-HP/v3.1 trailers, a large S1 with S4 = 64 | Real-kernel CLI AWG qualification |
| Task 5 C-host conformance (`task5_ffi_conformance.sh`, retained in the matrix) | The C API over qualified UDP sockets, including one AWG S4 = 64 profile (row R20, IPv4, unconnected) | AWG qualification of the Linux CLI |
| Legacy and interoperability suites | An unmodified older BoringTun and a pinned amneziawg-go v3.1.20260828, both with a plain profile, as legacy peers; the existing AWG, header-protection and AWG 3.1 interoperability scripts (DPLPMTUD disabled) | E over arbitrary AWG sockets or profiles |

Windows and macOS host networking remain unqualified. The R and I tiers remain later Task 7 stages; OS hint ingestion is stage 7.L (below), IPv4 connected sockets only. Defaults are unchanged by any of this.

## How the matrix runs

```bash
# Validate the scenario manifest (no network, no claim):
python3 tests/pmtu/task6_matrix.py --validate --scenarios tests/pmtu/task6_scenarios.json
# Harness unit tests (no root):
python3 -B -m unittest discover -s tests -p test_pmtu_task6_harness.py
# In-process Device scenarios (no root), each in its own child process:
cargo +stable test --locked -p boringtun --lib --no-default-features \
  --features device,ffi-bindings,mock-instant task6_ -- --nocapture
# Native-clock fixture lifecycle (no root, built without mock-instant):
cargo +stable test --locked -p boringtun --lib --no-default-features \
  --features device task6_native -- --nocapture
# The whole matrix, only in the approved disposable Linux lab, as root:
bash tests/pmtu/task6_matrix.sh --candidate FULL_SHA --base BASE_SHA --repo REPO \
  --scenarios tests/pmtu/task6_scenarios.json --evidence-dir ABS_DIR --work-dir ABS_DIR2 \
  --platform linux --all --awg-go AMNEZIAWG_GO --awg31-go PINNED_AMNEZIAWG_GO_V3_1
```

- `tests/pmtu/task6_scenarios.json` (schema 1) maps every row of the plan's integration matrix to rows T6-01..T6-18 or to Task 7, and binds every cell to one exactly named test, lab scenario or retained script with explicit bounds. It declares intent only; a cell's outcome comes from observations.
- In-process cells (`device::integration_tests::pmtu`) run two production Devices end to end (UAPI, TUN, receive, timer, due and writable handlers, qualified sockets) without root, joined by a loopback relay that is the network. The relay forwards whole datagrams, drops anything above its per-direction ceiling silently (every outer ICMP blocked), applies scripted or seeded loss, duplication, reordering and replay, and logs every datagram's length and verdict independently of product state. One manual process clock drives the profile's real 16/30/600-second timers in steps of at most one second, while WireGuard's own timers stay on frozen per-thread mock time; these scenarios therefore need the `mock-instant` feature. Each runs in a child process of the test binary under a watchdog, so a hang is a bounded failure with its thread states recorded; that is containment, not a cleanup mechanism. The native-clock lifecycle test runs from a build without `mock-instant`, with one real clock for both: after a warm-up cycle, four create/use/close cycles of a Device pair and a deliberate unwinding fixture error run in one living process, and every descriptor kind (sockets, epoll, timerfd, eventfd, signalfd, pipes, the rest) and the thread count must return to the post-warm-up baseline, with no per-Device allowance.
- The in-process cells' timings are controlled-clock values, not wall-clock measurements: the PMTU clock advances in steps of at most one second and work at a step is done before the next. In the in-process drop/raise scenario (T6-03), `scheduler_deferral_ms = 0` is a fixed field stating that fixture assumption, not a measurement of scheduler deferral, and `lost_data_replayed = false` is a fixed field recorded after the scenario's own assertion that the lost datagram was not replayed. Real-network timings (clamp, research and raise times, request gaps) are the real-kernel cells' measured values.
- Real-kernel cells run the candidate `boringtun-cli` processes on their own TUNs in namespaces A -- R -- B that the run creates and deletes. R forwards with every ICMP/ICMPv6 error dropped (neighbor discovery and echo allowed). Each datagram is judged three ways: from the UAPI status the product reports, from router captures decoded by `tests/pmtu/task6_pcap.py` (standard library only, no product code), and from the receiving application's own log and hashes. A capture counts only once tcpdump has stopped and only when it is complete: a supported pcap header, every record whole up to a clean end of file, record and IP/UDP lengths consistent (a record may be shorter than its packet only when cut at the snaplen, and must hold the whole packet where packet bytes are compared), and tcpdump's final report showing no kernel drop and as many packets captured as the file has records. A header-only file with a report of zero packets is a valid empty capture; a zero-byte, truncated or contradicted one is not, and no count or pacing result is derived from it -- the cell is INCOMPLETE.
- Retained gates (`task4_socket_smoke.sh`, `task5_ffi_conformance.sh`, the WG/AWG interoperability scripts) run against the same exact candidate. The suites whose daemons publish UAPI sockets (the AWG Go, header-protection and AWG 3.1 interoperability scripts, and the optional kernel-module PoC) run, unchanged, in their own mount and PID namespaces, as do their daemons and the helpers that talk to them. There, `/run` is private: the UAPI directories are bound to the run's own directory, and the netns directory is private. Nothing they publish or name reaches the host, the host's `/var/run/wireguard` and `/var/run/amneziawg` are not even created, and every process a suite leaves ends with it, including when the run is interrupted. The Task 4 smoke and the Task 5 C host publish no UAPI socket. Work that uses the amneziawg-go oracle first records its provenance (`go version -m`). Without Go that work is INCOMPLETE with the reason, and selections that do not use the oracle need no Go. Suites that keep FIFOs, sockets or build trees in their evidence directory run in a new directory of the run's local ext4 work directory (any other filesystem makes them incomplete); their complete evidence, minus build trees, is then copied into the matrix evidence with a SHA-256 manifest.
- A source test counts only if its run selected exactly that one test, finished its summary and exited 0. A failure, timeout, missing summary, zero or multiple selection, or a duplicate observation makes its cells FAIL or INCOMPLETE, whatever it printed first; every required name is resolved against the built binary before any long run.
- Exit 0 means every mandatory initial-Linux cell passed; 1 a proven failure; 3 missing prerequisites, coverage or invalid input, a changed host network state, or a partial (`--only`) selection. The host state compared before and after includes the host UAPI directories themselves (absent, a directory or a link, with identity, owner and target) as well as their entries. A directory that appears, even empty, or is replaced, is a change. Access times are not compared. After that check the wrapper writes `final-cleanup.json`, the record of the completed check: the host verdict, and the hashes of `results.json` and of both snapshots. `--evaluate` gives a full PASS only when that record exists, binds this run's results, matches both snapshot files, and they are equal. It also needs the run's recorded terminal exits to be consistent:

- the matrix ended normally, with the verdict of the cells it recorded;
- the wrapper's exit is the matrix's, or 3 for a changed host;
- for a PASS, both exits are 0.

A failed cell stays 1 only with that failed run's own exits. Otherwise it reports INCOMPLETE (3) with the reason, and never PASS: an interrupted run, a changed host, a missing snapshot, a record of another run, or a matrix that wrote its cells and then failed or was killed. Evidence recorded before this check existed has no record and is reported the same way: "no completed final host cleanup check is recorded". Its cell results are still shown, but it qualifies nothing. A proven cell failure with a valid record stays 1. A missing oracle, a missing capture or zero selected tests is never a pass.

## Stage 7.L: Linux OS size hints

The Task 6 record is immutable: its four `DEFERRED_TASK7` cells stay deferred there. Stage 7.L supplies its own record for the OS-hint evidence, from `tests/pmtu/task7_matrix.sh --stage hints`, which runs, for one exact candidate:

1. the error-queue probe (`tests/pmtu/task7_errqueue_probe.py`): the kernel contract Q-L1..Q-L8, measured in its own disposable A--R--B--F namespaces with crafted and real ICMP errors, before anything else;
2. the exactly named Rust tests of the stage (`device_hints_*`, `pmtu_hints_*`, `task7_l_*`, `pmtu_kernel_cached_pmtu_diagnostic_only`), from the candidate's own build;
3. the real-kernel cells, each judged from A's status, captures on R decoded by `task6_pcap.py` and B's application log: a matched IPv4 PTB, an IPv6 PTB (rejected), an RFC 792 minimum quote (FlowOnly `short`), a shaped S4 = 64 profile (the router's 520-byte quote covers W + 32 = 96; a crafted 64-byte quote does not), an off-path guess (rejected `nonmatching_quote`; a wrong port is not delivered at all), a stale kernel cache, blocked ICMP with no responder, mixed peers, and the preempted send (fault-injected Device test plus the probe's Q-L4 row);
4. the connected primary-E regression with `pmtu_os_hints=on` and ICMP dropped (IPv4 and IPv6, 1500/1420/1280).

Exits are 0 PASS, 1 a demonstrated failure, 3 incomplete. Missing prerequisites are INCOMPLETE, never positive evidence, and an offline `--evaluate` needs the run's own completed cleanup record, as for Task 6.

Kernel contract measured on Ubuntu 24.04.4 LTS on WSL2, kernel `6.18.33.2-microsoft-standard-WSL2` (lab observations; no kernel source was consulted):

| ID | Finding |
| --- | --- |
| Q-L1 | `msg_name` of a PTB entry is the original destination address and port (IPv4 and IPv6). |
| Q-L2 | The normal data is the quoted UDP payload from its first byte, no IP or UDP header; a Linux router quotes 520 UDP-payload bytes over IPv4 (a 576-byte error) and 1184 over IPv6 (a 1280-byte error). |
| Q-L3 | IPv6: `IPPROTO_IPV6`/`IPV6_RECVERR`, origin ICMP6 (3), type 2, code 0, `ee_info` = MTU, errno `EMSGSIZE`. IPv6 hints nevertheless stay rejected until the classifier is amended. |
| Q-L4 | The next send after a queued error fails with that error (`EMSGSIZE`) and transmits nothing; the entry stays queued and `POLLERR` persists until the queue is drained; the following send succeeds. |
| Q-L5 | Under PROBE a datagram above the local link MTU fails with `EMSGSIZE`, nothing is sent, and the socket gets a LOCAL-origin entry with the link MTU in `ee_info` (and, on this kernel, the destination in `msg_name`). |
| Q-L6 | Setting the error option changes no qualification read-back, and the wire keeps DF and whole datagrams. |
| Q-L7 | A PTB updates the route cache (`IP_MTU`/`IPV6_MTU` report it), but a PROBE send above it still leaves whole with DF. |
| Q-L8 | In a reuse-port group an ICMP error goes to the member the quoted tuple selects, not necessarily to the sender (how many of the six rounds land elsewhere varies with the boot's hash secret), and a connected member with that tuple receives errors for the unconnected sender's datagrams. Shared sockets are therefore excluded. |

## Operating guidance

**Opt in, per peer.** Default is `pmtu_policy=disabled` and existing behavior. `endpoint_preferred` tries E with a remote BoringTun that also opts in and, when E is unavailable, falls back only to an explicitly configured finite `pmtu_fallback_u` (tier `l`, state `local_fallback`, no confirmed U). `endpoint_required` never falls back: application data waits, per direction, for that direction's confirmation. Keys, units and status lines: [DPLPMTUD_DEVICE.md](DPLPMTUD_DEVICE.md); C hosts: [DPLPMTUD_FFI.md](DPLPMTUD_FFI.md).

**Units.** U is the complete BoringTun UDP payload including any AWG S4 prefix; outer packet = U + 28 (IPv4) or U + 48 (IPv6). The inner MTU the peer can carry is U - 32 - S4. With standard headers a 1500/1420/1280 path is U 1472/1392/1252 (IPv4) and 1452/1372/1232 (IPv6).

**Reading status.** `pmtu_confirmed_u` is set only from this peer's own authenticated, size-matched probe acknowledgments and is never a remote peer's inbound observation; `pmtu_operational_u` is the cap actually applied. `capability` (negotiating), `base` and `search` are provisional; `complete` means the search ended with less than one 8-byte step left; `recovery` follows a lost confirmation. `capability_unconfirmed` is silence (a legacy or disabled peer, or every acknowledgment lost) and differs from `unsupported_version`. A fallback never raises the cap a path already ran under: a peer that had provisionally used base 1200 and then falls back to a configured 1300 runs at 1200.

**Timing.** With the default profile and a timely scheduler, discovery on a quiet path finishes in at most 37 accepted requests and 37 x (16 s + 1 s + RTT). A path that shrinks under a confirmed size is clamped within 82 s and revalidated at base at once; the search above base resumes at the raise deadline of the last completed search (600..660 s), and a path that grows is searched again by the same deadline. Discovery continues while the application is active: any accepted write within the 30 s idle window keeps the peer active when the 16 s readiness handoff after a base confirmation ends (T6-F1, repaired).

**Many peers.** Initiations (capability requests and probes) of every Device owner and every C API context of a process are admitted from one budget (10 per second, 16 KiB per second, bursts of 10 and 16 KiB) in one first-come-first-served order. The first 10 waiting initiators may ask at once, so none is overtaken by more than 9 others, whichever context a host or a Device worker happens to service first. A C API context that is still waiting reports a deadline at most 100 ms ahead; a host that services every context by its reported deadline keeps its place. A context the host stops calling gives its turn away after 2 s and leaves the order after 30 s. 1000 peers cannot all be confirmed at once at 10 requests per second: evidence and demands expire on schedule rather than being extended. Measured consequence of that order: in the simultaneous-demand case of 2000 C API contexts (T6-16), 1448 grants went to 1448 distinct contexts and no context received its second initiation before its demand expired, so no activation completed, although the tokens spent could have completed some activations under a different policy. Serving every waiting first request before any second one can use up the demand time on first requests. This is an observed limitation of the current per-request order, not a guarantee about other overload shapes and not a change of the order.

**Source feedback.** A Device sends ICMP fragmentation-needed or ICMPv6 Packet Too Big toward an oversized packet's source from the TUN interface's own address. On Linux the receiving stack drops a packet whose source is a local address unless the TUN accepts local sources (`net.ipv4.conf.<tun>.accept_local=1`, with reverse-path filtering relaxed for that interface); the lab sets this inside its namespaces only. Without TUN facts (a descriptor handed to the Device) feedback is suppressed and counted, never guessed.

**Disable and roll back.** `pmtu_policy=disabled` for the peer restores legacy behavior at once (owned outputs canceled, retained input released, the qualified connected socket closed); a later opt-in starts a fresh negotiation. A latched stop (`pmtu_stopped`) clears only through that disable and a fresh opt-in. There is no global switch to roll back: removing the per-peer keys from configuration and restarting, or sending the disable section, is the rollback. A C host destroys its context, which detaches and restores legacy calls.

## Known limitations and findings

The first Task 6 run found the following. Three were repaired in bounded product changes during the Task 6 repair round; the rest are recorded for a decision.

- **T6-F1 (liveness, controller), repaired.** When the 16 s readiness handoff after a base confirmation ended, the controller treated the peer as idle at once, whatever its 30 s application-idle deadline said, so an application that wrote every 17..29 s never searched above base. The handoff expiry now keeps the base evidence and the active state while an accepted write is still within the idle window; with no accepted write, or with the idle deadline reached, it recovers as before. Blocked writes, control traffic, status and polls still do not count as activity.
- **T6-F2 (availability, controller + Device + C API owner), repaired.** The capability request was sized to the largest mandatory datagram instead of the fixed CAP_REQ size, so a profile whose initiation (148 + S1) or response (92 + S2) was larger than 160 + S4 -- for example AmneziaWG 1.x profiles with S1 > 12 + S4 -- never negotiated E. The request now has exactly the CAP_REQ size; the largest mandatory datagram remains the bound every profile must fit, so a profile whose handshake does not fit the bootstrap size is still refused.
- **T6-F3 (fairness, shared admission), repaired.** C API contexts received initiation grants in the order a host polled them; a fixed host order left later contexts waiting while early ones took repeat grants. They now share the Device's first-come-first-served initiation order (see *Many peers* above). A feasible contended case (80 contexts) meets its published first-grant and overtaking bounds under fixed, rotating and seeded random host orders, and the same case with the order bypassed fails them.
- **T6-O1 (harness).** One legacy-peer cell counted four capability requests by size alone. The likely cause, consistent with its capture, is that the lab's receiver was not yet listening, so the candidate's kernel answered the oracle's first packet with an ICMP port-unreachable (120 bytes), which seals to U 160 exactly like a capability request; the receivers are now awaited, and a dedicated cell reproduces the collision on purpose. Telling the two apart needs causal evidence, not time proximity: the lab captures both tunnel interfaces, and an inner packet's carrier must leave after the packet left the candidate's kernel and arrive before the same bytes reach the legacy peer's tunnel (the legacy peers deliver only IP there, never a capability request). Every assignment consistent with that is enumerated; a request count and a pacing result (at least 1 s between requests) are reported only when all of them agree, and an ambiguous, inconsistent or incomplete capture leaves the cell INCOMPLETE. Re-examined under this rule, the earlier closed-port capture (which lacked the legacy peer's tunnel) is ambiguous; the ordinary legacy captures contained no inner packet of that size.
- **T6-O2 (resources, Linux Device event queue), repaired.** The event queue's timerfd, eventfd and signalfd descriptors were never closed: not when their event was removed, not when a registration was refused after the descriptor was created, and not when the queue was dropped (7 descriptors per Device in the measured configuration, so a long-lived process creating and destroying Devices accumulated them). The queue now owns exactly the descriptors it creates and closes each once, after its epoll removal and outside the queue's lock; descriptors a caller registers (sockets, the TUN) remain the caller's. Repeated Device create/use/close cycles and an unwinding error now leave no descriptor of any kind behind. The macOS kqueue adapter was not examined.
- The plan's quantitative bounds hold under its stated assumptions (no rekey, timely ticks, no deferral). Real-network runs report latency and deferral separately; 1000 peers cannot all be confirmed at 10 probes per second, and evidence then expires rather than being extended.

## Rollout

- DPLPMTUD ships disabled. A deployment enables it per peer (Device UAPI) or per tunnel (C API), and should first qualify it on its own platform, kernel and socket profile; the support table above lists what was measured here.
- It is released as a minor version, 0.9.0.
