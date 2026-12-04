# DPLPMTUD on the Linux Device (opt-in)

Status: implementation of DPLPMTUD plan Task 4 under the approved R3 contract. It is **opt-in per peer, default disabled, Linux Device only**. A peer without PMTU configuration keeps every existing path exactly as before. This document describes configuration, units, status, limits and the measured Linux scope. It is not a platform-support announcement. The C FFI owner (plan Task 5) is described in [DPLPMTUD_FFI.md](DPLPMTUD_FFI.md); the plan Task 6 integration matrix, its measured support table and its open findings are in [DPLPMTUD_QUALIFICATION.md](DPLPMTUD_QUALIFICATION.md).

## What it does

For an opted-in peer the Device runs an owner that:

- negotiates the private E capability with the remote BoringTun peer inside the authenticated transport, independently per direction;
- discovers a usable complete UDP payload size (U) with authenticated full-size probes and small acknowledgments, without relying on ICMP;
- bounds every datagram the peer emits by a finite cap (data, fragments, keepalives, handshakes, junk, imitation, receive replies, queued drains); only an exact probe may use the one-call candidate cap;
- handles inner packets that do not fit: DF=0 IPv4 is fragmented before encryption, one fragment per dispatch; DF=1 IPv4 and IPv6 above an inner MTU of 1280 get ICMP/ICMPv6 feedback toward the original source; IPv6 below an inner MTU of 1280 is reported as unsupported;
- in `endpoint_required` mode, blocks application data in each direction until that direction is confirmed.

No global TUN MTU, route, firewall or sysctl is changed.

## Units

| Quantity | Meaning |
| --- | --- |
| U | Complete BoringTun UDP payload, including the fixed S4 prefix, excluding the outer IP and UDP headers. 1..=65507. |
| Outer cap (`pmtu_max_outer`) | Outer IP packet size. Converted once to U with the actual header size: IPv4 `U = cap - 20 - 8`, IPv6 `U = cap - 40 - 8` (qualified sockets add no IP options or extension headers). Profile 1 refuses a cap above 1500. |
| Inner MPS | The largest inner IP packet that fits U: `U - 32 - S4` (16-byte transport header, 16-byte tag, S4). Optional content padding shrinks to fit. |

Profile 1 bases: IPv4 initial/floor U 1200/548; IPv6 initial/floor `1280 - 40 - 8 = 1232`. Neither base is evidence of delivery. With an IPv4 base of 1200 and S4 0, the inner MPS is 1168 — below 1280, so inner IPv6 is unsupported until a larger size is confirmed (at least U 1312 with S4 0).

## Per-peer UAPI keys

All keys are additive, per peer, and staged with the rest of the peer section. Omission keeps an existing peer's setting and leaves a new peer disabled. An invalid value fails the transaction with `EINVAL` before the section changes anything; the existing section semantics apply (earlier sections of the same `set=1` are not rolled back).

| Key | Values | Default |
| --- | --- | --- |
| `pmtu_policy` | `disabled`, `endpoint_preferred`, `endpoint_required` | `disabled` |
| `pmtu_max_outer` | outer IP bytes, 68..=1500 | 1500 |
| `pmtu_fallback_u` | U 1..=65507, or `none` | `none` |
| `pmtu_bootstrap_u` | U 1..=65507, or `none` (the family floor) | family floor (548 / 1232) |
| `pmtu_receive_max_u` | U 1..=65507 advertised to the peer | 65507 |
| `pmtu_local_ipv4`, `pmtu_local_ipv6` | a unicast address assigned to a local interface, or `none` | from the TUN |
| `pmtu_os_hints` | `on`, `off`: apply Linux OS size reports (below) | `off` |
| `pmtu_activate` | `true` (an action, not a setting) | — |

Zero is never "unbounded"; signs, overflow, unknown `pmtu_` keys and unknown policy names are refused. `endpoint_preferred` falls back only to the configured `pmtu_fallback_u` (L) when E is unavailable; without it, fallback is unavailable rather than unbounded. `endpoint_required` never falls back.

Opt-in is refused (`EINVAL`, nothing changed) when the AmneziaWG profile cannot frame E (header protection without a nonce-sized S4) or a mandatory datagram — handshake initiation and response with S1/S2, the empty transport keepalive with S4, CAP_REQ and ACK frames, pre-handshake imitation datagrams and the protocol minimum of protocol-shaped Jc junk — does not fit the bootstrap cap, or the bootstrap cap does not fit the outer cap, for IPv4 and for the family of the endpoint the section installs (an IPv6 endpoint with the default bootstrap needs an outer cap of at least 1280). Every mandatory size is a deterministic upper bound: the same profile always gets the same answer and no draw exceeds it. DNS imitation with a configured name is bounded exactly by its serializer, whose lengths do not depend on the draw. QUIC, SIP and STUN imitation, and DNS imitation without a configured name, have no bound provable from the serializers' exposed facts and are refused rather than estimated. Ordinary Jc junk, content padding and random trailers are optional and clamped to the cap when produced; Auto imitation emits no pre-handshake datagrams.

A settings update for an enabled peer is fully validated first — preflight, the controller and codec configuration for the current path and for the family of the endpoint the section installs, the next generation and a fresh epoch nonce — and applied exactly as validated; a refusal changes nothing in the section (its endpoint, allowed IPs and keys included) and a refused new peer is not created and spends no owner identity. A section is one profile transition for an enabled peer, whatever it combines: PMTU settings, a changed keepalive or pre-shared key, a new endpoint or allowed IPs. A keepalive or key change alone is a transition too; values repeated unchanged are not. A prepared transition is applied only on the generation it was prepared against; a stale one is never applied (E stops, `stale_profile_plan`). A device-wide AmneziaWG change cannot be refused per peer: an unfit profile is applied and reported by the controller, and one whose change cannot even be prepared stops E for that peer and shows it in `pmtu_local_refusal`.

A stop is terminal and latched. When E stops for a peer — a live change that cannot be prepared (`profile_refused`), a stale plan (`stale_profile_plan`), codec sizes the E context cannot take (`codec_config_refused`) or a spent path generation (`path_generation_exhausted`) — its codec and controller stay disabled, unsent outputs are canceled and the retained inner packet is released; the peer keeps its configured policy and is not made legacy. No later event restarts it: activation, settings, keepalive or key changes, AmneziaWG changes, endpoint, socket, fwmark and session changes, and traffic all leave it stopped, and it sends no CAP_REQ or PROBE. Outbound data stays blocked in both policies (`pmtu_outbound_ready=0`); a required peer blocks inbound data too, while a preferred peer still delivers inbound data and answers handshakes. `pmtu_stopped` names the cause. A section that would restart or reconfigure the stopped owner — `pmtu_activate=true`, or any changed PMTU key other than `pmtu_policy=disabled` — is refused (`EINVAL`, nothing in the section applied). A section that only changes the keepalive, key, endpoint or allowed IPs, or repeats the PMTU values unchanged, is applied without touching the owner. `pmtu_policy=disabled` detaches the owner as usual, and a later opt-in builds a new owner through the normal validated path, with fresh owner and output identities, a fresh epoch nonce and a new negotiation; nothing of the old owner (outputs, completions, waits, evidence) reaches it. Identities are never rewound: if the process's owner or output identities are spent, that opt-in is refused (`EINVAL`). Recoverable states — an unavailable path, an unfit bootstrap the controller reports, `path_config_refused` — are not stops.

A raw UAPI opt-in (stock `wg`/`awg` tools are not known to understand these keys; use the UAPI socket directly):

```
set=1
public_key=<hex>
pmtu_policy=endpoint_preferred
pmtu_max_outer=1420
pmtu_fallback_u=1200
pmtu_activate=true

```

Disable by sending `pmtu_policy=disabled` for the peer: owned outputs are canceled, retained input released, the qualified connected socket closed, and the peer returns to legacy behavior. An error never silently disables required mode.

## Sockets and paths

On the first opt-in the Device creates one qualified shared socket per available family, bound to the listen port in the listener's reuse-port group. A qualified socket reads back `IP_MTU_DISCOVER=IP_PMTUDISC_PROBE` (IPv4) or `IPV6_MTU_DISCOVER=IPV6_PMTUDISC_PROBE` plus `IPV6_DONTFRAG=1` (IPv6), `UDP_SEGMENT=0` and `UDP_GRO=0` before it is published; a mismatch refuses it. These settings are fixed for the socket's lifetime and never toggled around a send. An enabled peer's connected socket is created the same way. Legacy listeners and disabled peers' connected sockets are never changed.

Because the qualified shared socket shares the port, the kernel delivers part of the port's datagrams to it. Its receive handler runs the same anonymous ingress as the listener; a disabled peer's replies, cookie replies and probe replies still leave on the legacy listener. A cookie reply of the anonymous ingress is made before the reading is attributed to any peer, carries no E evidence and is sent under the legacy socket policy; the mandatory-response admission below applies to the attributed peer's qualified egress and does not cover it. (This is how this Device implements the R3 producer bounds, not a change to R3. A cookie reply that an enabled peer's connected read produces under load takes that peer's response class when the class and a reserved identity are free, and is dropped otherwise.) Exact receive: every Device receive buffer is 65535 bytes, at least the largest non-jumbogram UDP payload (65527), and receive coalescing is verified off, so a received length is the original U.

Every producer of an enabled peer uses one pinned egress: the qualified connected socket when one is committed, otherwise the qualified shared socket of the endpoint's family. Each qualified socket carries a semantic identity that is never reused (separate from the diagnostic generations, which may saturate); a socket without one — the allocator spent — cannot be pinned and sends nothing. A change of endpoint, socket (including shared to connected and a replacement at the same address), fwmark or listen port is a known path change: a new path generation, evidence and pending identities invalidated, unsent outputs canceled. The E codec's receive allowance, local send bound, response cap and family floor follow the current settings, profile, path family and route; a change ends its negotiations and queued responses before anything new is sent, without reusing an internal handle. A route change the Device cannot see is bounded only by the confirmation lease (below). The local ceiling is the MTU of the interface the kernel's route sends the pinned flow out of, which may differ from the interface that owns the selected source address. The Device asks the kernel's route lookup (`RTM_GETROUTE`, as `ip route get`) with the pinned socket's flow inputs:

- destination and family, and fwmark;
- UDP with the pinned socket's source port and the destination port;
- the socket's own uid (as `fstat` reports it: the routing uid of the socket, not the process's current one);
- for an IPv6 link-local endpoint, its scope interface;
- for a connected socket, its concrete source address. A wildcard-bound shared socket has none, as its unconnected sends are routed without one.

A source-address rule can send a connected socket out of another link than the destination's own route. IPv4 routes a connected socket by the source it selected, so that lookup is its route. IPv6 selects the source after the route and keeps the destination's route, so for IPv6 both lookups are made and the smaller link MTU applies. Both must succeed. The lookup reads only the output interface and preferred source, then that link's MTU. Neither the TUN MTU, a route's MTU metric nor a cached kernel path MTU is used. The lookup runs when the path is pinned. If the lookup fails, the route is unknown and every send on that path is capped at the family floor (IPv4 548, IPv6 1232 for U). An unknown route never leaves only the profile's outer cap in force.

## OS size hints (stage 7.L, Linux, opt-in)

`pmtu_os_hints=on` lets an enabled peer use the kernel's ICMP size reports (IPv4 "fragmentation needed", ICMPv6 "packet too big") as bounded hints under the approved companion contract (`docs/superpowers/specs/2026-11-12-dplpmtud-secondary-contract.md`, §§10–12). It is off by default; with every peer off nothing changes: no socket carries the error option and nothing is drained or recorded.

- **Sockets.** Only a peer's qualified connected socket can carry the extended-error option (`IP_RECVERR` / `IPV6_RECVERR`), set once when that socket is created and read back like the qualification options; a socket whose option does not read back is not created. Shared and wildcard sockets never get it: in a reuse-port group the kernel delivers an ICMP error to whichever member the quoted tuple selects, not to the sender (measured, Q-L8). Turning hints on for an existing peer replaces no socket and causes no path change: the status is `pending` until the peer's next ordinary connected-socket creation. A peer without a connected socket reports `unavailable_no_connected_socket`. Turning hints off is immediate for effects; the option stays on the socket until it retires, and its entries are still drained and counted `hints_disabled`. Existing bounds keep their own release rules; disabling never raises a cap. Socket replacement is a path change: the old socket's entries can no longer match, and its late reports are `stale_socket`.
- **Acquisition.** On each readiness of a hints socket the Device reads at most 16 error-queue entries (`MSG_ERRQUEUE`) before any ordinary receive, so a queued error can neither fill the queue nor keep the poller busy. Each entry is read as received: `msg_name` (the original destination), the family's `sock_extended_err` (origin, type, code, errno, `ee_info`) and the normal data, which is the quoted UDP payload from its first byte (measured, Q-L1/Q-L2). A truncated control buffer, a missing or foreign extended error, an unknown origin or a missing destination makes no report (`malformed`). The plain report goes to the pure 7.0 classifier and controller; the Device never grades, deduplicates or counts a report itself, and never stamps a report with the current generation.
- **Correlation.** Only transport-data datagrams fully Sent on the hints socket are recorded, with the send-time S4 prefix length W, the 32-byte window at W, U, handle and class, binding, socket identity, endpoint and acceptance time. Handshake, cookie, junk, imitation and timer outputs, partial writes and WouldBlock never are. A quote can match an entry only if it covers `W + 32` bytes (a Linux router quotes 520 UDP-payload bytes over IPv4, so W ≤ 488 is coverable); a shaped or short quote is identity-limited (`flow_only`) and has only bounded effects (contract §11.3).
- **Effects.** A report never confirms delivery, refreshes evidence, extends a lease, demand or handoff, counts as activity, starts a handshake or raises a cap. Validated reports below the family floor are observation only. IPv6 reports are rejected (`unqualified_family`) in this stage: the lab answered Q-L3, but qualifying them is an amendment of the 7.0 classifier.
- **Preempted send (D-H6).** The kernel reports a queued asynchronous error to the next send, which then transmits nothing (measured, Q-L4). When a send on a hints socket fails while a remote error is queued, the Device drains and classifies the queue and ends that output as a terminal local refusal (`pmtu_local_refusal=send_preempted_by_async_error`, counted `preempted_sends`): not a loss, never resent. A definite WouldBlock keeps its same-bytes writable retry. A local `EMSGSIZE` queues a LOCAL-origin entry (Q-L5) and stays the ordinary local refusal.
- **Kernel cache.** The kernel's cached path MTU (`IP_MTU`/`IPV6_MTU`) is shown as a diagnostic only (`pmtu_kernel_cached_mtu`). A PROBE socket ignores it (Q-L7), and no size is derived from it.

```
set=1
public_key=<hex>
pmtu_policy=endpoint_preferred
pmtu_os_hints=on

```

## Bounded state

- Three transmit classes per peer: one initiated request, one receive-generated response (WG or E) and one ordinary output. Ciphertext is owned until a full send, a terminal failure, cancellation or the local deadline T (16 s, or 3 × SRTT if larger). An unsent output is canceled, never sent, once a fact it was framed under no longer holds: its path, profile, the session whose keys sealed it, and for application data the directional permission and the current cap.
- WouldBlock keeps the same bytes until a real writable event; nothing is re-encrypted, and no timer resends. A Device keeps at most one writable registration per qualified socket — a one-shot write wait on a duplicate descriptor — however many peers and outputs wait on it, holds no peer alive through it, and releases a registration once no output is blocked on it any more: when the last blocked output on the socket is sent, expires, is canceled or invalidated, or its peer moves to another socket, is removed or disabled, or the socket is retired. The waiter goes at once; an emptied registration is cleared under the Device write lock by the next 10 ms due tick (or at once by a configuration write), so neither readiness nor a later write is needed. A registration another peer still needs stays. A descriptor clone or registration that fails, or the Device's bound, cancels the blocked outputs and counts them (`wait_failed`) instead of keeping them with nothing to wake them. A short send is a terminal unknown outcome. EMSGSIZE is never read as a numeric MTU, ENOBUFS is queue pressure, not loss.
- A mandatory WG response — the handshake response to a peer's initiation, or the keepalive completing a handshake response — is admitted before the handshake commits: the response class must be free and an output identity already reserved for it. Each owner holds one reserved identity, taken when the owner is built and replaced before its next receive. The anonymous ingress admits the response at authentication, then again after the owner's entry (whose expiry, path and cap changes run in between), immediately before the commit and any endpoint adoption. The budget is that of the path the response leaves on. For a reading that would move the endpoint to a new source (an authenticated handshake message or transport frame on the anonymous ingress), that is the candidate path, previewed at both admissions before anything is adopted: the qualified shared socket of the source's family, the device's fwmark and the route facts looked up for that flow. Its host cap uses the local ceiling rule above, so an unknown route gives the family floor. Its operational size is the smaller of the current one and the size a new path starts from (IPv4 1200, IPv6 the family floor). A handshake message is previewed at authentication (it has passed mac1 and the rate limiter); a transport frame only at the commit, once authenticated. A reading from the current endpoint uses the current budget and needs no lookup. A move whose response the candidate path cannot carry is refused before its commit: the endpoint, the path and the handshake stay as they were, and the same datagram is accepted later if the candidate can carry it. The route, socket and ceiling observed for the final admission are the ones the move adopts. No later lookup replaces them, and the codec takes the new path's sizes before the moving packet is dispatched. The connected ingress admits it after its entry, under the one budget its read authenticates and commits with. A reading that cannot be admitted is refused before any handshake state moves (`OutputBudgetExceeded`, counted in `response_refused`), so the same datagram can be answered once the class frees. A cancellation made in the same entry (an expiry at T, an adoption's invalidation) never costs an admitted response. Admission is ownership, not delivery: an admitted response can still block, be refused or expire like any owned output. A blocked output is rechecked before writable resends its bytes: it must still fit the current byte cap of its kind (a PROBE its candidate budget, every other kind the ordinary cap). Application data also needs its permission. An output that no longer fits is canceled, and none of its bytes are sent. Data, control frames and ACKs are not budgeted on receive and are processed whatever the classes hold; an optional E ACK is still dropped while its class is busy.
- At most three pending cancellation records; no new output identity is allocated while one is pending. The owner is their host: it consumes them, their bytes and codec completion already disposed of, at the end of each entry, before an admitted WG response takes its class, and before a receive draws a replacement reserved identity (whether the records came from a configuration commit or from that receive's own entry). Output, owner and path identities never wrap; exhaustion fails closed.
- One retained inner original per peer (an initial packet waiting for readiness or a session, or one IPv4 fragment cursor), at most 65535 bytes, reserved in one process-wide 8 MiB pool shared by every Device before it is copied. A blocked peer's further packets are dropped and counted; other peers are unaffected. An initial packet waiting for a session is dropped after 90 s (WireGuard's handshake-attempt horizon).
- Process-wide initiation admission 10 packets/s and 16 KiB/s, response 100 packets/s and 64 KiB/s, per-peer response 2/s, per-peer initiation pacing max(1 s, SRTT); inner feedback 10/s per peer and 100/s process-wide. Every Device shares one accounting authority.

## Scheduling and time

Initiations (CAP_REQ and PROBE) of every enabled peer of every Device and worker in the process wait in one first-come-first-served order, with peers whose confirmation is due in a priority lane. Only the ten oldest waiting peers may ask the shared admission for a grant, an older peer whose deferral has come due goes before younger ones, and a peer keeps its place while its controller replaces an unsent request; a peer not serviced for 2 s gives its turn away and one that stopped asking for 30 s leaves. A stale peer is passed over for the rest of that arbitration: it holds no window place, and its due retry gives it no precedence, so a stale urgent peer no longer blocks the others. The order applies whatever path services the peer (timer, receive, TUN, writable), and the admission budget stays the one accounting authority.

Each Device keeps one coalesced wakeup per enabled peer at its next controller, codec or local deadline or admission retry time, serviced by a 10 ms tick; an explicit activation is serviced at the next tick, and a deadline already processed is never polled again. Every enabled peer is also serviced by the Device's 250 ms timer round, which drives WireGuard's own timers. Each owner entry first refreshes the session's key age (an expired key is retired before anything authenticates, is sent or is retried) and processes deadlines at the current time before it uses any cap or evidence, so a late service can expire evidence but never prolong it. Under the plan's assumptions (16 s T, ≤1 s scheduler tick, no deferral) a failed confirmation clamps the cap within 82 s. The global budget cannot keep 1000 peers confirmed at once (10 probes/s); under that pressure evidence expires or clamps, it is never extended.

Only real application traffic updates activity. E control in either direction never counts as application bytes, never extends activity and never starts a handshake. An explicit `pmtu_activate=true` or the first real packet creates one bounded activation demand; repeated blocked packets do not refresh it.

## Status

For an opted-in peer, `get=1` appends `pmtu_*` lines after the peer's existing lines; a default peer's output is unchanged. Deadlines are processed at the read time first, so an expired value is never shown as current; an absent value is `none`, never 0. No key, plaintext or nonce is printed.

| Line | Meaning |
| --- | --- |
| `pmtu_policy`, `pmtu_max_outer`, `pmtu_fallback_u`, `pmtu_bootstrap_u`, `pmtu_receive_max_u` | effective configuration |
| `pmtu_state` | `capability`, `base`, `search`, `complete`, `recovery`, `error`, `local_fallback`, `disabled` |
| `pmtu_tier`, `pmtu_scope` | `e`/`l`/`none`; `endpoint_forward` when E evidence scopes the cap |
| `pmtu_capability`, `pmtu_reason` | capability outcome and the R3 reason name |
| `pmtu_operational_u`, `pmtu_configured_u`, `pmtu_confirmed_u`, `pmtu_observed_u`, `pmtu_hard_max_u` | caps in U; confirmed and observed only while valid |
| `pmtu_inner_mps`, `pmtu_inner_ipv6_unsupported` | effective inner MPS and whether inner IPv6 is unsupported |
| `pmtu_path_generation`, `pmtu_profile_generation`, `pmtu_session_generation`, `pmtu_evidence_generation` | identities |
| `pmtu_*_in_ms`, `pmtu_confirmation_age_ms` | relative deadlines and evidence age |
| `pmtu_outbound_ready`, `pmtu_inbound_ready` | the directional gates |
| `pmtu_transport_qualified` | whether the pinned socket read back qualified |
| `pmtu_queued_inner_bytes`, `pmtu_outstanding_outputs`, `pmtu_pending_probes`, `pmtu_accepted_attempts` | bounded state |
| `pmtu_local_failures`, `pmtu_inner_drops`, `pmtu_feedback` | local counters (`pmtu_local_failures` includes `wait_failed`) |
| `pmtu_local_refusal` | the last local refusal that stopped or limited E (`profile_refused`, `stale_profile_plan`, `codec_config_refused`, `path_config_refused`, an identity exhaustion), or `none` |
| `pmtu_stopped` | the cause of a latched stop (`profile_refused`, `stale_profile_plan`, `codec_config_refused`, `path_generation_exhausted`), cleared only by `pmtu_policy=disabled` and a fresh opt-in, or `none`; a stopped peer reports `pmtu_state=disabled`, `pmtu_capability=none` and `pmtu_outbound_ready=0` |
| `pmtu_os_hints` | `off`, `pending` (on; the current connected socket predates it), `on` (the connected socket carries the option), `unavailable_no_connected_socket` |
| `pmtu_os_hint_u`, `pmtu_os_hint_grade`, `pmtu_os_hint_identity`, `pmtu_os_hint_age_ms` | the last validated report (value, `matched`/`flow_only`, `short`/`insufficient`/`ambiguous`, age), shown for 600 s; cleared by a path change or hints off |
| `pmtu_search_bound_u`, `pmtu_search_bound_expiry_in_ms` | the temporary upward-search bound from a matched report and its expiry |
| `pmtu_l_hint_cap_u`, `pmtu_local_bound_u` | the L-tier hint cap and the local interface bound |
| `pmtu_hints` | `applied`, `ignored`, `short`, `insufficient`, `ambiguous`, `below_min`, `contradicted` |
| `pmtu_hints_ignored` | rejected reports by reason (all 16 classifier reasons) |
| `pmtu_hint_device` | `drained` entries, `malformed` records, `entry_faults` (reports refused at entry, before classification), `preempted_sends` |
| `pmtu_kernel_cached_mtu` | the kernel's cached path MTU of the connected socket: diagnostic only |
| `pmtu_errors` | `encode_refused` (E requests refused locally before serialization), `response_dropped` (a queued E response the codec could not serialize, or a produced response with no class to own it), `response_refused` (mandatory WG responses refused before their handshake commit), `controller_errors` (controller and configuration errors, stops included) |

## Source feedback

Feedback uses the TUN interface's own addresses: the numerically lowest global unicast address of each family assigned to it (refreshed each second while any peer is opted in), or a validated `pmtu_local_ipv4`/`pmtu_local_ipv6` override. The TUN is a layer-3 interface, so the link layer is unicast. Directed-broadcast destinations and sources are checked against the TUN's IPv4 prefixes; IPv6 anycast sources are checked against the TUN's subnet-router anycast addresses and the kernel's local anycast list. When the TUN facts were not read, or the Device's interface name is not a local interface (a descriptor handed to the Device), feedback is suppressed rather than guessed. Generated IPv4 feedback is atomic (DF=1, identification 0, Task 3 policy): a return hop smaller than the message (at most 576 bytes) drops it, and nothing reports that loss. A feedback write that is short or zero is recorded and not retried; it never counts as application traffic.

## Linux evidence and limits

- Deterministic owner tests (`device::pmtu_tests`) drive the production entry points with two real tunnels, real loopback qualified sockets and the existing single-attempt diagnostics seam, including 1000 real owners in two Device contexts on two worker threads under shared admission.
- Device tests without root (`device::api`, `device::integration_tests`) run two Devices on socketpair TUN and UAPI descriptors with their own worker event loops over loopback UDP: UAPI set and get, the TUN, receive, timer, due and writable handlers, legacy peers sharing the reuse-port group with the qualified socket, writable registration faults, and a refused listener rebind.
- The isolated real-socket smoke (`tests/pmtu/task4_socket_smoke.sh`) runs only in dedicated network namespaces it creates. It primes a stale cached PMTU through a bottleneck, restores the link, proves the cache is still stale, and then shows the production qualified shared and connected sockets sending whole datagrams above the stale estimate and below the local interface ceiling, the exact interface-ceiling U, and a local refusal one byte above it, for IPv4 and IPv6, with captures decoded independently. Its results qualify only the measured Linux kernel and socket profile.
- The Task 6 matrix ([DPLPMTUD_QUALIFICATION.md](DPLPMTUD_QUALIFICATION.md)) adds two whole Devices joined by a silent-drop loopback relay (`device::integration_tests::pmtu`, the `task6_` tests) and real `boringtun-cli` processes in isolated namespaces with every outer ICMP error dropped, with captures decoded independently.
- Stage 7.L OS hints: `device::pmtu_tests` (`device_hints_*`, `pmtu_hints_*`, `task7_l_*`) drive the report path, ring recording, D-H6 and the written traces HE-6.candidate and HE-28a; the error-queue contract was measured with `tests/pmtu/task7_errqueue_probe.py`, and `tests/pmtu/task7_matrix.sh --stage hints` runs the real-kernel cells ([DPLPMTUD_QUALIFICATION.md](DPLPMTUD_QUALIFICATION.md)).
- Not covered: macOS/BSD Device (the owner is compiled on Linux only; the keys are refused elsewhere), Windows, relays, SOCKS, TCP, GSO, jumbograms, IPv6 OS hints (rejected until a 7.0 amendment), the C host hint route and the R/I tiers (later Task 7 stages). The C FFI owner and JNI guards are Task 5 ([DPLPMTUD_FFI.md](DPLPMTUD_FFI.md)).
