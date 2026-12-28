# DPLPMTUD owning C API (opt-in)

Status: implementation of DPLPMTUD plan Task 5 under the approved R3 contract (`docs/superpowers/specs/2026-10-30-dplpmtud-wire-contract.md`, sections 6-11). It is **additive, opt-in per tunnel and disabled unless a context is created with a preferred or required policy**. A tunnel without a context keeps every existing behavior. This is not a platform-support statement: the measured scope is listed at the end.

The API lets an embedder that owns its own sockets and event loop run E discovery (authenticated in-tunnel capability negotiation and full-size probes, R3 section 4) with an existing `wireguard_tunnel`. The library owns authentication, evidence, matching, finite budgets and state. The host owns sockets, scheduling, the send of every returned datagram and every byte it was handed.

## Entry points

| Function | Purpose |
| --- | --- |
| `wireguard_pmtu_create_v1(tunnel, config, path, now, &out)` | Attach a context exclusively. Policy 0 returns 1 and attaches nothing. |
| `wireguard_pmtu_path_v1(ctx, path, now)` | A trusted route/socket change, with a fresh `path_generation`. |
| `wireguard_pmtu_update_v1(ctx, update, now)` | Change the content-padding MTU and/or keepalive range. |
| `wireguard_pmtu_write_v1(ctx, src, len, inner, limits, now, dst, dst_len, result)` | One outbound inner IP packet. |
| `wireguard_pmtu_read_v1(ctx, src, len, rx, limits, now, dst, dst_len, result)` | One received UDP datagram with tentative path metadata. |
| `wireguard_pmtu_poll_v1(ctx, limits, now, dst, dst_len, result)` | Deadlines, cancellations, notices and at most one new output. |
| `wireguard_pmtu_event_v1(ctx, event, now)` | A send completion, Writable, or Activate. |
| `wireguard_pmtu_status_v1(ctx, now, status)` | Status after processing deadlines at `now`. |
| `wireguard_pmtu_destroy_v1(ctx)` | Detach and free; NULL is a no-op. |

Seven further entry points form *Version 2* below: one configured secondary target and host size reports.

`wireguard_ffi.h` declares them with the records and every numeric value below. `scripts/ffi-layout-check.c` (C11) and `scripts/ffi-header-cpp-check.cpp` (C++17) pin every record field's offset and width, each record's size and alignment, and each signature, at 32 and 64 bits; `ffi::pmtu_tests::pmtu_ffi_layout_is_pinned` asserts the same literals in Rust.

## Preconditions (the host's obligations)

- **Lifetime.** Create on a live tunnel; destroy the context before `tunnel_free`. Freeing the tunnel first, using a destroyed context, or racing calls is an API lifetime violation that a C pointer API cannot detect; the library does not claim to recover from it. Destroy cancels owned outputs and releases retained storage; it does not touch the host's sockets.
- **Threads.** Calls on one context and its tunnel are serialized by the host. The library still takes the context's lock and then the tunnel's lock for each call, so a concurrent legacy call blocks and is then refused rather than corrupting state.
- **Memory.** Every pointer is borrowed for the call only; nothing is retained. Mandatory record pointers are non-NULL and 4-byte aligned. A data pointer may be NULL only with length 0. The caller supplies memory readable or writable for every declared size (a record's `struct_size`). No two ranges of one call -- `src`, `dst` and every record at its declared size -- may overlap. Range ends are computed with checked arithmetic before anything is read; an arbitrary dangling address cannot be made safe and is not tested.
- **Clock.** `now_ms` is the host's monotonic milliseconds. A value earlier than the previous call's is -3 and changes nothing. The host services the context at or before `result.next_deadline_ms`/`status.next_deadline_ms`, and whenever a socket becomes writable while an output is blocked. The library has no thread, timer or wait of its own, and the legacy `wireguard_tick` is refused while attached, so that deadline covers everything the context does without input -- WireGuard's own timer work included (see *Scheduling* below). A host needs no timer of its own.
- **Qualification.** The host reports in `qualification_bits` only what the socket read back: direct UDP (1), no fragmentation (2), cached-PMTU bypass (4), one datagram per send and receive -- no GSO/GRO (8), exact receive -- no truncation (16). E requires all five; Linux uses `IP_PMTUDISC_PROBE` / `IPV6_PMTUDISC_PROBE` with `IPV6_DONTFRAG`, `UDP_SEGMENT 0` and `UDP_GRO 0`, read back with `getsockopt`. Attach refuses a path without all five. A later path that lacks any bit, through `path_v1` or an adopted candidate, takes no part in discovery from the moment it is current. That includes the authenticated packet whose adoption makes it current. On such a path the old negotiations and any queued acknowledgment are discarded first. Authenticated CAP_REQ or PROBE frames are consumed without an acknowledgment or an observation, and no CAP_REQ, PROBE or acknowledgment is sent. Required-mode inbound delivery stays closed. Ordinary WireGuard traffic is unchanged. A fresh path with all five bits restores discovery: delivery reopens only after a new negotiation and base evidence on it. An adopted candidate's codec sizes also apply before its adopting packet is dispatched, so a CAP_REQ that moves the path is answered under the new path's sizes the first time.
- **Host features.** `host_features` 7 says the host injects source feedback (1), sends encrypted IPv4 fragment outputs (2) and handles inner IPv6 below MPS 1280 as unsupported (4); the initial scope requires all three, else create is -10.

## Records

All records use `uint32_t`, `uint8_t` arrays and `wgp_u64` (two native `uint32_t`, low word first: a numeric pair, not a byte cast) only: no `bool`, enum, `size_t`, pointer or native 64-bit field, so 32- and 64-bit layouts are identical. Each starts with `wgp_hdr { struct_size, abi_version, flags, reserved }`.

| Record | Size | Role |
| --- | ---: | --- |
| `wgp_config_v1` | 64 | policy, family, base/floor/maximum/fallback/bootstrap/receive U (0 = profile default; fallback 0 = none), host_features, profile_id 1 |
| `wgp_path_v1` | 56 | host path and profile tokens, hard U, actual IP header bytes, qualification bits, family |
| `wgp_rx_v1` | 104 | nested candidate path, observed source family/port/address, original U, receive flags |
| `wgp_limits_v1` | 32 | this call's transport, control and candidate caps |
| `wgp_inner_v1` | 64 | local IPv4/IPv6 feedback sources and their validity flags |
| `wgp_event_v1` | 64 | completion kind, refusal code, handle, acceptance time, path/profile tokens, actual U, numeric limit |
| `wgp_result_v1` | 96 | what a call produced (below) |
| `wgp_status_v1` | 192 | status, with presence bits |
| `wgp_update_v1` | 48 | update mask, padding MTU, keepalive range, fresh profile token |

**Extension rule.** `struct_size` from the record's known size to 1024 is accepted, and bytes past the known size must be zero; `abi_version` must be 1 and `flags`/`reserved` 0. A nested record (the candidate path inside `wgp_rx_v1`) must declare exactly its known size. A short or oversized record, NULL, misalignment or overlap is -1; an unknown version, flag, reserved bit, unknown field bit or nonzero tail is -2. Either writes no byte of the result record. Every other return writes the whole known part of the result (`[16, 96)`); the caller's header and any declared tail are never written. Status writes `[16, 192)` the same way.

**Units.** U is the complete UDP payload, S4 included, outer IP and UDP excluded. `maximum_u` is converted once, with the creating path's actual header bytes, to the outer cap that profile 1 bounds by 1500 (so at most 1472 on a 20-byte IPv4 header). IPv4 base/floor are 1200/548; IPv6 base and floor are `1280 - ip_header_bytes - 8`. Within the creating path's profile, `base_u` may lower the starting size (which is also the same-path recovery cap) and `floor_u` may raise the floor. With `floor_u` 0 the profile supplies the floor, and an otherwise valid `base_u` below it starts at that floor: on IPv4, `(base_u, floor_u) = (500, 0)` succeeds and starts at 548, with initial, floor and a defaulted bootstrap all 548. When both are nonzero, a `floor_u` above `base_u` is invalid at creation: on IPv4, `(700, 800)` returns -3. Nothing may raise the profile base or lower the profile floor. A later path of the configured family keeps both values, clamped into that path's profile: an IPv6 profile follows the header bytes, so on IPv6 the values move with it. A path of the other family uses that family's own profile. `bootstrap_u` 0 means the floor in use. Zero is never "unlimited": the three per-call limits must each be 1..65507 (else -3).

## Results

Return values: 0 output, 1 no output, 2 backpressure; -1 invalid record/pointer/overlap, -2 unsupported ABI/version/flags, -3 invalid bounds/time, -4 busy/already attached, -5 transport unqualified, -6 bootstrap profile too large, -7 stale/unknown/duplicate handle or token, -8 destination too small, -9 entropy failure, -10 unsupported adapter, -11 unavailable, -12 oversized inner, -13 inner IPv6 unsupported, -14 send outcome unknown. `result.code` is 0 for a non-negative return and the positive magnitude otherwise; `result.reason` uses the status reason namespace.

Result kinds: 0 none, 1 network output, 2 received inner IPv4, 3 received inner IPv6, 4 local source feedback, 5 status changed, 6 canceled output handle. Event flags: 1 input cryptographically accepted, 2 peer authenticated, 4 path adopted, 8 session changed, 16 more poll work, 32 network handle valid, 64 E probe output, 128 control output, 256 application/fragment output. For a network output, `next_deadline_ms` is that output's local deadline; otherwise it is the context's next deadline (0 when none).

| Operation / outcome | `input_consumed` | Host action |
| --- | --- | --- |
| write refused before acceptance: short `dst` (-8), invalid bounds, required gate, busy class, pending cancellation, pool exhausted, no session (2) | 0 | Keep the packet; retry after readiness or capacity, never in a busy loop. A handshake returned with it (kind 1) is a separate output to send. |
| write accepted: data (kind 1), the first IPv4 fragment (kind 1), source feedback (kind 4, reason 19) | 1 | Never resubmit; poll for further fragments. |
| write after acceptance with a terminal disposition: -12 (feedback suppressed), -13 (inner IPv6 below MPS 1280) | 1 | Drop the packet; do not replay. |
| read refused before processing: short `dst` (-8), bad metadata (-3), token reuse (-7), a mandatory WG answer that cannot be owned (2) | 0 | Fix storage/metadata or wait for capacity, then retry the same datagram. A refusal with flag 4 (adopted, see below) is retried on the adopted path after the records it queued are polled. |
| read attempted: authenticated, malformed, unauthenticated, retired socket or stale token | 1 | Do not retry. `event_flags` distinguish authentication and adoption. |
| poll, status, path, update, event | 0 | No application input is accepted. |

`read_v1` needs `dst_len >= max(src_len, current transport cap, largest mandatory datagram)` -- checked before anything authenticates or consumes replay state. No plaintext is valid on an error. Flags may accompany an error after a state commit (an adoption whose new path could not be configured).

## Outputs and the host-owned ciphertext lifecycle

At most three outputs are outstanding: one initiated CAP_REQ/PROBE, one receive-generated response (a WG handshake response or keepalive, a cookie reply, or an E acknowledgment) and one ordinary output (data, IPv4 fragments, timer keepalives, handshakes, junk, imitation and queue drains). Every network output gets a nonzero handle, never reused within the context. Each call returns at most one output.

1. The host sends the returned bytes once, routed by `result.path_generation` (a cookie reply goes to its observed candidate source; everything else to the trusted path's endpoint, which may be a just-adopted one).
2. It reports the attempt with `wireguard_pmtu_event_v1`, with the handle and the path/profile tokens from the result:
   - **Sent** with `actual_u` equal to the full output length and `accepted_at_ms` such that issue time <= accepted_at <= event time. A full Sent is never delivery evidence. A short `actual_u` is a terminal unknown (-14).
   - **WouldBlock**: keep the identical bytes; wait for the socket to be writable; report **Writable**, then send the same bytes again and report Sent. Nothing is re-encrypted. A Sent for a blocked output without the Writable first is -7.
   - **Refused** (code 1 size refusal without a numeric MTU, 2 local interface bound -- with `numeric_limit_u` it lowers the hard ceiling of the active path when the refused output was sent on it, and never confirms anything; a cookie reply routed to an unadopted candidate path just completes, leaving the active path, its ceiling and its outputs as they were, 3 queue pressure, 4 other) or **OutcomeUnknown**: terminal; the bytes are never retried.
3. The host drops its copy on Sent, a terminal refusal or unknown, a kind-6 cancellation, or at the output's local deadline. It never sends a datagram after its deadline or after its cancellation, even before the cancellation record is polled.

A path, profile, session or cap change -- including a smaller host cap in a later call, see below -- cancels every unsent output whose binding no longer holds; each produces one kind-6 record (at most three), which `poll_v1` returns before anything else. **While a cancellation record awaits the host's poll, no new handle is allocated**: writes and reads that would need one return backpressure (2, consumed 0). This is the host-visible barrier R3 requires -- the host learns every invalid handle before any new output exists. An output that passed its local deadline is simply gone: an event for it is -7. The initiated output stays outstanding after its Sent until its acknowledgment or network timeout.

Every output is capped anew at each call: ordinary and control outputs by the minimum of the call's `transport_u`/`control_u`, the controller's operational (or bootstrap) cap and the path's hard ceiling; only a PROBE may use `candidate_u` (still bounded by the peer's receive allowance, the local maximum and the hard ceiling). An unused candidate cap authorizes nothing else.

**Caps and outstanding buffers.** Completion events carry no limits record, so the caps of the most recent *valid* `write_v1`, `read_v1` or `poll_v1` govern the host's outstanding buffers too: before that call allocates or produces anything, every Ready or WouldBlock output larger than its class's new cap -- `transport_u` for data, IPv4 fragments, drained packets and keepalives; `control_u` for handshakes, WG responses, cookie replies, junk and imitation datagrams, CAP_REQ and E acknowledgments; `candidate_u` for a PROBE -- is canceled with reason 10 (`local_bound`), a host-visible kind-6 record, after which its Writable or Sent is -7. A canceled IPv4 fragment ends its drain as a partial drop (reason 18) and releases the retained original. A smaller cap is a local constraint, not path evidence: nothing is confirmed or lowered by it, a canceled CAP_REQ/PROBE is local pressure for the controller rather than a loss, and a later larger cap applies to new outputs only -- a canceled handle never returns. A sent output cannot be recalled. A call whose limits are invalid (-3) changes nothing.

The same bound applies to every unsent output whatever produced it -- data, keepalives (including the keepalive completing a handshake response), fragments, handshakes, junk, imitation, E outputs -- and also includes the context's current operational (or bootstrap) cap and the path's hard ceiling; only a PROBE is bounded by the hard ceiling and local maximum instead. So when a Refused event with a numeric `numeric_limit_u` lowers the path ceiling, every held output above the new bound is canceled within that event call: its record is queued before any further allocation, and its Writable or Sent is -7 at once, with no poll needed in between. A serialized datagram is never truncated or resealed to fit. Outputs whose sizes are mandatory (WG handshake messages, CAP_REQ, E acknowledgments, cookie replies) cannot exceed a bound the path accepts.

**Mandatory WG answers.** The handshake response to an initiation and the keepalive completing a handshake response must be owned before the handshake commits. Read refuses that commit (returns 2, consumed 0) when the answer could not be owned: when the call's caps, the response class or a handle cannot hold it, before authentication; and, after authentication (which includes WireGuard's replay check, so nothing is consumed), when the receive's own effects would bar it -- adopting a new source cancels the old path's unsent outputs, and a new current session cancels an unsent initiated request, and either queues a record that bars the answer's handle. In the adoption case the adoption still happens (flags 2 and 4, with 16): the host commits the new endpoint, polls the cancellation records, and retries the identical datagram, which is then answered on the adopted path. In the session case the host first completes its unsent CAP_REQ/PROBE (sends it, or lets it reach its deadline).

Everything the context must do once such a handshake commits is settled before the commit too. The fresh epoch nonces the adoption and a response's new session need are drawn first. A candidate the context could not adopt (its configuration does not fit there) is refused first. If either fails, read returns -9 (entropy) or that configuration's error, with consumed 0, flag 2 (the peer authenticated) and no adoption, session change, handshake or replay state moved; the identical datagram succeeds once entropy is available again. Authenticated transport data, which needs no answer, is unchanged: if its adoption's or session's nonce cannot be drawn after it is accepted, the context stops, as any other failed epoch nonce stops it. An optional E acknowledgment refused for a busy class is dropped with a diagnostic; matching ACKs and data are always processed.

## Ingress and paths

`read_v1` takes the observed source and a candidate path as tentative metadata. The host gives a fresh token to a new observed source or socket and keeps the current token for the current endpoint; it commits a new remote endpoint only when the result carries flag 4 (path adopted). The library authenticates and replay-checks once, adopts an eligible authenticated candidate atomically (invalidating the old path's identities and unsent outputs first), then dispatches under the candidate's conservative cap. Forged packets and cookie replies never adopt. Reusing the current token for a different observed source, or one tentative token for two sources, is -7 with nothing consumed. A fresh token is one above every token seen, as for `path_v1`. The context remembers the source of its 8 most recent tentative tokens, however candidates interleave; each stays valid for its own source until a path change makes it stale. A tentative token at or below the highest seen whose source the context does not remember (never observed, or no longer among those 8) is likewise -7 with nothing consumed: the host tags that source with a fresh token. A retired socket (receive flag 2) or a stale token is discarded before authentication. Truncation (flag 1, `original_u` larger than the bytes) still authenticates but supplies no evidence.

`path_v1` is for trusted route/socket changes only -- including a socket replaced at the same address -- never for reacting to an unauthenticated source. Its token must exceed every token seen; its profile token must be the current one. A family change derives the new family's base and floor; a path of the configured family clamps the configured values into its profile (see Units).

## Inner packets and source feedback

`write_v1` validates the inner packet before encryption against the effective inner MPS (`U - 32 - S4` under the current caps). DF=0 IPv4 that does not fit is retained (one original per context, at most 65535 bytes, reserved in the process-wide 8 MiB pool before acceptance) and drained as **encrypted** fragments, one per call, each capped again; a cap or path change mid-drain cancels the unsent fragment, drops the rest and reports reason 18 (`partial_drop`) without replaying anything -- as kind 4 with the original's eligible feedback, else kind 5. The original and its reservation stay until the **final** fragment's own terminal event. Its Sent releases them. Its cancellation (kind 6), refusal or failure reports exactly one reason-18 partial drop, with eligible feedback, and releases them once. DF=1 IPv4 and IPv6 above an MPS of at least 1280 produce source feedback (kind 4, reason 19): ICMP fragmentation-needed or ICMPv6 Packet Too Big from the `wgp_inner_v1` local source toward the original source. The host injects it into its tunnel interface toward the source; generation is not injection. Inner IPv6 below an MPS of 1280 is -13, with no fabricated feedback and no IPv6 fragments. Feedback is limited to 10/s per context and 100/s process-wide.

On Linux the injected packet's source is the host's own tunnel address, so the kernel drops it as a martian unless the tunnel interface accepts local sources (`net.ipv4.conf.<tun>.accept_local=1`, with reverse-path filtering off for it); the conformance lab sets both inside its own namespaces.

The FFI owner treats the host's tunnel interface as a point-to-point layer-3 link: unicast link layer, and -- as part of host feature 1 -- the host does not route directed broadcasts of its own tunnel prefixes or anycast sources into the tunnel. Without a valid local source for a family, feedback for that family is suppressed (-12), never sourced from a guess.

## Gates, activation and status

Preferred mode sends application data once a session and an operational cap exist; required mode sends only after this direction's own confirmed base and delivers received data only after a current inbound negotiation and a validated base probe from the peer (inbound observation never populates `confirmed_u`). A blocked write is backpressure with `input_consumed=0`: the host keeps the packet (no hold-first-packet policy here). Creating a context and an Activate event each create one bounded activation demand; with no session it may request one ordinary handshake cycle. That handshake stays owed by the context across a temporary refusal -- a control cap or `dst` too small for the initiation, a busy ordinary class, pending cancellation records -- and is produced by a later poll at an advertised deadline, with no new Activate or write. It is released when the context produces it, when WireGuard takes the cycle over (an initiation in flight, or a junk/imitation burst prepared ahead of it), when a session is usable, or when one handshake cycle's time (`REKEY_ATTEMPT_TIME`, 90 s) has passed since the Activate without it ever starting. A repeated Activate does not extend that time, and a cycle that ended never restarts on its own. Every call settles an ended request first, at its own time, so an Activate at or after that end is a new request with its own 90 s -- whether the host polled, read status or did nothing at that time before it. Polls, status reads and control traffic never refresh activity, a demand or the readiness handoff. Receiving E requests is answered within the response budgets without starting local discovery.

`status_v1` processes deadlines at `now` first, so an expired confirmation is never shown. Absent values are 0 with their presence bit clear (1 operational, 2 hinted, 4 confirmed, 8 upper, 16 inner IPv6 unsupported, 32 provisional, 64 confirmation age, 128 next deadline, 256 confirmation due, 512 evidence expiry, 1024 activation deadline, 2048 observed U, 4096 readiness handoff). `queued_inner_bytes` (retained originals and feedback quotes) and `outstanding_outputs` are separate from `pending_count` (the initiated request). Legacy calls refused while attached surface once as a kind-5 result with reason 17.

## Legacy calls while attached

| Entry point | While attached |
| --- | --- |
| `wireguard_write`, `_read`, `_tick`, `_force_handshake` and their `_ex` forms | `WIREGUARD_ERROR`, size `WIREGUARD_ERROR_PMTU_API_REQUIRED` (20), before the operation sequence, input, nonce, replay window, queue or timer; a `wireguard_packet_info` passed with it is not written |
| `wireguard_set_content_padding_mtu`, `wireguard_set_persistent_keepalive_range` | `false`, nothing changed; use `wireguard_pmtu_update_v1` |
| `wireguard_stats`, `wireguard_get_persistent_keepalive_range`, key helpers | unchanged (read-only) |
| JNI `wireguard_write`, `_read`, `_tick` | op `WIREGUARD_ERROR` (2), size 20, through the existing translation; driving an attached tunnel from Java is not supported |
| Rust `Tunn::encapsulate`, `decapsulate`, `decapsulate_from`, `decapsulate_from_with_metadata`, `update_timers`, `format_handshake_initiation` | `TunnResult::Err(WireGuardError::PmtuApiRequired)` |
| Rust `set_persistent_keepalive_range` | `false` |
| Rust `try_set_obfuscation` | `Err("DPLPMTUD owning API required")` |
| Rust `set_static_private`, `set_obfuscation`, `set_content_padding_mtu`, `set_persistent_keepalive`, `set_preshared_key` | no-op, counted as `legacy_api_refused` |
| `tunnel_free` | destroy the context first (lifetime precondition) |

A tunnel that was never attached, or whose context was destroyed, behaves exactly as before. The owning context reaches the tunnel only through a private capability tied to its own attachment token; there is no public toggle or detach-around-call.

**Replacement.** `update_v1` changes only the content-padding MTU and keepalive range, atomically after validation. The whole update -- mask, values, profile token, nonce -- is validated before the context moves: an invalid update changes nothing, not even its clock, so a later call at the previous time is still valid; a valid one processes its `now` first, like every call; it is a same-path profile change (fresh profile token): evidence is invalidated, unsent outputs are canceled and the operational cap never rises. Any broader AWG, S1-S4, H1-H4, imitation or key change needs a deliberate destroy and a new tunnel/context. On a same-peer, same-physical-path replacement the host carries the old operational cap into the new configuration's `base_u` (and `fallback_u`/`maximum_u` as needed) until fresh evidence; an administrative bound change is configuration, never discovery.

## Version 2: a secondary target and host size reports

Approved contract: `docs/superpowers/specs/2026-11-12-dplpmtud-secondary-contract.md`, section 13. Everything above stays as it is: the nine version 1 entry points, their records, their bytes and `WGP_ABI_VERSION` 1.

| Function | Purpose |
| --- | --- |
| `wireguard_pmtu_create_v2(tunnel, config, credential, path, now, &out)` | As `create_v1`, with an optional secondary target and size reports enabled or not. |
| `wireguard_pmtu_write_v2`, `read_v2`, `poll_v2`, `status_v2` | The version 1 calls with a `wgp_result_v2` / `wgp_status_v2`. |
| `wireguard_pmtu_secondary_v2(ctx, update, credential, now)` | Replace the target, the credential or both, or disable the secondary. |
| `wireguard_pmtu_hint_v2(ctx, hint, quote, len, now)` | Report one size error the host's socket received. |

**Which call works on which context.** The context type is the same.

| Call | on a `create_v1` context | on a `create_v2` context |
| --- | --- | --- |
| `write`, `read`, `poll`, `status` v1 | as before | -2, nothing written |
| `write`, `read`, `poll`, `status` v2 | works; only version 1 values appear and the added fields are 0 | works |
| `path`, `update`, `event`, `destroy` v1 | as before | works |
| `secondary_v2`, `hint_v2` | -10 | works |

**Records.** `wgp_config_v2` (120), `wgp_credential_v2` (64), `wgp_secondary_v2` (80), `wgp_hint_v2` (96), `wgp_result_v2` (112) and `wgp_status_v2` (272 bytes) carry `abi_version` 2; the version 1 records passed beside them (`wgp_path_v1`, `wgp_inner_v1`, `wgp_rx_v1`, `wgp_limits_v1`) keep 1. The first 96 bytes of a version 2 result and the first 192 of a version 2 status are laid out as in version 1.

**Order of refusal.** Pointers and alignment, sizes, then range ends and overlap (-1, nothing written, the create slot untouched); then every record's version, reserved words, unknown bits and tail (-2); then, for `create_v2` and `secondary_v2`, whether the credential is present exactly when it must be (-1), values (-3) and host bits, compiled features and sizes (-10). `secondary_v2` checks whether the kind of context and its host bits allow a secondary at all (-10) before it looks at values. A refused call changes nothing, the clock included.

**The secondary target.** A UDP responder (tier 2, R; inner IPv4 only) or the target's own ICMP echo (tier 3, I). The operator names it; the library never chooses one. It is asked only after the peer's own exchange (E) has failed for good, and every configuration change starts E again.

- `host_features` needs `WGP_HOST_TARGET_ROUTED` (8): the host asserts that it routes the target into this tunnel's peer.
- `secondary_scope` is the operator's statement of where the target lives. The status repeats it (`secondary_scope_asserted`); a confirmed size carries it as `evidence_scope` 2 to 5. It is never evidence of delivery to anything else.
- Policy 2 (required) with a secondary is -10: only E can satisfy a required gate.
- The target's smallest request must fit both the configured floor and the bootstrap cap, S4 included, or the call is -10.
- A request is an ordinary kind-1 output with event flag 512: send its bytes once and report it, like any other. A reply that the library claims is consumed inside `read_v2` (flag 1024, not delivered to the TUN), and `secondary_disposition` says what became of it. Every other packet, the target's included, follows the rules of ordinary traffic and has disposition 0.
- After `secondary_v2` returns 0, poll: outputs not yet sent were canceled. A request already sent ends silently.
- After a target or credential change, a late reply to the previous epoch's requests is still claimed, as stale (4), but only for a limited time: until the latest network deadline of a request of that epoch or 16 s after the change, whichever is earlier. Only one previous epoch is kept, so another change forgets the older one. Disabling the secondary (mask 4) ends the claims of the current and the previous epoch and of reply fragments at once. After that, or once an epoch is forgotten, an otherwise valid old reply is ordinary traffic: it can reach the TUN and has disposition 0.
- `secondary_v2` settles what is due first, like every call: a session that has ended, a tier selection. It returns -4 if the generations left do not cover both that and the update, and -9 if their random numbers cannot be drawn or repeat the value in force. Both come before the call is admitted and change nothing. -11 can also come after that: if the new deadlines do not fit in the clock's range, the update is in force and the state is Error, so read the status. The count of generations is exact, so work that falls due without using a generation never causes a refusal. Everything is decided at one reading of the clock: what falls due during the call is left for the next one.

**The credential.** `create_v2` and `secondary_v2` read the caller's record during the call. The library keeps one copy, wiped when it is replaced, disabled or destroyed; the caller wipes its own. No status, log line or error shows a secret; the key identifier is not secret.

**Size reports.** With `hint_features` 1, the host may pass on what its socket reports (`EMSGSIZE`, an ICMP or ICMPv6 size error), with the quoted bytes when it has them. No report confirms a size, raises one or replaces a probe. The return value says whether the report was accepted:

- **0: validated**, counted in `hints_applied`. Only an IPv4 "fragmentation needed" report (origin 2, type 3, code 4, kind 1) with a usable MTU can get this far. It must also be at most 16 s old and carry the right path token and destination. Sizes are compared as UDP payload, after subtracting the IP and UDP headers from the reported MTU. If the quote identifies one recently sent datagram, the result must be smaller than that datagram. Otherwise it must be smaller than the operational size, if there is one: after discovery has failed (state Error) there is none, and a valid report is still recorded, without restarting discovery. `os_hint_u` and `os_hint_grade` then show it. That can be all it does.
- **1: ignored**, counted in `hints_ignored`, with no effect of its own. This is every other well-formed report: any ICMPv6 or local one, any on an IPv6 outer path, and also duplicates, old reports and those for another path token or destination. A report can be ignored although it names the right flow.
- **Below 0: refused.** A malformed record or an impossible value is -1, -2 or -3, and a context without size reports is -10; neither is counted. -11 means that discovery is unavailable: usually the report was not looked at, but a deadline overflow after validation still counts it in `hints_applied`.

What a validated report can do depends on its grade and on the state. If its quote identifies one recently sent datagram (`os_hint_grade` 1), it can limit the upward search for up to ten minutes, end a probe that is too large, lower the configured fallback, or make the context drop a larger confirmed size and search again. If it only names the flow (grade 2), it can at most bring the next confirmation forward, once for each confirmation held, and does not extend that one's expiry.

## Process-wide accounting and clocks

Initiation (10/s, 16 KiB/s), response (100/s, 64 KiB/s) and inner-feedback (100/s) budgets and the 8 MiB retained pool are one process-wide authority shared by every context and, on Linux, every Device (`pmtu::shared`). Creating another context or Device never replenishes them. Per-context timing -- deadlines, leases, per-peer pacing and the per-peer response bucket -- runs on the host's clock. The shared buckets are charged on one accounting clock (a monotonic epoch shared with the Device): for the one call that uses them, every bucket is first refilled on the accounting clock, so the credit it earned is settled. Then the buckets are moved into the host's domain and back. Refills are therefore real elapsed accounting time, however young the host's clock is, and polling one class never erases the other's credit. Retry instants come back in host time, and a jump of the host's clock alone earns nothing. The accounting clock never decides a deadline or evidence. A host must service all its contexts and their deadlines fairly; the library promises nothing for a context the host never calls, and 10 probes/s cannot keep 1000 peers confirmed at once.

## Logging

No host callback runs while a context, tunnel or accounting lock is held. Lines the `set_logging_function` callback would receive during a `wireguard_pmtu_*` call are held (at most 64, then counted) and delivered after the call releases its locks; the callback may call back into the API.

## Using it from C

```c
#include "wireguard_ffi.h"
#include <string.h>

static struct wgp_hdr hdr(uint32_t size)
{
    struct wgp_hdr h = {size, WGP_ABI_VERSION, 0, 0};
    return h;
}

int attach(struct wireguard_tunnel *t, uint64_t now, wireguard_pmtu_v1 **ctx)
{
    struct wgp_config_v1 c;
    struct wgp_path_v1 p;
    memset(&c, 0, sizeof c);
    memset(&p, 0, sizeof p);
    c.hdr = hdr(sizeof c);
    c.policy = WGP_POLICY_PREFERRED;
    c.family = WGP_FAMILY_IPV4;
    c.host_features = WGP_HOST_FEEDBACK_INJECTION | WGP_HOST_ENCRYPTED_FRAGMENTS |
                      WGP_HOST_IPV6_UNSUPPORTED;
    c.profile_id = WGP_PROFILE_1;
    p.hdr = hdr(sizeof p);
    p.path_generation.lo = 1;    /* the host's socket/route token */
    p.profile_generation.lo = 1;
    p.hard_u = 1500 - 20 - 8;    /* the route's interface MTU as U */
    p.ip_header_bytes = 20;
    p.qualification_bits = 31;   /* only what the socket read back */
    p.family = WGP_FAMILY_IPV4;
    struct wgp_u64 n = {(uint32_t)now, (uint32_t)(now >> 32)};
    return wireguard_pmtu_create_v1(t, &c, &p, n, ctx);
}
```

The loop then is: on every socket datagram `read_v1`; on every tunnel-interface packet `write_v1`; at least at each returned deadline and after each output's completion `poll_v1` until it returns 1; send every kind-1 output and report it with `event_v1`; deliver kinds 2/3 and inject kind 4 into the tunnel interface; drop retained bytes on kind 6. `tests/pmtu/task5_ffi_host.c` is a complete host built exactly this way: by default it sleeps only until the advertised deadline, a held output's local deadline or a socket/TUN/control event, with no timer of its own.

### Scheduling

`next_deadline_ms` (result, for anything but a network output; status, with presence bit 128) is the earliest instant the context does something without input: the controller's and the E codec's deadlines, an outstanding output's local or network deadline, an admission retry, and WireGuard's own timer work -- a handshake retransmission or the end of its cycle, a passive or persistent keepalive, a rekey, a session's or the key material's expiry, a cookie's expiry, the next datagram of a pending junk/imitation burst, and the handshake an Activate requested. Noise reports that work on its own clock; the library converts it into the host's at the call that returned it, rounding up, so polling at the returned instant finds it due.

Where the deadline is WireGuard's, it is therefore `now` plus the wait left on that other clock. Two calls at the same `now`, made a few milliseconds apart, can report it a few milliseconds earlier the second time; nothing else of a status changes that way.

A deadline equal to the call's `now` means work is due now: poll. It is advertised only while a poll can produce it -- while the ordinary output class is busy or a cancellation record is pending, the completion, the record or that output's own deadline wakes the host instead. If a poll still cannot produce due WireGuard work or an owed Activate handshake (a host cap or `dst` too small for it), the next deadline is 250 ms after that poll (the Device's own service interval), and polling earlier does not postpone it. A valid status or poll at the same time never moves a deadline that is already owed; an invalid call changes nothing.

## Using it from Rust

```rust,ignore
use boringtun::pmtu::{CallLimits, InnerFacts, MonotonicMillis, OwnerConfig, PathFacts, PmtuTunnel};

let mut pmtu = PmtuTunnel::attach(&mut tunn, &config, &path, MonotonicMillis(now))?
    .expect("preferred or required attaches");
let out = pmtu.write(&packet, &InnerFacts::default(), &limits, MonotonicMillis(now), &mut buf);
// While `pmtu` lives, `tunn` cannot be borrowed for a legacy call.
pmtu.detach();
```

`PmtuTunnel` (the stable Rust name of the owning wrapper) exclusively borrows the `Tunn` and never hands it out; its inputs and outputs (`OwnerConfig`, `PathFacts`, `RxFacts`, `CallLimits`, `InnerFacts`, `HostEvent`, `ProfileUpdate`, `CallOutcome`, `OwnerStatus`) carry the C records' fields and meanings with `Option` in place of zero-plus-presence. A compile-fail doctest shows a legacy call cannot borrow the tunnel while it is attached. Verified evidence types keep their private constructors.

## Tested scope

- Entry-point tests (`ffi::pmtu_tests`) drive two real tunnels through the exported functions, natively and with the mock clock, covering every rule above; `device::pmtu_tests::pmtu_coexistence_shares_one_accounting_authority` covers a Device and an FFI context in one process.
- `tests/pmtu/task5_ffi_conformance.sh` runs two independent `task5_ffi_host` processes over qualified UDP sockets in network namespaces it creates, for IPv4 and IPv6 outer paths, connected and unconnected sockets, preferred and required modes, a plain WireGuard and an AWG S4 profile, with captures decoded independently; it also runs an old C caller built against the previous header. Its results qualify only the measured Linux kernel, socket profile and lab.
- `tests/pmtu/task7_ffi_v2_conformance.sh` runs a version 2 host, `task7_ffi_v2_host`, over qualified IPv4 UDP sockets against the unchanged version 1 host and a stock amneziawg-go, and judges every call from its logged bytes and independent captures; `tests/pmtu/task7_v1_host_compat.sh` runs the whole suite above with a caller built from the header and host of the last commit before version 2 (*Stage 7.F* in [DPLPMTUD_QUALIFICATION.md](DPLPMTUD_QUALIFICATION.md)).
- The JVM guard runner (`tests/pmtu/task5_jni_guard.sh`) attaches a version 1 or version 2 context to a JNI-created tunnel through a test-only shim and checks that the JNI aliases refuse with error 20 and recover after destroy.
- Windows i686 and x86_64 builds with Rust 1.75 are a build gate only. No Windows, macOS, relay, SOCKS, TCP, GSO, jumbogram, inner IPv6 target or outer IPv6 behavior of version 2 is qualified.
- The plan Task 6 matrix ([DPLPMTUD_QUALIFICATION.md](DPLPMTUD_QUALIFICATION.md)) retains this conformance suite and adds 1000 host pairs driven through these entry points on one accounting authority under three host service orders. Initiations of every context and every Device owner of the process share one first-come-first-served order; a context still waiting for its turn reports a deadline at most 100 ms ahead, and a host that calls each context by its reported deadline keeps that context's place (see *Many peers* there).
