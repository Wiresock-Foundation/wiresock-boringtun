# R3 owner approval addendum

**OWNER APPROVED for the design contract and recommended choices. Implementation NOT AUTHORIZED.** Approval recorded on 2026-10-30 at 16:12:14 Europe/Belgrade (15:12:14 UTC); this is the recording time, not an independently supplied message timestamp. The owner explicitly approved R3 and the recommended choices and authorized a separate documentation commit, while directing that implementation must not start.

The [approval provenance and decision register](2026-10-30-dplpmtud-stage0-audit.md#owner-approval-provenance) identifies the exact owner message and scope. The reviewed R3 snapshot below is preserved byte-for-byte with SHA-256 `c1c8a44290f7ef0ce2a0a8cb4981264a3a9b7acab0fa6b119387af83b43967d7`. Its historical draft/pending-approval labels are superseded by this addendum; its technical contract is unchanged. The containing documentation commit records task-0 completion. Tasks 1-7 require separate applicable implementation authorization; runtime and platform qualification are still unrun.

<!-- BEGIN REVIEWED R3 SNAPSHOT -->
# DPLPMTUD stage-0 wire and host contract

Date: 2026-10-30. Draft revision: R3. **DRAFT — NOT AUTHORIZED FOR EXECUTION.**

This is a concrete proposal for owner and independent protocol/security review, not an approved protocol, existing API, implementation authorization or platform-support claim. Task 0 remains open. The only settled product choice is two extension-capable BoringTun endpoints first, useful one-sided assistance second. Approval of this document and authorization of a bounded implementation task are separate gates.

Exact documentation base: `3f60a4269b402ff25415948c189acf8af130d7c8` on `docs/dplpmtud-plan-2026-10-30`; product source equals `ea0f5f85946ed69fcb0ad2f4dadfb46a672e1c0d`. Read the [design](2026-10-30-dplpmtud-design.md), [plan](../plans/2026-10-30-dplpmtud.md), and [historical review](2026-10-30-dplpmtud-review.md) in that order. The [stage-0 audit](2026-10-30-dplpmtud-stage0-audit.md) records approvals, inspection evidence and review findings. All identifiers and numbers introduced here are proposals.

## 1. Choices proposed for approval

| Decision | Recommendation | Alternative and cost | Approval |
| --- | --- | --- | --- |
| Carrier | Non-IP control plaintext in existing authenticated transport; private magic below | An inner UDP service avoids a new plaintext class but becomes R, with different mapping/trust/return-envelope assumptions; a new outer WG message type creates a larger compatibility/security surface | Pending |
| Negotiation | Explicit per-peer opt-in, directional capability exchange tied to one WG session and path | Out-of-band version pinning alone cannot demonstrate a live compatible peer | Pending |
| Initial scope | E plus configured/local-bound L; portable core and additive FFI, Linux direct-UDP CLI qualification first | Shipping R/I together increases configuration, trust, mapping and test scope; do so only with separate contracts | Pending |
| Defaults | Disabled; explicit preferred or required on opt-in; preferred falls back to L only initially | Default-on sends new control traffic to legacy peers; required-only prevents a useful bounded fallback | Pending |
| IPv6 below inner MPS 1280 | Explicit unsupported-path state, refuse affected inner IPv6 traffic | Encapsulation fragmentation/reassembly or qualified fragmented data mode is a separate project and decision | Pending |
| Host API | Exclusive opt-in attachment, versioned records, poll/event I/O, enforced legacy-call guard | A separate new tunnel constructor avoids attachment but duplicates construction/configuration ownership; host-only discipline leaves a bypass | Pending |
| Operating profile | Retain design's 16/30/600-second, three-attempt, 8-byte-grid profile and rate budgets | Faster timers or larger peer capacity require separately measured policies and acceptance bounds | Pending |

## 2. Source constraints and standards

At the exact source base, `noise/budget.rs:4-116` bounds a complete UDP payload and checks mandatory bytes before consuming state. `noise/session.rs:265-372` seals plaintext, claims nonces and checks AEAD/replay. `noise/mod.rs:1911-1931,2283-2379` commits authenticated transport before IP validation and trims inner IP padding. `noise/op_report.rs:95-180` supplies local session serials, unlike reusable ring indices. `ffi/packet_info.rs:1-105` defines the existing 48-byte record; its layout and old zero-means-unbounded inputs remain unchanged. Device `peer.rs:169` still calls the unbounded timer wrapper. These are integration obligations, not existing DPLPMTUD support.

[RFC 8899](https://www.rfc-editor.org/rfc/rfc8899.html) supplies the probe/confirmation framework and ambiguity of missing feedback; it does not allocate this carrier or these defaults. The [WireGuard protocol](https://www.wireguard.com/protocol/) supplies the existing transport protection; this proposal adds no key derivation or cipher. Linux's [ip(7) documentation](https://man7.org/linux/man-pages/man7/ip.7.html) informs adapter qualification; its linked PMTU option page was unavailable to the research tool. [RFC 8200 section 5](https://www.rfc-editor.org/rfc/rfc8200.html#section-5) informs the inner-IPv6 policy. The encodings, ABI and shipping choices below are engineering recommendations.

## 3. Size, path and trust model

`U` is the complete BoringTun UDP payload, including S4 and excluding outer IP/UDP or external proxy headers. Use distinct `UdpPayloadBytes(u32)`, `InnerIpBytes(u32)` and `IpPacketBytes(u32)` types. Direct UDP has outer size `actual_ip_headers + 8 + U`. Initial absolute U ceiling is 65507 and no larger than the existing serializer/buffer allowance, configured maximum, interface allowance or peer receive maximum. Jumbograms, SOCKS, TCP and other relay transports are unqualified initially.

Each local path generation covers peer identity, endpoint IP/port/family, source/socket generation, interface/route/fwmark, DSCP/flow label, transport qualification and wire profile. A changed physical path clears evidence and starts its own provisional bound. A same-path profile, tier, qualification, session or configuration change invalidates evidence and pending identities without increasing the operational cap. A new session alone is not a new physical path. Host tokens are metadata supplied by a trusted socket owner; they are never accepted as authenticated remote delivery evidence.

The authenticated plaintext length and exact fixed S4 allowance must reconstruct observed original U. Preserve original datagram length and truncation flags before any candidate parsing, prefix removal or trailer trimming. No fragmented/split probe, receiver-truncated datagram or unqualified mapping can promote a size. This is a usable lower bound under the qualified transport assumptions, not proof of a permanent physical maximum or protection against an active intermediary that terminates/reassembles an encapsulation. No unrelated inbound traffic or send success confirms U.

## 4. Proposed E wire encoding, envelope version 1

All multibyte **wire** integers are unsigned little-endian. No native struct casting. The exact eight-byte private discriminator is `f9 42 54 50 4d 54 55 44` (non-IP first byte followed by `BTPMTUD`). This replaces the illustrative `0xF` nibble; neither encoding has owner approval. Dispatch only after successful AEAD and replay acceptance. With extension disabled retain today's plaintext behavior. Enabled recognition requires all eight magic bytes, not merely a first nibble.

All four kinds have this fixed 104-byte header:

| Offset | Bytes | Field | Rule |
| --- | --- | --- | --- |
| 0 | 8 | magic | Exact value above |
| 8 | 1 | envelope_version | 1; unknown envelope version is silently dropped |
| 9 | 1 | kind | 1 CAP_REQ, 2 CAP_ACK, 3 PROBE, 4 PROBE_ACK |
| 10 | 2 | header_len | 104 |
| 12 | 4 | plaintext_len | Exact decrypted length, including authenticated filler |
| 16 | 16 | origin_nonce | Nonzero cryptographically random 128-bit evidence-epoch nonce |
| 32 | 16 | receiver_nonce | Zero in CAP_REQ; otherwise responder challenge for this negotiation |
| 48 | 8 | sequence | Nonzero origin-assigned monotonically increasing ID, fresh per transmitted attempt |
| 56 | 8 | origin_session | Origin's non-reused local session serial, echoed verbatim |
| 64 | 8 | origin_path | Origin's non-reused local path generation, echoed verbatim |
| 72 | 8 | origin_profile | Origin's non-reused local wire-profile generation, echoed verbatim |
| 80 | 4 | requested_u | PROBE/PROBE_ACK target U; zero in capabilities |
| 84 | 4 | observed_u | PROBE_ACK original received U; zero in all other kinds |
| 88 | 4 | supported_versions | CAP_REQ/CAP_ACK bitmap; bit 0 = protocol 1, bit n = n+1 |
| 92 | 2 | selected_version | CAP_REQ zero; CAP_ACK intersection's highest version, or zero; PROBE/ACK exactly 1 |
| 94 | 2 | flags | Zero; unknown flags rejected |
| 96 | 4 | receive_max_u | Capability sender's bounded maximum accepted U; zero in PROBE/ACK |
| 100 | 4 | reserved | Zero |

CAP_REQ length is exactly 128: header plus 24 zero bytes, all authenticated. CAP_ACK and PROBE_ACK length is exactly 104. A PROBE has length `L = target_U - 32 - fixed_S4`, with `104 <= L <= 65507 - 32 - fixed_S4`; every byte from offset 104 to L is zero and authenticated. No optional transport padding, 16-byte rounding, UDP-window padding or random trailer is added to any E control message. Mandatory configured S4 bytes and existing header protection remain. Do not silently disable required header protection or camouflage. Reject a profile the deterministic E serializer cannot represent.

For every E packet, receiver validation requires `original_U = decrypted_len + 32 + expected_fixed_S4`, no residual trailer and no truncation. For PROBE also require `requested_u = original_U`, zero capability-only fields and a live negotiated tuple. For PROBE_ACK require `observed_u = requested_u = pending.actual_sent_U`; its own small datagram length is checked against its own equation, not the forward target. Unknown kind/version, malformed lengths, nonzero reserved/filler bytes, unexpected fields or negotiation mismatch cause no response and no discovery-state change. AEAD/replay consumption already performed is not rolled back.

## 5. Capability lifecycle and session/path binding

Negotiate each direction independently. A sender needs its own matched CAP_ACK before PROBE. Receiving CAP_REQ lets a locally enabled receiver serve that sender but does not authorize the receiver's own upward probes. Configuration starts disabled. AWG version, product name, handshake, keepalive and application traffic never establish E.

1. A real application demand or explicit activation may establish an ordinary WG session under the bootstrap cap. Discovery itself never starts or perpetuates a handshake. Send CAP_REQ only on an existing usable session, a qualified path and local opt-in. Assign a fresh origin nonce on negotiation restart and a fresh sequence per attempt. Record the complete tuple and actual encrypted session serial before serialization.
2. Receiver validates the request and local opt-in after authentication. It retains at most one inbound negotiation per peer, bound to the receiving session serial, adopted path generation and profile. It generates a random nonzero receiver nonce, intersects the version bitmaps and returns a small CAP_ACK echoing origin fields/sequence. `receive_max_u` is the responder's receive allowance; it does not claim delivery or reverse PMTU. CAP_ACK with selected zero is authenticated `unsupported_version`; the supported bitmap lets the sender verify the intersection. Unknown envelope version cannot receive this diagnostic.
3. CAP_ACK must arrive on the same authenticated WG session pair, current adopted source/path/profile and before the pending request deadline; echoed origin fields and sequence must match. The sender's numeric session serial is opaque to the receiver: the receiver additionally binds its own actual decrypting session, never compares serial numbers from different processes. A receiver challenge and successfully accepted CAP_REQ activate the inbound record; no padded PROBE is accepted before it.
4. Within one receive session, only a CAP_REQ with a strictly greater authenticated WG transport counter than the last accepted CAP_REQ may replace the inbound record. Reordered older requests cannot overwrite a newer negotiation. A newer valid request may replace it, so a lost/reordered CAP_ACK can cause bounded failure/retry but no promotion. Store one highest CAP_REQ counter, one inbound record, one response slot; do not accumulate sessions or nonce history. Session invalidation discards them.
5. Three actually accepted CAP_REQ attempts, each with timeout T, yield `capability_unconfirmed` on silence. Serialization refusal/backpressure/unknown completion is not an attempt timeout. Local unknown work expires at T and is reported separately. Retry capability only on explicit configuration/session restart or a new path, with the same initiation rate limits. A packet stream alone cannot restart negotiation. A no-common-version reply terminates this cycle visibly.
6. A PROBE_ACK echoes all origin fields, both nonces and the probe sequence. Return it under the same session pair used to authenticate the request, only while that session is current and usable. Retired-session replies and ACKs are discarded. Rekey cancels pending identities and repeats capabilities; retain the previous size only for non-increasing recovery arithmetic and carry its evidence deadline. New matching full-size evidence is needed to mark it confirmed again.
7. Adopt a new authenticated source using the existing endpoint rules before discovery dispatch, atomically under peer ownership. Invalidate the old discovery path first. The packet that caused adoption cannot confirm an old pending request or PROBE; a CAP_REQ on the newly adopted path may start a new inbound record. Unvalidated/old-path input never changes discovery for the new path.

The inbound record lasts until session/path/profile/config invalidation, disable or the session's normal expiry. Every outgoing attempt has a deadline and only one pending identity. Nonces use the existing OS-backed randomness source; failure is explicit activation failure. Sequences/handles/generations never wrap: exhaustions invalidate state and require a fresh nonce or context, never reuse an identity. Random nonces distinguish process restarts.

## 6. Response bounds, bootstrap and WG timers

At most one small response per accepted request; never ACK an ACK. Full response U must be no greater than the triggering full request U, the responder's conservative control cap and all host/buffer caps. CAP_REQ's extra 24 bytes give limited allowance for an asymmetric S4; larger reverse-prefix differences can make negotiation unavailable. This is explicit profile incompatibility, not permission to amplify or strip mandatory prefixes. A PROBE response that cannot fit is suppressed with a local counter/reason. The origin may only observe unconfirmed capability/no-return-evidence. Do not claim a remotely diagnosed bootstrap error from silence.

Use one bounded responder-output slot independent of the local initiated-probe slot and its early-ACK slot. If busy, drop a new response request with diagnostics; do not block authentication/receive processing or queue unbounded data. Queued responses expire at T and are canceled on invalidation. ACK/CAP_ACK share per-peer 2 packets/s burst 2 and global 100 packets/s / 64 KiB/s, bursts 100 / 64 KiB. CAP_REQ/PROBE share initiation limits in section 8. All rate accounting uses full U, including mandatory prefixes. Responses may be sent while the local application is idle, within these bounds.

Every output producer is bounded: application, keepalive, receive reply, drain, timer, S1-S4, imitation and junk. Mandatory bootstrap items must fit before activation. Ordinary optional padding/trailers may shrink under existing admission rules; mandatory camouflage may not. No `ordinary_junk_only` bypass is allowed in enabled operation. Only a specific PROBE action gets the one-call candidate cap, which never transfers to ordinary data or control. A mandatory item that cannot fit reports `bootstrap_profile_too_large`, with no nonce/state consumption for a pre-serialization refusal. A post-serialization error never rolls back counters or keys.

E control consumes normal AEAD nonces and replay windows and obeys all key-age/counter rejection rules. Valid receive and successful serialization may update `TimeLastPacketReceived/Sent` and existing persistent-keepalive activity just as transport keepalives do. They never update `TimeLastDataPacketReceived/Sent`, application byte counters, local application-active time, or arm data-driven keepalive/new-handshake demand. Key exhaustion/expiry prevents control emission; it does not start a handshake. Existing user-configured persistent keepalive and real application traffic retain their own WG behavior. No control event can make an idle controller application-active. Outside the bounded activation demand below, idle >=30 seconds suppresses initiated discovery and expires usable confirmation. A resumed real application packet triggers revalidation under the recovery cap.

### Bounded activation demand

One real outgoing inner packet, including a valid packet blocked by required mode, creates one activation demand when no demand is pending. Enabling the context or explicit `Activate` event also creates one demand. Neither control input nor repeatedly blocked application writes refreshes that demand's deadline. If no WG session exists, this demand may request one ordinary bounded WG handshake cycle through the existing expiry/retry rules. Discovery cannot restart an expired handshake cycle. Pending initial application input is not silently retained: return backpressure with `input_consumed=0`; the host owns it and retries only after the readiness status change.

Once a usable WG session is available, a demand gets an absolute discovery deadline `start + 9*T_start`: up to three capability, three base and three IPv4-floor attempts, including local scheduling delay. This deadline survives idle suppression, capability retries and rekey without moving. It is an upper bound, not a promise that all nine sends fit under deferral. Capture T_start once; a later RTT update never extends this demand. On deadline or exhausted attempts, terminate activation with visible reason and apply preferred fallback or required failure. Per-packet writes cannot restart a failed capability cycle; only explicit Activate/configuration restart, a genuinely new path or a session restart can do so, paced by the outage backoff and initiation budget. At most one such demand exists per peer. A session restart during an existing demand cancels identities but retains that demand's original deadline; it is not a refresh.

Successful base confirmation ends the probing demand and opens one bounded **readiness handoff** until `base_ACK_processed_at + T_start`, so a host retaining the first blocked packet can consume readiness even if the original application-idle threshold already passed. The first subsequently accepted real outgoing write ends the handoff and updates real application activity; no control message, poll, blocked write or status read extends it. If there is no accepted write before its deadline, clear the handoff, apply the ordinary idle/recovery rule immediately and report `readiness_handoff_expired`. Known invalidation, a hard-cap reduction or evidence-lease expiry always takes precedence over this grace; it cannot preserve unsafe evidence. At most one handoff exists per peer, with an exposed absolute deadline. Do not start upward search merely to fill the handoff interval. An explicit activation with no retained application packet gets the same finite handoff, not perpetual active state.

Outside that handoff, stop initiated discovery when the application-idle threshold is reached; a response to an inbound probe remains available without activating outbound discovery. Required mode gates each direction independently: outgoing inner data needs this endpoint's current matched capability/base ACK; incoming inner data needs a current inbound negotiation and at least one fully validated PROBE for that tuple at or above the receiver's family floor. That received probe is inbound base observation only, never outbound confirmation. It allows required one-way reception without reverse application traffic or reverse discovery. The sender still cannot send required-mode data until it receives its own matched ACK. Session/path/profile invalidation clears both directional gates. Source-valid ordinary inner input may count as real demand/activity even if gated; E control never does.

Documentation trace: one initial packet at t=0, CAP_REQ/ACK losses at attempts t=0 and t=16, third CAP_REQ at t=32, timely CAP_ACK then base ACK processed at t=33 (T_start=16). Readiness survives the original t=30 idle threshold through handoff deadline t=49; a host retry at t=34 is accepted once and starts real activity's new idle deadline at t=64. If no host retry occurs, t=49 expires readiness and applies idle/recovery; an ACK/poll at t=49 cannot revive it. No reverse application packet is needed: the receiver's CAP_REQ/PROBE responder establishes the inbound gate. Rekey at t=20 preserves the original t=144 activation deadline. Repeated incoming E controls cannot extend demand/handoff or cause another handshake. Idle resume starts revalidation demand but cannot silently restart a previously exhausted capability cycle.

## 7. Pure controller and completion contract

Pure proposed API, no sockets, Unix imports, host callbacks or internally sampled clock:

```rust
pub struct Controller; // one direction of one peer
pub struct ProbeId { pub epoch_nonce: [u8; 16], pub sequence: u64 }
pub struct SendHandle(pub u64);
pub struct MonotonicMillis(pub u64);
impl Controller {
    pub fn new(config: Config, epoch_nonce: [u8; 16]) -> Result<Self, ConfigError>;
    pub fn on_event(&mut self, now: MonotonicMillis, event: Event) -> Actions;
    pub fn status(&self) -> Status;
    pub fn next_deadline(&self) -> Option<MonotonicMillis>;
}
```

`Config` contains policy (disabled/preferred/required), family, initial/floor/configured maximum/fallback/bootstrap/receive U, fixed profile ID 1, and qualified transport/inner-handling capabilities. Validate all checked size arithmetic at configuration, then again when current bounds change. Time regression is an error without state mutation; time addition overflow produces unavailable status. No zero operational cap may flow into legacy zero/unbounded semantics.

`Event` is a closed enum: path/profile changed, session changed, library-verified capability, serialized, sent, local failure/unknown, writable, explicit activate, library-verified E ACK, validated local bound, real traffic, tick, disable. Every evidence/send event carries path/session/profile/evidence generation and handle. `VerifiedAck` and `CapabilityConfirmed` have private fields and library-only constructors after noise validation; external Rust/FFI callers cannot manufacture them. R/I evidence types and constructors are deferred. `Actions` has capacity four: at most one probe request, one budget change, one coalesced status change and one cancellation. Exhaustion coalesces status/budget to final values; it never discards cancellation or emits a second probe. Status query remains authoritative.

Per peer retain one initiated request (planned/serialized/accepted), one scheduled candidate with bounded failure count, one early verified-ACK slot, one responder output slot, one ordinary transmit slot, one inbound capability record, one activation demand and one last-size record. A handle is nonzero, local to its context and never reused. Session serials use non-reused identity, not indices. Pending requests own small metadata, never borrowed host pointers.

The pure controller owns the initiated request/candidate/early evidence/lease/demand records. The owning adapter owns inbound negotiation, ordinary/response transmit slots and the cancellation-output queue, deriving their invalidation from controller/path/session events under the same ownership lock. Thus the pure four-action list has at most one initiated-request cancellation; the adapter may separately enqueue up to three total output-handle cancellations. No adapter queue can postpone an immediate cap reduction or evidence invalidation.

All emitted network outputs, including ordinary data, fragments, keepalives and handshake/imitation/junk, have a completion handle. At most three serialized outputs await local acceptance: one initiated CAP_REQ/PROBE, one receive-generated response (WG or E), and one ordinary output (including locally initiated WG handshake and drains). The initiated slot stays occupied until its ACK/timeout after Sent; other slots release on terminal completion. Before serialization, a busy class returns backpressure without accepting another application packet. The caller retains each returned ciphertext byte-for-byte until Sent, definite Refused/Unknown, cancellation or its local T deadline; the library retains metadata only. A positive full Sent releases ordinary/response storage and establishes no delivery evidence; short sends are unknown. A late/duplicate completion is stale. No history of completed handles is needed: monotonic handles and only three live records suffice.

WouldBlock keeps the same handle/buffer; retry only after writable and before expiry, with no new encryption. A path/profile/cap change cancels every unsent output whose binding or finite cap no longer fits. Cancellation has priority over further output, identifies its handle, and invalidates any early ACK; retain at most three cancellation records until polled. While that bounded cancellation queue is nonempty, allocate no new output handles. Already accepted sends cannot be recalled. The host serializes path/events, cancellation handling and each actual send attempt under its own peer ownership and MUST NOT retry a buffered datagram after cancellation or deadline, even before the cancellation record is polled. An OutcomeUnknown is terminal and its bytes are never retried. Library polling may process deadlines/cancellations while no output storage is supplied.

Receive remains callable when all transmit classes are busy. It must still authenticate/process incoming ACKs, data and invalidations; a busy response slot drops an optional E response with diagnostics. If a mandatory WG response cannot be admitted, refuse that response-producing state commit with a local-capacity result, without blocking unrelated received transport/ACK processing. Never overwrite an outstanding host buffer or retain a borrowed receive pointer. Each ingress call returns at most one output; queued cancellation/status is retrieved by poll. Retained application/fragment payload accounting is separate from these ciphertext metadata slots.

`ProbeRequest` emission starts local T. `Serialized` records exact output U, current actual session and handle; it does not count an attempt. On `Sent`, require the same identity and full byte count plus `request_time <= accepted_at <= event_now`. Network deadline is `accepted_at + captured_T`. Require event_now before local request expiry and before the network deadline; a delayed completion cannot revive expired work. Count an accepted network attempt once. A short positive UDP send is failure/unknown, never success. WouldBlock leaves one serialized request locally pending until writable or expiry; no repeated emission/busy poll and no new nonce merely for polling. Resend the same unsent buffer only after definite WouldBlock; an unknown outcome is never retried as the same attempt.

A fully validated ACK can race completion: retain only its identity, original arrival timestamp, matching observed U and actual receiving session/path in the single early slot. Keep receive processing available even while output awaits completion. Apply that ACK only after matching `Sent`, if `accepted_at <= ack_arrival < accepted_at + T` and both local request and evidence lease remain valid at processing time. A duplicate/different ACK cannot replace the matching early slot. Refusal, cancellation, timeout, unknown completion, session/path changes or teardown clear it without confirmation. Ordinary data is never retransmitted by this controller.

At a timestamp, process invalidations and deadlines first, then completions/ACKs. Expired means `now >= deadline`. An ACK exactly at expiry does not revive work. Separate local expiry, true network timeout, evidence expiry and scheduler deferral. No invented loss count when a lease expires first. Poll reports a future deadline or waits for writable; an already-expired deadline must not cause a busy loop.

`Status` separates configured, hinted, operational and confirmed U, state/tier/scope, generations, capability outcome, downgrade reason, effective inner MPS, bound provenance, evidence age/deadline, pending/attempt counts and IPv6 unsupported flag. L has no confirmed value; E has remote observed U only after exact matching. Expired values may remain only as explicitly historical recovery inputs. No key, plaintext or raw nonce logging.

## 8. Proposed profile 1 and policy

| Item | Exact proposed rule |
| --- | --- |
| IPv4 initial/floor | U 1200 / 548; floor additionally must fit mandatory control; neither is guaranteed deliverable |
| IPv6 initial/floor | `1280 - actual_IPv6_headers - 8` (1232 with 40-byte header); below-minimum activation unavailable |
| Maximum | Min of configured cap converted once to U, local interface U, receive maximum, serializer and buffer U; initial profile 1 refuses a configured outer cap above 1500 bytes (larger deployment caps need a separately approved profile, not merely a larger u32) |
| New-path provisional target | Min(initial base, current maximum); fail if below family floor/mandatory control |
| Same-path recovery | Min(configured base, retained last confirmed U if any, previous operational cap, current hard cap); never raise |
| T | Initially 16000 ms; thereafter max(16000, 3*SRTT); capture per request/lease, checked arithmetic |
| RTT estimator | First unambiguous sample initializes SRTT; thereafter `(7*SRTT + sample)/8`, integer ms, min 1; only accepted matched attempt with valid arrival time supplies a sample |
| Attempts | Three actually accepted sends per candidate; fresh ID each attempt; completed failures survive maintenance and rekey |
| Active confirmation | Due 30000 ms plus uniform integer jitter 0..3000 after last full-size-or-larger success; due + 3*captured_T is evidence expiry |
| Upward search | Start 600000..660000 ms after last completed search; failed upper bound clears then |
| Initiation limits | Per-peer at most one CAP_REQ/PROBE per max(1000 ms, SRTT); process-wide 10/s and 16 KiB/s, bursts 10 and 16 KiB, fair round robin |
| ACK limits | As section 6; response and initiation budgets separate |
| Inner feedback limits | Per peer/source 10/s, global 100/s, one-second bursts; suppress invalid/error-loop replies |
| Outage retry | 16, 32, 64, 128, 256, then 600 seconds (cap); no failed-capability per-packet retries |
| Search | Base, bounded maximum, then binary candidate selection on an 8-byte grid; preserve exact successful lower value; stop when gap <8; never round upper bound upward |

On three large-candidate failures, reconfirm the working lower size before imposing a temporary failed bound; if that reconfirmation fails, recover. One/two lost probes do not lower confirmed U. A failed base uses IPv4 floor as a new three-attempt cycle; IPv6 does not descend below its minimum. Floor failure is unavailable, not a tiny discovered PMTU. Repeated size contradictions suspend upward search for 600 seconds. Do not erase candidate failure count when maintenance succeeds.

Evidence leases operate during SEARCH, COMPLETE and rekey. When confirmation becomes due, schedule no new upward candidate, cancel unaccepted upward work, and allow an accepted attempt to finish only if its deadline fits the remaining lease. Prioritize confirmation next. Lease expiry clamps immediately even if fewer than three network timeouts occurred. Global deferral does not extend a lease: expiry reason distinguishes scheduler pressure from network loss. Preserve the plan's <=82-second default clamp bound and <=37-attempt, `37*(16 s + 1 s + RTT)` width-512 bound under its stated assumptions; these remain unproved until deterministic implementation tests.

Default disabled preserves existing behavior. Opt-in preferred tries E and initially falls back only to explicit configured/local-bound L with visible reason; R/I flags are rejected as unsupported. Opt-in required uses the separate inbound/outbound activation gates in section 6; no alternate tier satisfies either. Handshake/control needed for activation remains allowed within caps. A fallback never raises a same-path cap. Without numeric configured/local bounds, fallback is unavailable rather than unbounded. Unsupported/version disagreement/silence/transport failure are distinct outcomes.

## 9. Additive C ABI proposal

Use `wireguard_pmtu_v1` as an opaque context exclusively attached to an existing `wireguard_tunnel`. Creation takes no ownership of the tunnel; the context must be destroyed before existing `tunnel_free`. Attachment is exclusive and transactional. Policy disabled creates no attachment: create_v1 returns 1 with `*out=NULL`, leaving all legacy behavior intact. Only preferred/required create a context and guards. Context destruction invalidates handles and frees bounded owned buffers; it does not close host sockets. Host serializes all calls/free. No callback occurs under a tunnel lock. All pointers are borrowed only for the current call; output storage is host-owned.

While attached, preserve every legacy signature and enforce refusal before mutation according to the following inventory. Old callers that never attach retain exact behavior. Read-only status/key getters remain usable. Host must not free the tunnel while attached; concurrent/free-after-free is an API lifetime violation, not something a C pointer API can safely recover from.

| Existing entrypoint family | Attached behavior | Supported replacement |
| --- | --- | --- |
| C `wireguard_write/read/tick/force_handshake`, their `_ex` forms; Rust public encapsulate/decapsulate variants, timer update and handshake formatting | Existing error-bearing return carries appended `PmtuApiRequired=20`; no input consumption, nonce or operation sequence; old metadata output is not valid on this refusal | New read/write/poll and explicit Activate; internal budgeted calls require the owning context capability |
| C `wireguard_set_content_padding_mtu`, `wireguard_set_persistent_keepalive_range`; Rust bool mutator | Return false, no mutation, record reason legacy_api_refused | New update_v1 below |
| Rust `try_set_obfuscation` returning `Result<(), String>` | Return `Err("DPLPMTUD owning API required")`, no mutation | Profile replacement after explicit detach; broad AWG changes are not part of attached update_v1 |
| Rust void `set_static_private`, `set_obfuscation`, `set_content_padding_mtu`, `set_persistent_keepalive`, `set_preshared_key` | No-op with bounded legacy_api_refused status; never silently mutate | Safe Rust PMTU wrapper exclusively borrows Tunn; owning internal calls bypass only through a private capability; profile/key replacement requires explicit detach |
| JNI aliases | Their existing error/boolean translation must preserve the corresponding refusal; void paths no-op/status as above | Initial attached JNI driving is unsupported; do not advertise it |
| `tunnel_free` and raw pointer misuse | Host must destroy context first; this lifetime precondition is unchanged for dangling pointers | destroy_v1 followed by tunnel_free |

The initial attached update surface changes only content-padding MTU and persistent-keepalive range atomically after existing validation. It invalidates profile evidence, preserves the smaller old/current operational cap and cancels pending work. Broader AWG/H1-H4/S1-S4/imitation/key changes require explicit detach and context/tunnel replacement; they are not silently supported live updates. On same-peer/same-physical-path replacement, the trusted host must carry the old operational cap into the new config's base/fallback/maximum bounds until fresh evidence; explicit administrative bound changes must be reported as configuration, never as discovery. Detach deliberately leaves the opt-in contract and restores legacy operation; it is not an automatic fallback mechanism. Inventory and test every public alias before shipping. A safe Rust owning wrapper prevents external mutable access while enabled; C/JNI entry guards remain necessary for aliases. `reset_udp_window` and `set_udp_window` are crate-private helpers, not public legacy setters; owning path-change integration may call them while invalidating discovery atomically, but their observations never become delivery evidence.

All new records use only `uint32_t`, `uint8_t` arrays, or nested `wgp_u64 { uint32_t lo; uint32_t hi; }` (8 bytes, alignment 4). Scalars are native C ABI values; only wire bytes use little-endian serialization. No `bool`, C enum, `size_t`, pointer or native `uint64_t` inside records. Each starts with `wgp_hdr { uint32_t struct_size, abi_version, flags, reserved; }`, size 16, alignment 4. `abi_version=1`; flags/reserved zero unless specified. Full known size through 1024 accepted, unknown tail must be zero. Short/unknown/nonzero records fail before mutation. Output writes only the known record size after complete input validation, never the extension tail. Caller supplies readable/writable memory for advertised sizes.

| Record | Exact fields after 16-byte header, in order | Size |
| --- | --- | --- |
| `wgp_config_v1` | u32 policy, family, base_u, floor_u, maximum_u, fallback_u, bootstrap_u, receive_max_u, host_features, profile_id, reserved[2] | 64 |
| `wgp_path_v1` | u64pair path_generation, profile_generation; u32 hard_u, ip_header_bytes, qualification_bits, family, reserved[2] | 56 |
| `wgp_rx_v1` | nested wgp_path_v1 candidate_path; u32 source_family, source_port; u8 source_address[16]; u32 original_u, receive_flags | 104 |
| `wgp_limits_v1` | u32 transport_u, control_u, candidate_u, reserved | 32 |
| `wgp_inner_v1` | u8 local_ipv4[4], local_ipv6[16]; u32 address_flags, reserved[6] | 64 |
| `wgp_event_v1` | u32 kind, code; u64pair handle, accepted_at_ms, path_generation, profile_generation; u32 actual_u, numeric_limit_u | 64 |
| `wgp_result_v1` | u32 kind, code; u64pair handle, path_generation, session_generation, profile_generation, evidence_generation; u32 output_len, required_len, allowed_len, input_consumed; u64pair next_deadline_ms; u32 event_flags, reason | 96 |
| `wgp_status_v1` | u32 state, tier, capability_outcome, reason; u64pair path_generation, session_generation, profile_generation, evidence_generation; u32 operational_u, configured_u, hinted_u, confirmed_u, inner_mps, upper_u; u64pair confirmation_age_ms, next_deadline_ms; u32 value_flags, attempts, queued_inner_bytes, pending_count; u64pair confirmation_due_ms, evidence_expiry_ms, activation_deadline_ms, readiness_deadline_ms; u32 evidence_scope, upper_provenance, operational_provenance, observed_u, outstanding_outputs, inbound_base_seen, reserved[4] | 192 |
| `wgp_update_v1` | u32 update_mask, content_padding_mtu, keepalive_low, keepalive_high; u64pair new_profile_generation; u32 reserved[2] | 48 |

Offsets are the cumulative sizes in this table, starting at 16; all sizes are multiples of four with no implicit padding on i686/x86_64. Public header must assert every offset and total in C, C++ and Rust before approval for shipping. The explicit table is the proposed layout, not a claim those probes ran.

```c
typedef struct wireguard_pmtu_v1 wireguard_pmtu_v1;
int32_t wireguard_pmtu_create_v1(const struct wireguard_tunnel *tunnel,
    const struct wgp_config_v1 *config, const struct wgp_path_v1 *path,
    struct wgp_u64 now_ms, wireguard_pmtu_v1 **out);
int32_t wireguard_pmtu_path_v1(wireguard_pmtu_v1 *ctx,
    const struct wgp_path_v1 *path, struct wgp_u64 now_ms);
int32_t wireguard_pmtu_update_v1(wireguard_pmtu_v1 *ctx,
    const struct wgp_update_v1 *update, struct wgp_u64 now_ms);
int32_t wireguard_pmtu_write_v1(wireguard_pmtu_v1 *ctx,
    const uint8_t *src, uint32_t src_len, const struct wgp_inner_v1 *inner,
    const struct wgp_limits_v1 *limits, struct wgp_u64 now_ms,
    uint8_t *dst, uint32_t dst_len, struct wgp_result_v1 *result);
int32_t wireguard_pmtu_read_v1(wireguard_pmtu_v1 *ctx,
    const uint8_t *src, uint32_t src_len, const struct wgp_rx_v1 *rx,
    const struct wgp_limits_v1 *limits, struct wgp_u64 now_ms,
    uint8_t *dst, uint32_t dst_len, struct wgp_result_v1 *result);
int32_t wireguard_pmtu_poll_v1(wireguard_pmtu_v1 *ctx,
    const struct wgp_limits_v1 *limits, struct wgp_u64 now_ms,
    uint8_t *dst, uint32_t dst_len, struct wgp_result_v1 *result);
int32_t wireguard_pmtu_event_v1(wireguard_pmtu_v1 *ctx,
    const struct wgp_event_v1 *event, struct wgp_u64 now_ms);
int32_t wireguard_pmtu_status_v1(wireguard_pmtu_v1 *ctx,
    struct wgp_u64 now_ms, struct wgp_status_v1 *status);
void wireguard_pmtu_destroy_v1(wireguard_pmtu_v1 *ctx);
```

Proposed numeric vocabulary: policy 0 disabled, 1 preferred, 2 required; family 4/6; profile_id 1. Config.family selects initial defaults; path.family is authoritative after a family change and derives the new family's base/floor before further output. Qualification bits: 1 direct UDP, 2 no fragmentation, 4 cache bypass, 8 one datagram/no GSO, 16 exact receive/no truncation; E requires all. host_features: 1 feedback injection, 2 consumption of encrypted IPv4-fragment network outputs, 4 explicit IPv6-unsupported handling; enabled initial scope requires all. `receive_flags=0` is exact reception; bit 1 marks truncation, bit 2 marks a retired socket; both reject evidence and retired-socket input is dropped before any endpoint adoption. `address_flags` bits 1/2 mark valid IPv4/IPv6 local sources; unused address bytes are zero. Path generations cover all routing/socket metadata externally; library copies tokens, not OS pointers. update_mask bits 1/2 select padding MTU/keepalive range; unset inputs are zero; new_profile_generation must be fresh. Invalid updates change nothing.

### Atomic tentative ingress

`path_v1` is for a trusted host-originated route/socket change, never for reacting to an unauthenticated source address. `read_v1` takes the observed candidate path and source address as tentative metadata. Source bytes are network-order address octets, IPv4 in the first four with the remainder zero; source_port is a native integer 1..65535, source_family matches candidate_path.family. The host assigns a fresh token to a new endpoint/source/socket and supplies truthful route limits, but must not commit a new remote endpoint before the authenticated/adopted result. Unchanged source/socket uses the current token. Reuse of a token for a different observed path is invalid host input; exact observed source is checked against the stored endpoint on the library side. Retired socket generations cannot become candidates.

Read first authenticates and replay-checks using bounded scratch without changing active discovery path. On an authenticated packet kind eligible for endpoint movement, atomically adopt the candidate and invalidate old identities before dispatch/response, following Device's authenticate/commit ordering. The effective candidate cap is conservative and checked before any mandatory response commit. Return `peer_authenticated` and `path_adopted` flags even when later inner/control validation fails. Malformed authenticated transport can follow the existing endpoint-adoption rule but supplies no discovery evidence. An old-path ACK received via a newly adopted source therefore cannot match the canceled old request. A valid roaming CAP_REQ may establish a fresh inbound record after adoption. Forged packets and cookie replies do not adopt or invalidate discovery. Cookie replies may go only to their observed candidate source under existing non-amplification rules, with output path metadata and no path_adopted flag; they provide no E evidence. Host routing of each output follows the result's path generation, not a guessed current destination.

Contract traces: forged new-source packet -> no adoption/cancellation; authenticated CAP_REQ from new source -> adopt, clear old evidence, optionally reply on new path; authenticated old probe ACK from new source -> adopt then ignore old evidence; cookie input -> no adoption; retired-socket input -> discard before authentication/commit; explicit socket replacement -> trusted path_v1 invalidates even if endpoint bytes are unchanged. A different family resets only as a genuine physical-path change, not a same-path downgrade escape.

New function results: 0 success, 1 no output, 2 backpressure; -1 invalid record/pointer/overlap, -2 unsupported ABI/version/flags, -3 invalid bounds/time, -4 busy/already attached, -5 transport unqualified, -6 bootstrap profile too large, -7 stale/unknown/duplicate handle, -8 destination too small, -9 entropy failure, -10 unsupported adapter, -11 unavailable/no return evidence, -12 oversized inner, -13 inner IPv6 unsupported, -14 send outcome unknown. These are a new namespace; do not renumber legacy errors. Before-call validation errors consume nothing; after-I/O errors use `input_consumed` to prevent resubmission. Buffers/records must not overlap; lengths are bounded before reading. Null data pointers allowed only with zero length; config/result/context pointers mandatory; create failure sets `*out=NULL` after out validation.

Event kinds: 1 Sent, 2 WouldBlock, 3 Refused, 4 OutcomeUnknown, 5 Writable, 6 Activate. `actual_u` must match serialized bytes for Sent; acceptance timestamp applies only to Sent. Refused codes: 1 size without numeric MTU, 2 local interface bound, 3 queue pressure, 4 other; only 2 may carry a nonzero numeric_limit_u, which lowers but never confirms. Activate has zero handle/unused fields and the current path/profile; it requests the bounded demand in section 6 and is subject to outage pacing. Other unused fields must be zero. No host event kind can submit an ACK or authenticated capability. The read API is the only FFI evidence entry, through library authentication. Session/evidence identities are library-owned; event matching uses the stored handle plus path/profile and rejects stale handles.

Result kinds: 0 none, 1 network output, 2 received inner IPv4, 3 received inner IPv6, 4 locally generated source feedback, 5 status changed, 6 canceled output handle. Network includes **encrypted** IPv4 fragments, not raw fragments for the host to encrypt again. Source feedback is raw inner IPv4/IPv6 (inspect version nibble) for host injection toward the original source; received inner output goes to normal local delivery. Network output returns a nonzero completion handle and exact U; every output is capped anew. All three per-call limits are nonzero; an unused candidate cap still cannot authorize other outputs. Effective ordinary transport/control caps are minima of host and controller caps; bootstrap and response caps remain conservative. A PROBE alone may use min(candidate cap, configured/peer/local maximum). Existing `_ex` semantics stay intact on unattached tunnels. The new API uses the shared serializer with the selected finite budgets, not a parallel size limiter.

`result.code` is 0 for nonnegative function returns and the positive magnitude of the new API error for a negative return (for example return -12, code 12); it is never a legacy WG error or a reason code. `result.reason` uses the status reason namespace. Event_flags: 1 receive input cryptographically accepted, 2 peer authenticated, 4 path adopted, 8 session changed, 16 additional poll work, 32 network handle valid, 64 E probe output, 128 control output, 256 application/fragment output. Flags can accompany an error after a state commit. No partial plaintext output is valid on an error; an intentional feedback output is a successful result, with reason oversized_inner/partial_drop. On invalid record/pointer validation no result bytes are written and all its previous contents are invalid. On every other return, write a full result with explicit flags/consumption; required_len/allowed_len carry size diagnostics, zero when inapplicable. Header output fields are caller-declared and preserved; output tails are not touched.

| Operation/outcome | input_consumed | Host action |
| --- | --- | --- |
| write rejected before acceptance (short dst, invalid bounds, blocked required gate, occupied output slot) | 0 | Retain original; retry only after fitting buffer/readiness, not a busy loop; any separately reported handshake output is owned independently |
| write accepted for one network output, feedback, or bounded fragment retention | 1 | Never resubmit original; process output and poll retained work |
| write after acceptance with partial-drop/error status | 1 | Do not replay; report loss/feedback as specified |
| read validation/storage refusal before processing | 0 | May retry the same input with corrected local storage/metadata |
| read parsing/authentication attempted, including malformed/unauthenticated drop | 1 | Do not retry; use event_flags to distinguish authentication and adoption, not input_consumed |
| poll, status, path, update, event | 0 where a result record exists | No application input accepted; follow cancellation/output/status |

Read's short output storage must be detected before consuming an input that could require plaintext/mandatory response output; if parsing has irreversibly consumed replay state and later processing fails, input_consumed remains 1 and cannot invite a replay. Optional response queue pressure never blocks a matching incoming E ACK. A write return may carry a bounded handshake output with input_consumed=0 when application admission is gated; that network output is still sent/completed once. Status processes expiry at now before returning, so it takes mutable context and cannot show a live confirmation past its deadline.

Value flags: 1 operational present, 2 hinted present, 4 confirmed present, 8 upper present, 16 inner IPv6 unsupported, 32 provisional, 64 confirmation age present, 128 next deadline present, 256 confirmation due present, 512 evidence expiry present, 1024 activation deadline present, 2048 observed U present, 4096 readiness handoff/deadline present. Absent numeric values are zero and never treated as an unbounded budget. Scope: 0 none, 1 endpoint_forward; R/I scopes reserved for a later ABI. Provenance fields are bitmasks: 1 configured, 2 local interface, 4 peer receive, 8 serializer/buffer, 16 matched probe, 32 temporary failed candidate, 64 retained recovery, 128 host per-call cap; ties combine bits. `observed_u` is the most recent still-valid matched forward E measurement, not arbitrary receive length. `inbound_base_seen` is 0/1 and cannot populate outbound confirmed_u. Queued bytes and outstanding output count remain distinct from the one initiated pending_count.

States: 0 disabled, 1 capability, 2 base, 3 search, 4 complete, 5 recovery, 6 error, 7 local fallback. Tiers: 0 none, 1 E, 2 R, 3 I, 4 L; R/I cannot be selected initially. Capability outcomes: 0 none, 1 pending, 2 confirmed, 3 unsupported_version, 4 unconfirmed. Reason codes: 0 none, 1 config, 2 path_changed, 3 session_changed, 4 evidence_expired, 5 confirmation_deferred, 6 capability_unconfirmed, 7 unsupported_version, 8 transport_not_qualified, 9 bootstrap_profile_too_large, 10 local_bound, 11 no_return_evidence, 12 send_outcome_unknown, 13 idle, 14 profile_changed, 15 disabled, 16 contradictory_sizes, 17 legacy_api_refused, 18 partial_drop, 19 oversized_inner, 20 activation_expired, 21 readiness_handoff_expired. Append future values only in a new supported version. Rust Status/Output/Completion variants carry the same named fields and meanings as these C records, with Options instead of zero-plus-presence bits and private verified-evidence constructors. Cancellation contains handle and reason; Feedback contains IP family/length/source-injection disposition; PartialDrop contains input_consumed=true and reason 18, with no retransmission action.

Oversized input is handled before encryption. On success the helper may own one copy of an original IPv4 packet (<=65535 bytes) per peer and a bounded quote (<=1280 bytes); no borrowed pointer survives. Use a process-wide FFI pool budget of 8 MiB for retained inner packets (adapter-owned shared accounting, outside the pure controller); refusal before acceptance is backpressure with input_consumed=0. Emit at most one encrypted fragment network datagram per poll, <=8192 fragments per packet, and use current cap each time. DF=0 fragment options/offset/MF/checksum rules must be correct; DF=1 yields valid fragmentation-needed feedback. If cap/path changes mid-drain, cancel remaining fragments and any unsent oversized fragment handle, return status reason 18 partial_drop, input_consumed=1 for the original write, and never replay delivered fragments. Poll has no original input, so its input_consumed=0 with reason 18 identifies the retained operation's terminal loss. Feedback uses the retained original if eligible; its success kind is 4 with reason 18. Host must consume/inject outputs to claim handling. IPv6 MPS below 1280 reports unsupported, with no global TUN MTU change or transparent-delivery claim. Feedback follows protocol-specific suppression/checksum rules, including the ICMPv6 PTB multicast exception.

Host traces: DF=0 oversized write accepted/retained -> first encrypted fragment kind 1, consumed=1 -> Sent -> poll next encrypted fragment; path shrinks while second fragment WouldBlocks -> cancellation kind 6 then status/eligible feedback reason 18, no replay. Invalid authenticated control -> consumed=1 plus authenticated/adopted flags if applicable, no TUN bytes or confirmation. Short destination detected before parse -> return -8, consumed=0, retry permitted. Lease expiry on status/poll -> confirmed/observed present bits clear, recovery cap applies, evidence-expiry timestamp stays historical only when marked absent, reason 4 or 5. Many writes without completions -> first ordinary handle retained, subsequent writes backpressure/consumed=0 while ACK receive still operates. Three output cancellations -> no new handles until those three records are drained; stale Sent cannot revive any canceled attempt.

## 10. Initial shipping and qualification matrix

| Component/host | Initial proposed deliverable | Evidence required before support claim |
| --- | --- | --- |
| Pure Rust core and packet helpers | Portable implementation, no Device dependency, Rust 1.75 APIs | Fake-time loss/rekey/lease traces; Windows and Unix unit suites |
| Linux CLI direct IPv4/IPv6 | First E socket adapter | Independent endpoints; shared and connected sockets; DF/no-source-fragment capture; stale-cache bypass; no GSO/truncation; per-peer path isolation and full acceptance matrix |
| C FFI | Additive ABI and Linux conformance host | Layout/old-caller tests; completion races; host cap/path changes; source-feedback injection and real-socket lab |
| Windows 7 i686/x86_64 FFI | Build compatibility obligation | Existing Rust 1.75 CI lock-preparation procedure; successful builds are not socket qualification |
| Windows newer hosts/macOS CLI | Portable core usable only within independently proven host contract; E adapter unqualified initially | Separate exact OS/socket-mode capture and host conformance, including route changes/cache behavior |
| SOCKS/proxy/stream relay/GSO | E unsupported | Separate transport model and qualification decision |
| L | Configured and explicit local-interface bounds; bare size refusals diagnostic only | No confirmed U; every output budget and source feedback honored |
| OS/ICMP hint ingestion | Deferred task-7 adapter | Quoted-flow/path/packet binding, numeric provenance/age and asynchronous-error tests |
| R/I | Deferred task 7; configuration rejected initially | Separate approved target/authentication/mapping contracts and tier-specific tests |

L is useful local enforcement, not autonomous black-hole discovery. R, if later selected, requires an explicitly configured tunnel-host address/port, separate provisioned application authentication, fresh full-body request matching and a qualified one-datagram mapping; an ACK's outer AWG envelope also needs qualification. I requires a configured trusted unicast responder, full fresh nonce/payload/ICMP validation and unfragmented inner reply; failures are request/response failures, never a forward ceiling. A responder beyond the tunnel host has `tunnel_plus_responder_path` scope. No automatic targets or service installation. Because R/I are deferred, their bytes, credentials and addresses are intentionally **not approved** here, and no implementation or capability claim may be inferred.

## 11. Required vectors and acceptance cases

The following plaintext fixtures specify byte-exact input values; they are not generated ciphertext/KAT claims. Header `H(kind,L,seq,U,observed,mask,selected,rx)` means the table in section 4 with origin nonce `01..10`, receiver nonce `11..20` (CAP_REQ uses zero), origin_session=1, origin_path=2, origin_profile=3, reserved/flags zero. All unspecified integer fields are zero. All fixture cryptographic keys/counters used later must be explicit test-only fixed inputs, never production reuse.

| Vector | Exact plaintext and profile | Required result |
| --- | --- | --- |
| C1 | H(1,128,1,0,0,1,0,1472) + 24 zero bytes; S4=0 | Full U=160, no confirmation |
| C2 | H(2,104,1,0,0,1,1,1472); S4=0 | Full U=136; matched negotiation only |
| C3 | C2 with mask=2, selected=0 | Authenticated no-common-version; fallback or required failure |
| P1 | H(3,1168,2,1200,0,0,1,0) + 1064 zeros; S4=0 | U=1200 exactly |
| P2 | H(3,1104,2,1200,0,0,1,0) + 1000 zeros; S4=64 | U=1200 exactly; no double counting |
| A1 | H(4,104,2,1200,1200,0,1,0); S4=64 | ACK U=200; confirms only matched forward 1200 after Sent |
| Boundary | S4=1064, PROBE target 1200 => L=104; S4=1065 => L=103 | First exactly fits; second refused before nonce consumption |
| Trailer | Append 1/16/64 unauthenticated bytes to a valid P1/P2; or trim mandatory bytes | No evidence, even if candidate parsing finds valid AEAD |
| Content | Change declared L/U, flags, reserved, nonce, selected version or one filler byte, with/without valid test AEAD | No reply/confirmation; authenticated malformed input still consumes replay counter |
| Replay/race | Duplicate, old session, stale path/profile, ACK at deadline, ACK before Sent, Sent after local expiry | Only fully matched timely accepted attempt can confirm |
| Legacy | Old BoringTun, stock WG/AWG, disabled extension, version silence | No padded E probes; preferred visible L, required blocks data |

Run C1/C2/P1/P2/A1 through plain WG and AWG 1/2/3/3.1, H1-H4 ranges/collisions, mandatory S1-S4, header protection on/off, content padding, random trailers and each currently supported imitation profile. Preserve existing header-protection refusals (including prohibited SIP prefix combinations). A 3.1 UDP-window growth is not evidence; E controls do not acquire extra padding from it. Unknown/mixed receive candidates must authenticate before selecting a control. Add asymmetrical S4 and a response that would exceed request U; require suppression. At bootstrap, test each mandatory handshake/imitation item at cap-1/cap/cap+1 and no infinite refusal loop.

Before coding, independent review must check the concrete encoding, scope, ABI and bounded ownership. Before shipping, produce encryption-level golden vectors with explicit test keys/counters and independently decoded outputs, exact ABI offset probes, and all applicable plan tasks 1-6 checks. None has run for this design-only draft. The primary E blocked-ICMP/asymmetry proof cannot be replaced by secondary tests or kernel hints.

## 12. Approval and execution gate

Owner approval record is currently **absent** for every proposal in section 1. Record exact approved document SHA-256/commit, approved decision IDs, owner message/date and any exceptions; reviewer acceptance is not owner approval. After owner approval, commit the approved contract and approval provenance separately under documentation-only release intent. Task 0 is complete only after material review findings, exact shared type/layout ambiguities and all selected choices are resolved. Dependent coding additionally requires explicit authorization naming its bounded task/base. Push, PR, merge, release, deployment and privileged network changes are not authorized by this draft.
