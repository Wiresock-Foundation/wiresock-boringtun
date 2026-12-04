# DPLPMTUD secondary-tier companion contract — draft S1-D13

Date 2026-11-21. Revision **S1-D13 (draft)** supersedes [S1-D12](../S1-D12/task7-secondary-contract-draft.md).

Change history:
- S1-D13 derives the HE-6.candidate start from a matched IPv4 Base 1200 probe and corrects its C/op to 1200 (D12-R1). The S3 and X1 proposals carry forward.
- S1-D12 specifies X1 for the next hint on an attached Error owner with an optional retry and checks the distinction between S3's due pull and confirmation issuance (D11-R1/R2). Both remain proposals.
- S1-D11 separates the I admission and clock fixtures, pins the R receipt oracle, specifies hint-time overflow and the S3 due pull, and distinguishes test bypasses from library-private evidence construction (D10-R1–R4). D9-R1/R2 are closed at documentation depth.
- S1-D10 defines observable create-slot evidence independently of context provenance and specifies output-record admission and publication by byte region (D9-R1/R2, §13.4 and plan §7).
- S1-D9 adds a distinguishing L-entry case (D8-R1), guards Base acceleration by a legal Floor successor (D8-R2), specifies evidence for fully Sent retirement (D8-R3), and defines the v2 validation and admission boundary (D8-R4).
- S1-D2..S1-D5 addressed T7-D1..D6, C-1..C-4, D2-R1..R3, D3-R1..R2 and D4-R1a/b, D4-R2.
- S1-D6 addresses the independent S1-D5 review (IR-1..IR-7) and the coordinator assessment of it:
  - **IR-1:** a send-time correlation window instead of a prefix (§10.3), identity-limited grades and a unique-match rule (§10.4), plus new fixtures HV-14..HV-21 and HE-27.
  - **IR-2:** secret wiping and the dependency/lock proposal (§8.9).
  - **IR-3:** the pure hint core moves to stage 7.0 (§3, §10.4 ownership).
  - **IR-4:** inner-packet delimiting and transport padding (§5.1a), with RX-11..RX-15 and padded vectors.
  - **IR-5:** the effective raw threshold `sb_raw` and a strictly-greater contradiction rule (§11.2-§11.4), with HE-2b, HE-13c, HE-24, HE-25.
  - **IR-6:** H-ACCEL split into H-ACCEL-B and H-ACCEL-F, plus below-minimum rule H-MIN (row M0) and the B1/F1 range partition (§11.1, §11.3, §11.5).
  - **IR-7:** combined target/credential updates and error precedence (§13.4).
  - O-1..O-11: dispositions in [S1-D6 report §4](../S1-D6/task7-contract-preparation-report.md#4-o-1o-11-dispositions) and the decision register §E.
- S1-D7 is a bounded repair of the coordinator's S1-D6 assessment:
  - **D6-R1:** update effects are conditional and E-first: new §9.4b, with §9.4, §9.4a, §8.7, §13.4 and §17 reconciled.
  - **D6-R2:** HV-8 becomes an injected shared-socket input with hints enabled, plus the new precedence fixture HV-8b (§10.5).
  - **D6-N1:** the RFC 8899 §4.6.2 ranges are quoted as printed, and equality at the floor is labeled a project mapping (§11.1, §11.3, §11.6 HE-25, §17).
  - **D6-N2:** quote coverage figures are labeled minimum-header paper budgets (§10.1, §10.3).
- S1-D8 is a bounded repair of the coordinator's S1-D7 assessment, **D7-R1**: the reduced operational cap is carried through a secondary-configuration restart. It adds §9.4b part C (CAP-CARRY: invariant INV-RC, the L1 and L-entry synchronization, validation, numeric traces CT-0..CT-7b′, base-equivalence domain). The L1 row, §9.7, §11.2, §11.4, §11.5, §11.6 HE-L, §13.4 and §17 are reconciled.
- Everything else is carried from S1-D7 (and, through it, S1-D6) unchanged. Historical dispositions are in [S1-D7 report §3](../S1-D7/task7-contract-preparation-report.md) and [S1-D6 report](../S1-D6/task7-contract-preparation-report.md).

**Status: PROPOSED — OWNER APPROVAL REQUIRED** for every new choice. Nothing here is approved, implemented, qualified or authorized. D-SEL2 stays explicitly unapproved.

Approved R3 (`docs/superpowers/specs/2026-10-30-dplpmtud-wire-contract.md`) stays byte-identical:
- whole file `994aa2e50b085b7dfade080fa404cce9af661eb319b0afb3e120bcf915db333d`;
- payload after the LF ending `<!-- BEGIN REVIEWED R3 SNAPSHOT -->`: `c1c8a44290f7ef0ce2a0a8cb4981264a3a9b7acab0fa6b119387af83b43967d7`.

Where this draft and R3 differ, R3 governs unless the owner approves an exception listed in §17.

Base `cec3ec389e7704509b7e01a1c33cf7acf796bee9`, tree `cf8373a8f0a578f0af55b64f4b5fb5974dff332b`. Source anchors are `path:line` at that commit, read with `git show BASE:path`.

Labels:
- **[R3]** inherited, not reopened.
- **[PROPOSED id]** new choice needing approval; IDs are listed in `task7-decisions.md`.
- **[DOC]** documented API behavior from a primary source.
- **[SRC]** behavior derived from reading kernel or BoringTun source, not verified on a platform.
- **[LAB]** must be measured on the exact platform before any support claim.

A documented API never replaces exact-platform qualification.

Byte order: R/I payload fields are little-endian, like R3 §4. IP/ICMP/UDP headers use network byte order. FFI record scalars are native. Every key, nonce, address and secret in the vectors is **TEST-ONLY**.

## 1. Inherited constraints [R3]

1. R/I bytes, credentials and addresses are not approved by R3. No capability claim may be inferred (§10).
2. R needs a configured target, separately provisioned application authentication, fresh full-body matching and a qualified one-datagram mapping. The ACK's outer AWG envelope also needs qualification (§10).
3. I needs a configured trusted unicast responder, full nonce/payload/ICMP validation and an unfragmented reply. Failures are request/response failures, never a forward ceiling (§10).
4. Beyond the tunnel host the scope is `tunnel_plus_responder_path`. No automatic targets or service installation (§10).
5. Default disabled. Preferred tries E, then configured/local L. Required is E-only per direction. A fallback never raises a same-path cap. Without a numeric bound, fallback is unavailable (§8).
6. A same-path tier, qualification, session, profile or configuration change invalidates evidence without increasing the cap (§3).
7. Verified evidence types have private constructors. One initiated request, one early verified slot and three transmit classes per peer. Expiry is `now >= deadline`. Invalidations and deadlines are processed before completions and replies (§7).
8. Status separates configured, hinted, operational and confirmed. L has no confirmed U (§7).
9. The v1 C ABI is fixed. New enum values appear only in a new supported version (§9).
10. Profile 1 timers and budgets (§8).
11. The E blocked-ICMP and asymmetry proof is not replaceable by secondary tests or hints (§11).

## 2. Base facts this contract depends on

| Fact | Anchor | Use |
| --- | --- | --- |
| `Tier {None,E,R,I,L}`, public and exhaustive; `Controller::new` rejects R/I | `pmtu/types.rs:87`, `pmtu/controller.rs:119` | 7.0 migration |
| `Scope {None, EndpointForward}`; scope = EndpointForward iff confirmed; `observed: self.confirmed` | `types.rs:214`, `controller.rs:1444-1456` | E-specific; fixed in 7.0 |
| `Evidence::{Ack, Capability}`; one early slot; `sent()` needs the full byte count and `requested_at <= accepted <= now` | `controller.rs:6-36, 969-1045` | §9 transitions |
| `session_changed`: cancels, recovers, bumps the evidence epoch, clears confirmed; **after a failed cycle it restarts E capability with a fresh or retained bounded demand** and sets `tier = E` | `controller.rs:579-616` | Rekey policy and D-SEL2 (§9.6) |
| `recover()`: operational = min(previous operational, retained, initial base, hard max, historical); confirmed cleared | `controller.rs:747-768` | Hint and rekey recovery |
| `LocalBound` sets `hinted` and lowers `config.local_max`; `select_fallback` uses `config.fallback.or(self.hinted)` | `controller.rs:417-455, 659-680` | §11.2 split |
| Data receive: `validate_decapsulated_packet` ticks `TimeLastDataPacketReceived` and adds `rx_bytes` before returning `WriteToTunnelV4/V6` | `noise/mod.rs:2560-2561` | §5 receive boundary |
| `commit_data`: set current session, tick `TimeLastPacketReceived`, AWG UDP-window observation, then validate | `noise/mod.rs:2093-2112` | §5 accounting |
| `commit_pmtu`: after AEAD/replay and adoption, E control (`is_control`) goes to `commit_control`; everything else goes to `commit_with_imitation_and_budget` | `noise/pmtu_control.rs:1941-2013` | §5 hook point |
| `commit_control`: session selection by serial, `TimeLastPacketReceived`, `note_input`; no data timer, byte count, UDP-window observation or TUN; decrypting slot `receiver_idx % N_SESSIONS`, serial via `pmtu_session(slot)` | `noise/pmtu_control.rs:2015-2066` | §5 facts |
| `ReadReport` exposes no decrypting-session serial for data; `TunnResult::WriteToTunnel*` carries packet and source only | `noise/pmtu_control.rs:828-848` | §5 new facts |
| Device `finish_read`: adoption, then `owns(src) && inbound_permitted()` → TUN | `device/pmtu.rs:2884-2915` | §5 AllowedIPs step |
| Exact sealing `seal_pmtu` (no padding/rounding/window/trailer; S4/HP kept; only `TimeLastPacketSent`) | `noise/pmtu_control.rs:1666-1717` | §4 |
| Qualified sockets: PROBE/DONTFRAG, no GSO/GRO; no `IP_RECVERR`/`MSG_ERRQUEUE`; `EMSGSIZE` only counted | `device/pmtu_socket.rs:1-25`; `device/pmtu.rs:2127-2135` | §10 |
| FFI v1: `WGP_ABI_VERSION 1u`; unknown bits/reserved/tail → -2; unused per-kind fields nonzero → -3 | `wireguard_ffi.h:1072`; `ffi/pmtu.rs:1-36, 504-580` | §13 rules |
| FFI v1 has no outer endpoint in `wgp_path_v1`; the endpoint is learned from `wgp_rx_v1` source fields on authenticated adoption | R3 §9; `wireguard_ffi.h:1185-1206` | §10.5 |
| Crypto deps: `ring 0.17.14` (HMAC/HKDF/SHA-256) and `subtle 2.6.1` are direct `boringtun` dependencies. `zeroize` (1.9.0 in the lock) is **only transitive** (via `chacha20poly1305`, `cipher`, `curve25519-dalek`, `x25519-dalek`), not a direct dependency, and `boringtun/src` does not use it. | `boringtun/Cargo.toml`; `Cargo.lock` | §8; wiping needs the proposed D-ZERO dependency change (§8.9) |

## 3. Tiers, stages and trust

| Tier | Success proves | Never proves | Trust anchor |
| --- | --- | --- | --- |
| L/hints | Nothing about delivery. A validated report is a negative observation with provenance. | Confirmed U or a path maximum | Local kernel (Device) or host assertion (FFI) plus the library's own quote match (§10) |
| I | The full nonce-bearing request of the mapped U reached the target, and the exact reply came back through the authenticated tunnel and the AllowedIPs check. A forward lower bound, request/response scope. | A forward ceiling from failure, reverse capacity, remote observed U, E timing | WG peer authentication, AllowedIPs, full payload equality with an unpredictable filler |
| R | A credential holder MAC-verified the complete request body of the mapped U | Remote observed outer U. Return capacity: the ACK envelope can be large. A ceiling from silence. | HMAC-SHA256 under a provisioned credential, WG authentication, AllowedIPs |

**Stages [PROPOSED S-ORDER]:**

| Stage | Content | Depends on |
| --- | --- | --- |
| 7.0 | Evidence model, transition logic, hint quantities, status/reasons, and the **pure hint core** (`pmtu::hints`: sent-correlation ring, classification, `HintState` counters and observation; no socket or runtime input). Every door still refuses secondary configuration. | Task 6 |
| 7.L | Linux error-queue acquisition on **qualified connected sockets only**, socket lifecycle, Device wiring (ring recording at `Sent`, `HintState` ingestion, UAPI and status). The pure core is reused from 7.0. | 7.0 |
| 7.I | Echo builder/matcher, Noise receive hook, Device adapter | 7.0 |
| 7.R | BTPR1 codec, credentials, test-only responder | 7.0, 7.I |
| 7.F | FFI v2 (§13) | the Device stage of each exposed feature |

Each stage has its own authorization, qualification record and review.

Non-goals in every stage: no target scanning, no automatic responder selection, no raw Internet probing, no service installation or deployment, no tier downgrade that enables fragmentation, no user-data retransmission. With every Task 7 setting at its default, outputs are byte-identical to cec3ec3.

## 4. Exact request mapping and size domain (T7-D2)

### 4.1 Serializer [PROPOSED M-SEAL]

A secondary request is one inner IP packet of length L, sealed like an E frame: no content padding, rounding, AWG UDP-window padding or trailer; the fixed S4, header protection and imitation shaping are kept; profiles refused by `pmtu_representable` are refused here too. Only `TimeLastPacketSent` is ticked. So `U = L + 32 + S4` exactly, and every size-bearing byte lies within the inner IP length.

Transport qualification is the same as E (all five qualification bits). Otherwise the secondary is unavailable with `transport_not_qualified`.

### 4.2 Inner headers [PROPOSED M-DF]

- IPv4: IHL 5, TOS 0, ID 0, DF=1, MF=0, offset 0, TTL 64, protocol 1 (I) or 17 (R), valid checksum.
- IPv6: traffic class 0, flow label 0, payload length L-40, next header 58 or 17 directly (no extension headers), hop limit 64.

### 4.3 Inner source [PROPOSED M-SRC]

- Device: the existing feedback-source rule (lowest global unicast TUN address of the family, or the validated `pmtu_local_ipv4/6` override).
- FFI: `wgp_config_v2.source_address`.
- If none is known, the secondary is unavailable with reason `config`.

### 4.4 Raw codec minima, controller sizes and the acceptance rule

Raw codec minimum `U_raw = L_min + 32 + S4`. L_min is 60 (I, inner IPv4), 80 (I, inner IPv6), 172 (R, inner IPv4) or 192 (R, inner IPv6).

Request sizes used by the controller:

| Request | Size |
| --- | --- |
| Readiness | `U_ready = grid_up(U_raw)` (8-byte grid) |
| Base | R3 profile base: 1200 IPv4 outer; 1232 IPv6 outer with a 40-byte header |
| Floor | R3 floor: 548 IPv4, not on the 8-byte grid; 1232 IPv6 |
| Recovery / confirmation | R3 recovery target and confirmed sizes (≥ floor) |
| Search candidates | R3 8-byte grid |

The raw minimum is a codec fact. The controller never requests `U_raw` when it is off-grid; for example R, inner IPv4, S4=0 has raw 204 and readiness 208.

**Acceptance rule [PROPOSED SZ-ACCEPT]:** a secondary configuration (tier, inner family, S4, outer family) is accepted only if `U_ready ≤ R3 family floor` **and** `U_ready ≤` the configured bootstrap cap (O-2; the default bootstrap is the family floor). Then readiness, floor, base, recovery and every grid candidate ≥ floor are encodable. The rule never raises or replaces R3's floor. Otherwise the configuration is refused at every door with `secondary_unsupported_profile` (UAPI EINVAL, FFI -10, `ConfigError::UnsupportedAdapter`).

The same check runs:
- at configuration;
- at every path change (the outer family can change);
- at every profile change (S4 can change; a Device-wide AWG change cannot be refused per peer, so there the secondary stops with that reason, like the Task 4 latched-stop rules, without restart).

Table (paper calculation, `task7-vectors-output.json` `size_domain`):

| S4 | Tier / inner | U_raw | U_ready | Outer IPv4 (floor 548, base 1200) | Outer IPv6 (floor = base 1232) |
| --- | --- | --- | --- | --- | --- |
| 0 | I / v4 | 92 | 96 | accepted | accepted |
| 0 | I / v6 | 112 | 112 | accepted | accepted |
| 0 | R / v4 | 204 | 208 | accepted | accepted |
| 0 | R / v6 | 224 | 224 | accepted | accepted |
| 64 | I / v4 | 156 | 160 | accepted | accepted |
| 64 | I / v6 | 176 | 176 | accepted | accepted |
| 64 | R / v4 | 268 | 272 | accepted | accepted |
| 64 | R / v6 | 288 | 288 | accepted | accepted |
| 1064 | I / v4 | 1156 | 1160 | **refused** (floor 548 not encodable) | accepted |
| 1064 | I / v6 | 1176 | 1176 | **refused** | accepted |
| 1064 | R / v4 | 1268 | 1272 | **refused** (neither floor nor base 1200 encodable) | **refused** (1272 > 1232) |
| 1064 | R / v6 | 1288 | 1288 | **refused** | **refused** |

Largest accepted S4:

| Tier / inner | Outer IPv4 | Outer IPv6 |
| --- | --- | --- |
| I / v4 | 452 | 1140 |
| I / v6 | 432 | 1120 |
| R / v4 | 340 | 1028 |
| R / v6 | 320 | 1008 |

### 4.5 Caps and budgets per request kind [PROPOSED SZ-CAPS]

| Kind | Transmit class | Per-call cap | Library cap | Budget |
| --- | --- | --- | --- | --- |
| `SecondaryReadiness` | initiated | `control_u` (FFI) / control budget (Device) | min(bootstrap or operational cap, hard ceiling) | process initiation (10/s, 16 KiB/s), per-peer pacing max(1 s, SRTT), FCFS queue |
| `SecondaryProbe` (base, floor, candidate, confirmation, reconfirmation) | initiated | `candidate_u` | min(local max, hard ceiling); no peer receive max (there is no capability) | same |

Replies are received, never sent. A reply is never a response-class output.

### 4.6 Runtime size outcomes

| Situation | Outcome |
| --- | --- |
| U below `U_raw` requested by the controller | Impossible under SZ-ACCEPT. A debug assertion and a refusal before any nonce, sequence or framing draw (`SizeMismatch`). |
| Hard ceiling (local bound) falls below `U_ready` | Secondary unavailable with `secondary_unsupported_profile` until a path or configuration change. No retry loop. A hard ceiling below the floor is R3 unavailable anyway. |
| Per-call cap below the request U | Local refusal (backpressure): **not** an attempt, not a loss. The pending request keeps its local deadline. The R3 pacing interval and the secondary demand deadline bound the retries; at that deadline: `activation_expired` → preferred L fallback. |
| Base or floor not encodable | Cannot occur: SZ-ACCEPT refuses the configuration |

### 4.7 Boundary cases (paper, `boundary_cases`)

| Case | U | Result |
| --- | --- | --- |
| R/v4 S4=0 | 203 | Q=143 < 144: not encodable |
| R/v4 S4=0 | 204 | encodable (raw), not a controller size |
| R/v4 S4=0 | 200 | grid value below the minimum: not encodable |
| R/v4 S4=0 | 208 | readiness: Q=148, F=36 |
| R/v4 S4=0 | 548 | floor: Q=488, F=376 |
| R/v4 S4=0 | 1200 | base: Q=1140, F=1028 |
| R/v4 S4=1064 | 1267 / 1268 / 1272 | not encodable / raw minimum / readiness |
| R/v4 S4=1064 | 548 / 1200 / 1232 | all not encodable → configuration refused |
| I/v4 S4=0 | 91 / 92 / 96 | P=31 not encodable / P=32 / P=36 readiness |
| I/v4 S4=1064 | 1155 / 1160 | not encodable / readiness. Floor 548 is not encodable, so refused for outer IPv4. |
| R/v4 S4=0 | hard ceiling 207 | readiness 208 does not fit → unavailable (§4.6) |

## 5. Authenticated receive boundary and accounting (T7-D5)

### 5.1 Where the claim happens [PROPOSED RX-HOOK]

Ordered steps inside `Tunn::commit_pmtu` (`noise/pmtu_control.rs:1941`), for an enabled context only:

1. AEAD and replay acceptance (existing, unchanged).
2. Endpoint adoption decision and commit (existing, unchanged; R3 §9 atomic tentative ingress).
3. E control (`is_control`) → `commit_control` (existing, unchanged).
4. **New:** if the context carries a secondary claim filter (§6), the plaintext `dst[..len]` is delimited (§5.1a), and the delimited inner packet passes `pre_claim` (a pure, stateless structural predicate over its bytes and the filter), call `commit_secondary`. It mirrors `commit_control`:
   - session selection by serial (`set_current_session`, `pmtu_keep_newer`);
   - `TimeLastPacketReceived`;
   - `note_input(TransportData, Transport)`;
   - AWG UDP-window observation [PROPOSED D-ACCT, §5.3];
   - no `TimeLastDataPacketReceived`, no `rx_bytes`, no `validate_decapsulated_packet`, no TUN result.

   It records `ReadReport.secondary = Some(SecondaryRx { facts, len, ip_len })` and returns `TunnResult::Done`. The plaintext stays in the caller's `dst` for the rest of the call only.
5. Otherwise the existing `commit_with_imitation_and_budget` data path runs unchanged.

### 5.1a Inner-packet delimiting and transport padding (IR-4) [PROPOSED RX-DELIM]

- **Carrier vs inner packet:**
  - The authenticated decrypted transport plaintext is `dst[..len]` (the carrier).
  - The inner IP packet is `X = dst[..ip_len]`, where `ip_len` is the IPv4 total length (bytes 2..4), or 40 + the IPv6 payload length (bytes 4..6).
  - The trailing `dst[ip_len..len]` is transport padding.
- **Valid delimiting** requires:
  - IPv4: version 4, `20 ≤ IHL·4 ≤ ip_len`;
  - IPv6: version 6;
  - both families: `ip_len ≤ len`.
  - This is the same rule the accepted data path applies (`noise/mod.rs:2466-2566`: `computed_len > packet.len()` is `InvalidPacket`, the IPv4 header length must fit, and the packet is trimmed to `computed_len`).
- **Padding:** any length and any content, ignored. Not authenticated by the I filler or the R MAC, not compared, and **no maximum** is imposed.
  - An unchanged WireGuard/AmneziaWG remote pads transport plaintext to a multiple of 16 bytes [SRC, per the independent review]. AWG content padding can add more.
  - The accepted data path likewise tolerates and trims trailing bytes.
- **Invalid delimiting** (declared length > carrier, IPv4 IHL < 5, declared length < header): the packet is **not claimed**. It falls through to the unchanged ordinary path, which rejects it as `InvalidPacket` exactly as today. No evidence, no TUN delivery and no claimed accounting result.
- **What is measured where:**
  - `pre_claim`, matching and the I/R length checks use **only X**: I requires `ip_len = L sent`; R requires `ip_len = 172` (IPv4) or `192` (IPv6) and UDP length 152 within X.
  - Padding can never supply missing payload or filler bytes, change the forward mapping `U = L + 32 + S4` (requests are sent unpadded, §4.1), or hide truncation: an inner reply shorter than L is a length mismatch, even if padding makes the carrier long enough.
- **Accounting:**
  - The AWG UDP-window observation uses the carrier length `len`, as `commit_data` does.
  - `reverse_envelope_u` is the datagram's `original_u`.
  - Claimed packets add nothing to `rx_bytes` (§5.3).
- **Unchanged:** fragment handling (§6.4, §6.5), the claim/eligibility separation, the AllowedIPs order (§5.4) and the decrypting-session identity (§5.2) apply to X.

### 5.2 Facts that cross the boundary

`SecondaryRx.facts: AuthenticatedReceive` is `Copy`, owned by the report and holds no references:

| Field | Source | Rule |
| --- | --- | --- |
| `decrypt_session: Option<u64>` | `pmtu_session(receiver_idx % N_SESSIONS)` at step 4: the **serial of the session that decrypted this packet** | Never the current-session lookup. `None` (no unique serial) → no evidence. |
| `counter: u64` | the authenticated transport counter | diagnostics |
| `original_u: u32` | Device: received datagram length (exact receive). FFI: `wgp_rx_v1.original_u`. | Recorded as `reverse_envelope_u`, never evidence |
| `exact: bool` | `hook.exact` (no truncation flag, length consistent) | false → no evidence |
| `arrived_at: MonotonicMillis` | the call's `now` | receipt time |
| `path_generation: u64`, `path_adopted: bool` | the hook's candidate path after step 2 | binding check |
| `len: usize`, `ip_len: usize` | carrier length and delimited inner length (§5.1a) | matching uses `ip_len` only |

Ownership: facts are copied into the matcher's `Receipt`. The packet slice is borrowed only until the matcher returns. Nothing survives the call except the copied facts in the early slot (§9.3).

### 5.3 Accounting for claimed packets [PROPOSED D-ACCT]

Every claimed packet has the **same** accounting, whatever the outcome: valid, malformed, stale, fragmented, unowned or duplicate.

| Effect | Claimed | Unclaimed (ordinary) |
| --- | --- | --- |
| Session selection by serial | yes | yes (existing) |
| `TimeLastPacketReceived` | yes | yes |
| AWG UDP-window observation | yes (recommended; an unchanged remote sees these as ordinary data frames) | yes |
| `TimeLastDataPacketReceived` | **no** | yes |
| `rx_bytes` | **no** | yes |
| Application activity / `RealTraffic` | **no** | as today |
| Required-mode inbound gate input | **no** | as today |
| TUN / host delivery | **no** | yes, after AllowedIPs |

Tradeoff: our side sends no passive keepalive because of a claimed reply. While the application is idle (when secondary discovery is suppressed anyway), an unchanged remote that last sent a reply may start a handshake after its keepalive+rekey timeout. That is remote WG behavior, not ours.

Alternatives (D-ACCT): (b) tick data timers but not `rx_bytes` or activity; (c) the S1-D1 interception after full data accounting — rejected because it counts discovery as application receive.

### 5.4 AllowedIPs and matching order

- **Device** (`finish_read`, `device/pmtu.rs:2884`), for `report.secondary = Some(rx)`:
  1. adoption is already committed;
  2. `owns(src)` on the claimed packet's source. If false: drop, count `claimed_unowned`, no evidence; the adapter also checks AllowedIPs drift and stops with `target_not_routed`;
  3. if true: `adapter.match(&dst[..rx.ip_len], rx.facts)` (the delimited inner packet X, §5.1a) → `Evidence(Verified*Reply)` or `Consumed(reason)`.

  `inbound_permitted()` does not apply: these are not inner deliveries. Unclaimed packets keep the existing `owns && inbound_permitted` path.
- **FFI** (`read_v1`/`read_v2` owner): the library has no AllowedIPs table. The host asserts, with `WGP_HOST_TARGET_ROUTED` (§13), that the target is inside this tunnel's peer AllowedIPs. A single-peer tunnel makes "decrypted for this peer" true by construction. The claim and match happen inside the library. A claimed packet is never returned to the host as kind 2/3.

### 5.5 Written cases (paper; future tests must inspect timers and counters, not only the TUN)

| # | Input | Claim | Evidence | Timers / counters |
| --- | --- | --- | --- | --- |
| RX-1 | Valid I reply decrypted by the request's bound session, on time | yes | `VerifiedEchoReply` | `TimeLastPacketReceived`, window observation; data timer and `rx_bytes` unchanged |
| RX-2 | Valid bytes decrypted by the retained previous session (after our rekey) | yes | no: `decrypt_session ≠ binding.session`, and the pending request was already canceled by the rekey | as RX-1; `claimed_unmatched{stale_session}` +1 |
| RX-3 | Claimed reply with one payload byte changed | yes | no | as RX-1; `claimed_unmatched{payload}` +1 |
| RX-4 | IPv4 first fragment (MF=1) of a claimed reply | yes | no; fragment sink created | as RX-1; `{fragment}` +1 |
| RX-5 | Non-initial fragment matching the sink | yes (sink) | no | as RX-1; `{fragment}` +1 |
| RX-6 | User ping reply from the target (payload not beginning with the magic) | no | — | ordinary: data timer, `rx_bytes`, TUN |
| RX-7 | Valid reply arriving exactly at `accepted_at + T` | yes | no: the deadline is processed first (`now >= deadline`) | as RX-1; `{late}` +1 |
| RX-8 | Valid reply whose read also adopts a new endpoint | yes | no: adoption cancels the pending request first | as RX-1; `{stale_path}` +1 |
| RX-9 | Claimed reply whose source the peer no longer owns (Device) | yes | no | as RX-1; `claimed_unowned` +1; adapter stops (`target_not_routed`) |
| RX-10 | Truncated receive (FFI flag 1) | yes | no (`exact = false`) | as RX-1; `{inexact}` +1 |
| RX-11 | Valid I reply at the IPv4 floor (L 516) carried in a 528-byte padded plaintext (12 padding bytes) | yes | `VerifiedEchoReply` (X = 516 bytes; padding ignored) | as RX-1; the window observation uses 528 |
| RX-12 | Valid R ACK (inner 172) in a 176-byte carrier; and an IPv6 ACK (inner 192) in a 256-byte content-padded carrier | yes | `VerifiedResponderReply` each (MAC over X's UDP payload only) | as RX-1 |
| RX-13 | Declared IPv4 length 516, carrier only 510 bytes (truncated) | **no** (invalid delimiting) | no; ordinary path → `InvalidPacket` as today | unchanged ordinary rejection |
| RX-14 | IPv4 total length 19 (< 20) | **no** | no; ordinary path → `InvalidPacket` | unchanged ordinary rejection |
| RX-15 | Valid-looking I reply with `ip_len` 512 (4 bytes short of L 516) padded to 528 | yes | no: `ip_len ≠ L` (padding cannot fill the gap) | as RX-1; `claimed_unmatched{length}` +1 |

## 6. Claim discriminators, collisions and lifetimes (C-3)

### 6.1 Reserved discriminators [PROPOSED CLAIM]

While a secondary tier is configured for a peer, these packets are **reserved** for the library and are not delivered to the host stack:

- **I:** the ICMP/ICMPv6 echo reply from the target to the inner source with code 0, identifier ∈ {current epoch identifier, retained previous identifier}, and the first 8 payload bytes = `42 54 50 4d 54 55 49 31` ("BTPMTUI1").
- **R:** the UDP datagram from `target:port` to `source:client_port` (current or retained previous client port) whose payload begins with `42 54 50 4d 54 55 52 31` ("BTPMTUR1"), version 1, kind 2.

**Collisions.** A user application could send traffic that collides: an echo payload beginning with the I magic and the same 16-bit identifier, or UDP from the target port to the library's random client port carrying the R magic. The reply would then be claimed and consumed. Non-colliding user traffic is never claimed. The discriminator is reserved, not proven disjoint. The status counter `claimed_unmatched` makes collisions visible. Operators can avoid the remaining space by not running user applications on the configured target/port pair with that payload prefix.

### 6.2 Epochs and retention

- An adapter epoch (identifier/client port, `K_fill` or credential binding) changes with every evidence-generation change.
- **One** previous epoch's discriminator is retained, for claiming only (never evidence), until the earlier of:
  - the latest network deadline of any request issued in that epoch;
  - epoch change + `T_start` (16 000 ms).
- Older epochs are forgotten. Their late replies are no longer reserved and are delivered normally.
- Exception (S1-D7, D6-R1): a disable (mask 4, §9.4b SU-D/SU-E) removes the claim filter, the retained previous epoch and the fragment sink (§6.4) at once. Every later reply is then treated like a forgotten epoch's.

### 6.3 Late replies without a pending request

A claimed packet that arrives with no pending request, or after its request's deadline, is consumed with `claimed_unmatched{late}`. No state changes.

### 6.4 Fragment sink [PROPOSED I-FRAG]

- One record per peer: (source, destination, protocol, IPv4 ID or IPv6 fragment identification), created when a **claimed first fragment** is consumed.
- Lifetime: until the pending request's network deadline, or `arrival + T_start` if no request is pending. A newer record replaces it.
- Non-initial fragments matching the record are consumed. Others are delivered normally.
- No reassembly.

### 6.5 IPv6 Fragment header

`pre_claim` accepts an IPv6 packet whose next header is 58/17 directly, **or** is 44 (Fragment) with fragment offset 0, M flag set, and the inner next header 58/17 directly followed by a complete ICMPv6/UDP header and magic. The latter is a claimed first fragment (§6.4), consumed and never evidence. Any other extension header → not claimed → delivered normally. Evidence (§7.4, §8.6) requires next header 58/17 directly with no extension header.

## 7. I — configured ICMP echo

### 7.1 Configuration [PROPOSED I-CFG]

One target per peer (`pmtu_secondary=echo`, `pmtu_secondary_target=<addr>`).

Refused (EINVAL, nothing applied):
- unspecified, loopback, multicast, 255.255.255.255, class E;
- 169.254/16, fe80::/10, IPv4-mapped IPv6;
- a directed broadcast of a TUN prefix;
- an address assigned to the local TUN;
- source = target;
- a target not routed to this peer by AllowedIPs.

AllowedIPs drift → `target_not_routed`, adapter stopped, cap kept. Anycast cannot be detected; the operator asserts unicast. `pmtu_secondary_scope=tunnel_host|beyond_peer` is an operator assertion, default `beyond_peer` [PROPOSED SCOPE-ASSERT].

### 7.2 Request bytes [PROPOSED I-FILL]

ICMP type 8 / 128, code 0, checksum (RFC 792; IPv6 with pseudo-header, RFC 4443 §2.3). The identifier is nonzero and random per epoch; the sequence is the low 16 bits of the controller sequence.

Payload, P = L-28 (IPv4) or L-48 (IPv6), P ≥ 32:

| Offset | Bytes | Field |
| --- | --- | --- |
| 0 | 8 | magic "BTPMTUI1" |
| 8 | 8 | controller sequence, u64 LE, nonzero |
| 16 | 16 | nonce, OS-random, nonzero, per attempt |
| 32 | P-32 | filler: block i = `HMAC-SHA256(K_fill, "BTPMTUD I1 filler" ‖ nonce ‖ u32le(i))`, concatenated, truncated |

`K_fill` is 32 OS-random bytes per epoch, library-only, wiped on drop under D-ZERO (§8.9). RFC 792 and RFC 4443 §4.2 require echo data to be returned entirely and unmodified. An exact echo therefore shows the full request reached the responder.

### 7.3 Matching (structural, before controller eligibility)

All of these must hold:
1. unfragmented (IPv4 MF=0, offset 0; IPv6 next header 58 directly);
2. IPv4 IHL=5 and valid checksum;
3. delimited inner length `ip_len` = L sent (§5.1a; carrier padding ignored);
4. type 0/129, code 0, valid checksum;
5. identifier/sequence = request;
6. every payload byte identical (regenerated filler, streamed in 32-byte blocks);
7. `decrypt_session = binding.session`;
8. `exact`.

DSCP/ECN, TTL/hop limit and the IPv4 ID are not compared.

Result: `VerifiedEchoReply { receipt { id, binding, handle, arrived_at }, mapped: U_sent, purpose: Readiness | Probe, target }`, with handle, binding and id copied from the pending record.

### 7.4 What I establishes

A probe reply confirms `mapped` as a forward lower bound with scope `echo_tunnel_host` or `echo_tunnel_plus_path` (asserted). A readiness reply sets Ready only. Failures set `rr_upper` only (§9.7).

Asymmetry counterexamples:
1. Forward 1500 / reverse 1280: confirmed U is limited by the reverse direction and is not a forward ceiling.
2. Forward 1280 / reverse 1500: tracks forward; failures above it set `rr_upper` only.
3. Echo blocked and PTB blocked: `secondary_unreachable`, L fallback; E would still work.
4. PTB blocked, echo allowed: I can confirm.
5. Beyond the peer with a smaller inner segment: DF drop, scope `echo_tunnel_plus_path`.

Inner ICMP errors quoting a library request are consumed only if they match the §6.1 discriminator. Otherwise they are delivered normally (diagnostic only). The S1-D1 special inner-error rule is withdrawn to keep the claim set minimal.

## 8. R — responder service BTPR1

### 8.1 Configuration [PROPOSED R-CFG]

One `addr:port` target per peer (`pmtu_secondary=responder`). Restrictions as §7.1 plus port 1..65535. The client port is random in 49152..65535 per epoch. A credential is bound to exactly one target.

### 8.2 Cryptography [PROPOSED R-CRYPTO]

```
PRK   = HKDF-Extract(salt = "BTPMTUR1 v1", IKM = secret[32])                          (RFC 5869)
K_req = HKDF-Expand(PRK, "BTPMTUR1 request key" ‖ u32le(key_id), 32)
K_ack = HKDF-Expand(PRK, "BTPMTUR1 ack key"     ‖ u32le(key_id), 32)
tag_req = HMAC-SHA256(K_req, "BTPMTUR1 request" ‖ request[0 .. Q-32])                  (RFC 2104)
tag_ack = HMAC-SHA256(K_ack, "BTPMTUR1 ack"     ‖ ack[0 .. 112])
```

Verification is constant-time (`ring::hmac::verify`). HMAC and HKDF use `ring 0.17`, already a direct dependency, and no WireGuard key material. Secret wiping is a separate dependency proposal (§8.9).

### 8.3 Request (UDP payload Q = L-28 or L-48; Q ≥ 144; F = Q-112 ≥ 32)

| Off | Bytes | Field | Rule |
| --- | --- | --- | --- |
| 0 | 8 | magic | "BTPMTUR1" |
| 8 | 1 | version | 1 |
| 9 | 1 | kind | 1 |
| 10 | 2 | header_len | 80 |
| 12 | 4 | key_id | nonzero |
| 16 | 16 | client_epoch | nonzero, random per epoch |
| 32 | 16 | request_nonce | nonzero, random per attempt |
| 48 | 8 | sequence | nonzero, increasing per (key_id, client_epoch) |
| 56 | 4 | request_u | exact sent U |
| 60 | 4 | inner_len | L |
| 64 | 4 | payload_len | Q |
| 68 | 4 | flags | 0 |
| 72 | 8 | reserved | 0 |
| 80 | F | filler | zero |
| Q-32 | 32 | tag | tag_req |

### 8.4 ACK (exactly 144 bytes)

Offsets 0..80 echo the request header with kind 2, plus:
- `received_len` u32 at 72 (must equal Q);
- reserved u32 at 76 (0);
- `request_tag` at 80..112;
- `tag_ack` at 112..144.

`received_len` is an application-level observation, never `observed`.

### 8.5 Service obligations, replay and memory (C-2) [PROPOSED R-REPLAY]

Validation order, with a silent drop at the first failure:
1. length ≥ 144;
2. magic, version 1, kind 1, header_len 80;
3. known key_id;
4. `payload_len` = received;
5. `inner_len` = Q+28 (IPv4 socket) or Q+48 (IPv6);
6. flags/reserved/filler zero; nonce, epoch and sequence nonzero;
7. constant-time `tag_req` verification;
8. **replay check (read-only)**;
9. **rate check (read-only)**;
10. **commit:** mark the sequence seen, touch the epoch's LRU position, take the rate token;
11. send exactly one ACK to the source addr:port from the receiving socket.

A rate-limited request leaves the window unchanged.

**Replay window per (key_id, client_epoch).** The record holds the highest accepted sequence H and a 64-bit bitmap; bit i means H-i was seen, for i = 0..63.
- s > H: accept and shift.
- H-63 ≤ s ≤ H: accept only if its bit is clear.
- s ≤ H-64: reject. The exact boundary: H-63 is still tracked; H-64 is not.

**Epoch residency.** At most 4 epoch records per key_id. A new epoch is created only after step 7: an epoch needs the credential. When 4 are resident, the least recently committed record is evicted.

**Limit, stated honestly.** Replay rejection covers only resident epochs and the 64-entry window. After eviction, a service restart or a key re-provisioning, an old request of a forgotten epoch can be accepted again and elicit one more ACK, within rate limits.

Why that is acceptable: a replayed request must be injected into the inner path (tunnel credentials, or the segment beyond the peer). Its ACK is never client evidence, because the client's pending nonce, epoch and tag do not match. The cost is bounded by the rate limits.

**Rate limits:** per key_id 10 ACKs/s burst 10; process 100 ACKs/s and 64 KiB/s. Never ACK an ACK.

**Memory:** per key_id, 4 × (16 epoch + 8 H + 8 bitmap + 8 LRU stamp) = 160 B, plus 64 B keys and the rate bucket. The total is bounded by the provisioned key count (the service caps it, e.g. ≤ 1024 → < 256 KiB).

Written cases (paper):

| # | State | Request | Result |
| --- | --- | --- | --- |
| RP-1 | epoch A resident, H=100 | seq 101 | accept, H=101 |
| RP-2 | same | seq 101 again | reject (bit set) |
| RP-3 | H=101 | seq 38 (= H-63) unseen | accept |
| RP-4 | H=101 | seq 37 (= H-64) | reject |
| RP-5 | A..D resident, LRU = A | new epoch E (valid tag) | create E, evict A |
| RP-6 | A evicted | replay of A seq 101 | accepted as a new epoch record (limit above); client ignores the ACK |
| RP-7 | rate bucket empty | valid new seq 102 | dropped, window unchanged; a later retry of 102 is accepted |
| RP-8 | service restarted | any old request | accepted once per resident record; same limit |

### 8.6 Client claim and matching

Claim per §6.1. Evidence requires all of:
1. delimited inner packet X (§5.1a): IPv4 (IHL 5, checksum, MF=0, offset 0, `ip_len` 172) / IPv6 (next header 17 directly, `ip_len` 192); carrier padding ignored;
2. UDP length 152 and valid checksum (IPv4: 0 allowed);
3. key_id and epoch current;
4. nonce, sequence, request_u, inner_len and payload_len = pending;
5. received_len = Q;
6. request_tag = pending tag (constant-time);
7. flags/reserved zero;
8. `tag_ack` verifies;
9. `decrypt_session = binding.session`;
10. `exact`.

Result: `VerifiedResponderReply { receipt, mapped, purpose, target }`.

### 8.7 Credentials [PROPOSED R-CRED]

- `(key_id ≠ 0, secret[32])`. The secret is write-only (UAPI hex / `wgp_credential_v2`), wiped on drop under D-ZERO (§8.9), never printed or logged.
- **Rotation:** add the new key at the service → switch the client (`credential_changed`: same-path invalidation per §9.4b, cap kept; readiness again only once the secondary is reselected after E's terminal failure) → remove the old key.
- **Revocation** shows as silence → `secondary_unreachable`.
- Changing the target without a new credential is refused.

### 8.8 What R establishes [PROPOSED R-RR]

A probe ACK confirms `mapped` as a forward lower bound (scope `responder_tunnel_host` / `responder_tunnel_plus_path`). Silence is uncertain: AWG 3.1 receive-window growth can make the 144-byte ACK's outer datagram size-dependent. Failures set `rr_upper` only. A qualified reverse-envelope mode is D-R6 (not now).

### 8.9 Secret wiping and the dependency proposal (IR-2) [PROPOSED D-ZERO]

Facts:
- `boringtun/Cargo.toml` at cec3ec3 has no direct `zeroize` dependency. The `boringtun` package's `dependencies` list in `Cargo.lock` lacks it. `zeroize` 1.9.0 is locked only transitively.
- Local package metadata (`zeroize-1.9.0/Cargo.toml`) declares `rust-version = "1.85"`, so 1.9.x cannot build under Rust 1.75. `zeroize-1.8.2` declares `rust-version = "1.60"`. That is why the accepted MSRV prepared-lock procedure already pins `zeroize` 1.8.2.
- In 1.8.2's `src/lib.rs`, `impl Zeroize for [Z; N]` (line 369) and `Zeroizing<Z>` with its wiping `Drop` (lines 623, 715) are not behind the `alloc` feature.
- `Zeroizing` derives `Debug`, which would print the contents. The library therefore wraps secrets in its own type with a redacted `Debug`.

**Recommended route (D-ZERO-a):** a direct dependency on an established primitive, no custom wipe.
- **Manifest delta** (future, in the first secret-owning stage, 7.I, for `K_fill`; reused by 7.R and 7.F): one line in `boringtun/Cargo.toml` `[dependencies]`: `zeroize = { version = "1.8", default-features = false }`. The requirement admits 1.8.2 (MSRV prepared lock) and the locked 1.9.0 (stable toolchain).
- **Lock delta:** one added edge `"zeroize",` after `"x25519-dalek",` in the `boringtun` package's `dependencies` array. No new `[[package]]` entry, because `zeroize` 1.9.0 is already locked. Features are not recorded in the lock.
- **Notice policy:** `docs/BORINGTUN_NOTICES.md` requires that any Cargo.lock change be reviewed and get a new notice-policy digest. The stage appends the reviewed candidate lock SHA-256 to `packaging/boringtun/notice-policy.json` `source_lock_sha256`. It runs `python3 scripts/refresh-boringtun-notices.py <inputs> --check` and `tests/test-boringtun-notices.py`. Runtime notice bundles change only if that check says so. The package is already in the graph, so no new license text is expected, but this is verified, not assumed.
- **MSRV:** the prepared-lock procedure (`cargo update -p zeroize --precise 1.8.2`, …) is unchanged and must still yield a buildable lock. Its expected prepared-lock hash changes and is recorded by the stage.
- **Hash bookkeeping:**
  - The accepted base hash `581bb6be…f94f` stays the immutable pin for cec3ec3, stage 7.0 and stage 7.L.
  - From 7.I, the gates compare against the **approved candidate lock hash** recorded in that stage's report and in the notice policy, never by silently editing the base pin.
- **Wiping scope:** library-owned arrays (raw credential secret, `K_req`, `K_ack`, `K_fill`) are held as `Zeroizing<[u8; 32]>` inside redacting wrappers.
  - `ring` key objects (`hmac::Key`, HKDF state) hold internal copies. This contract relies on **no** wiping guarantee from `ring` for them.
  - Those copies are therefore built per operation from the wiped arrays and dropped immediately. The claim covers library-owned buffers only.

**Alternative (D-ZERO-b):** no dependency change. Then the contract **drops** every "wiped on drop" claim. Secrets are still never printed or logged, but no wipe is promised. A custom volatile wipe is not proposed.

Nothing in the repository is changed by this proposal; the manifest, lock, notice policy and release metadata stay frozen in Phase A.

## 9. Controller transitions (T7-D1)

### 9.1 Types [PROPOSED EV-TYPES]

```rust
pub enum SecondaryPurpose { Readiness, Probe }
pub struct VerifiedEchoReply      { receipt: Receipt, mapped: UdpPayloadBytes, purpose: SecondaryPurpose, target: TargetId } // private fields
pub struct VerifiedResponderReply { receipt: Receipt, mapped: UdpPayloadBytes, purpose: SecondaryPurpose, target: TargetId }
pub struct ValidatedHint          { /* §10.4 */ }
```

- The verified-evidence fields are private. From 7.0 the pure `pmtu::hints::classify_size_hint` and its library-private `ValidatedHint::new` are available in test and ordinary builds. Restrict the constructor to the classifier implementation (module-private if colocated); adapters supply `HintReport` to `HintState::ingest`. An evidence type in an event signature grants callers no construction right.
- The `pub(crate)` I/R receipt constructors support crate test fixtures from 7.0. Production call sites belong only to `pmtu::echo::match_echo_reply` (7.I+) and `pmtu::responder::match_responder_reply` (7.R+), after their receive and authentication checks. Private declarations may be present before a runtime caller is enabled. External Rust/FFI callers cannot create verified receipts or hints. §14.1 pins the source inspection and external privacy doctests.
- `Event` gains `EchoReply`, `ResponderReply`, `Hint(ValidatedHint)` and `SecondaryChanged { config, epoch_nonce }`.
- `RequestKind` gains `SecondaryReadiness` and `SecondaryProbe`.
- The internal `Evidence` gains `Echo`/`Responder`.

### 9.2 Evidence admissibility (complete table)

Eligibility needs a pending record with the same `id`, `binding` and `handle`, the reply's `purpose` matching the pending kind, and `target.generation` = current. Then:

| Current tier | Pending kind | Arriving evidence | Effect |
| --- | --- | --- | --- |
| I | SecondaryReadiness | EchoReply (purpose Readiness) | `secondary = Ready`; state → Base; SRTT sample; **confirmed unchanged (absent)** |
| I | SecondaryProbe | EchoReply (purpose Probe), `mapped = target U` | confirm `mapped` (Base/Search/Confirmation/Reconfirm rules as R3 E) |
| I | either | ResponderReply, VerifiedAck, CapabilityConfirmed | ignored (wrong tier), counter `evidence_wrong_tier` |
| I | SecondaryReadiness | EchoReply (purpose Probe), or the reverse | ignored (purpose mismatch); cannot occur with a correct matcher |
| R | SecondaryReadiness | ResponderReply (Readiness) | Ready, as for I |
| R | SecondaryProbe | ResponderReply (Probe) | confirm `mapped` |
| R | either | EchoReply, VerifiedAck, CapabilityConfirmed | ignored |
| E | Capability / Probe | VerifiedAck, CapabilityConfirmed | R3, unchanged |
| E | any | EchoReply, ResponderReply | ignored |
| L, None, Disabled | any | any evidence | ignored |

A readiness reply never confirms a size, and only E evidence ever sets `observed`.

### 9.3 Two-phase acceptance

- **Phase 1, structural/authenticated match** (adapter, at receive): §7.3 / §8.6. It produces a verified struct, or a counter.
- **Phase 2, controller eligibility**, under the R3 rules, extended to secondary kinds:

| Situation | Rule |
| --- | --- |
| Matching reply before `Sent` | If the request is `Serialized` and the early slot is empty, store `{evidence, arrived_at}` in the single early slot. Otherwise ignore it (a duplicate or different reply never replaces the slot). |
| `Sent` (full bytes, `requested_at ≤ accepted_at ≤ now`, `now < local deadline`) | Network deadline = `accepted_at + T`. If the early slot holds evidence with `accepted_at ≤ arrived_at < accepted_at + T`, and the local request and lease are valid now, apply it; otherwise clear the slot. |
| Reply after `Sent` | Apply if `accepted_at ≤ arrived_at < accepted_at + T` |
| Arrival = `accepted_at + T` | Expired: deadlines are processed first. No evidence. |
| `Sent` at or after the local deadline (late Sent) | Local expiry already processed: pending cleared, early slot cleared, the Sent is stale. No attempt counted (R3: local unknown work expires separately). |
| `WouldBlock` | Pending and early slot kept until Writable+Sent or local expiry |
| `Refused` | Pending canceled, early slot cleared, reason `confirmation_deferred`. Not an attempt. |
| `OutcomeUnknown` / short send | Pending canceled, early slot cleared, reason `send_outcome_unknown`. Not an attempt. |
| Cancellation (invalidation) | Pending and early slot cleared; cancellation record queued |

### 9.4 Selection and policy [PROPOSED SEL-POLICY]

- **Disabled [PROPOSED D-SEL3, applied at every boundary]:** secondary and hint settings are **fully validated, then inert**. Validation covers fields, the credential, SZ-ACCEPT and target rules. A disabled configuration produces no request, activity, confirmation, timer or socket option. The full Rust/Device/C matrix is in §9.4a.
- **Required:** a configured secondary is refused at every door (E-only gates, R3). OS hints are allowed under required: they only lower or schedule.
- **Preferred with a secondary:**
  - E runs first, per R3.
  - On E's terminal `capability_unconfirmed`, `unsupported_version` or `activation_expired`, the controller selects the secondary:
    - evidence generation +1, confirmed → historical, operational kept or lowered (any lowering also lowers `recovery_cap`, §9.4b part C), never raised;
    - state `Readiness` (new internal state; reported through v1 as `capability`/1);
    - one secondary demand with deadline `start + 9·T_start`, not refreshed by traffic;
    - (O-1) no outage step is taken and no retry deadline is set at selection (R3 `fallback()` is not called); the failed-cycle flag stays clear while the secondary is active; the epoch nonce is unchanged. Request identities stay unique through the monotonic sequence, and the I/R wire nonces are drawn by the adapter at serialization. Secondary failure then takes R3's ordinary `fallback()` outage step (TR-2).
  - On `transport_not_qualified` the secondary is not tried (same socket bits).
  - Secondary failure → R3 L fallback (configured or local bound only, §11.2).
- One active probing adapter: while the secondary is active, E sends no CAP_REQ.
- A secondary configuration update is never a selection event. It is the R3 same-path configuration change of §9.4b and restarts E.
- A secondary is never enabled from a product name, version, handshake or traffic.
- D-SEL1 (`secondary_preferred`, skip E) remains an optional proposal.

### 9.4a Policy × secondary × operation matrix (D2-R3) [PROPOSED D-SEL3]

"Validate" means every field, credential, address, port, SZ-ACCEPT and host-feature rule that an active configuration would need. Failures return the same error at each boundary as for preferred. No new API or enablement mechanism is added.

**Stage gating:** this matrix applies to a tier only from the stage that enables it at that boundary (§14.1): Rust/Device I from 7.I, R from 7.R, C from 7.F. Before that stage, **every policy, disabled included**, refuses the tier at that boundary (`UnsupportedAdapter` / EINVAL / -10), with nothing stored.

**Rust** (`Controller::new` / `Event::SecondaryChanged` / `PmtuTunnel::attach_with_secondary`):

| Policy | Secondary | Create | Update (`SecondaryChanged` / `secondary()`) |
| --- | --- | --- | --- |
| disabled | none | R3: `Controller` in `Disabled`; `attach_*` returns `Ok(None)`, no attachment | — (no attachment) |
| disabled | I or R | Validate, then the same as none. Controller stays `Disabled` with the secondary stored inert: no actions, `next_deadline = None`. `attach_with_secondary` returns `Ok(None)` and keeps no credential copy (zeroized). | Controller: validated and stored inert; never emits work while disabled (§9.4b SU-G) |
| preferred | none | R3 | Enabling I/R: one `SecondaryChanged` with the §9.4b effects (row SU-A/SU-B): E restarts, and the secondary is used only after E's terminal failure |
| preferred | I or R | Accepted **only from the stage that enables that tier** (§14); before then `UnsupportedAdapter` | `SecondaryChanged`: the §9.4b common bookkeeping (secondary and evidence generations +1 once, pending canceled, never raised) plus its state row; never a selection or readiness event |
| required | none | R3 | Enabling I/R → `EventError::InvalidConfig(UnsupportedAdapter)`; nothing changed |
| required | I or R | `Err(ConfigError::UnsupportedAdapter)` | — |

**Device UAPI** (peer section: `pmtu_policy`, `pmtu_secondary*`, responder keys, `pmtu_os_hints`):

| Policy in the resulting section | Secondary | New peer / first opt-in | Existing peer update |
| --- | --- | --- | --- |
| disabled | none | R3/Task 4 | R3/Task 4 |
| disabled | I or R | Validate (EINVAL on any error, nothing applied), then store inert. No owner and no sockets are created. `get=1` shows the stored settings with `pmtu_secondary_state=inert`. The secret is never printed. | Same. A later section setting `pmtu_policy=endpoint_preferred` (an existing key) activates it through the normal opt-in path: a fresh owner and E first. |
| preferred | none / I / R | Per stage enablement (§14); before then I/R → EINVAL | Validate; a change → one `SecondaryChanged` with the §9.4b effects (E first, no raise) |
| required | none | R3 | R3 |
| required | I or R | EINVAL, nothing applied | A section that would leave a secondary configured under required → EINVAL (remove it with `pmtu_secondary=none` in the same section) |

**C v2:**
- `create_v2` follows the table below after structural validation. A memory-phase rejection leaves the out slot untouched (§13.4).
- `secondary_v2` needs an existing v2 context. Policy-disabled create attaches nothing (R3), so there is no disabled context to update. A C host can change policy only by `destroy_v1` and a new `create_v2`; the API is unchanged.

| Policy | `secondary_tier` | `create_v2` result | Side effects |
| --- | --- | --- | --- |
| 0 disabled | 0 | after v1-equivalent validation: **1**, `*out = NULL` | none |
| 0 disabled | 2 R / 3 I | after full validation (including credential, `WGP_HOST_TARGET_ROUTED`, SZ-ACCEPT): **1**, `*out = NULL`; any validation error → that negative code | none. The credential is read for validation only and never retained. |
| 1 preferred | 0 | 0 with context | R3 |
| 1 preferred | 2 / 3 | 0 with context (from 7.F for the tiers whose Device stage is accepted; otherwise -10) | the secondary is configured and used after E's terminal failure |
| 2 required | 0 | 0 with context | R3 |
| 2 required | 2 / 3 | **-10**, `*out = NULL` | none |

| Context policy | `secondary_v2` mask | Result |
| --- | --- | --- |
| preferred (v2 context) | 1 / 2 / 1+2, valid | 0; one `SecondaryChanged` with the §9.4b effects: E restarts, and no secondary readiness until §9.4 reselection |
| preferred | 4 (disable), secondary configured | 0; the secondary and its readiness/early/claim state removed. §9.4b SU-D/SU-E: E restarts (`Capability`); R3 §8 L fallback or `Error` follows only E's terminal failure; never raised |
| preferred | 4, no secondary configured | -3, nothing changed |
| required (v2 context) | 1 or 2 enabling a tier | -10, nothing changed |
| required | 4 | -3 (nothing to disable) |
| v1-created context | otherwise well-formed input through U1 | -10 |

The 0 rows denote a committed update with ordinary or policy-selected outcome. An admitted resource/time failure can return -11 under §13.4.

Inertness guarantee: a disabled configuration with a stored secondary never produces any of the following. A test asserts each, at each boundary.
- an initiated request, a claim filter, a socket option or a ring entry;
- an activity update, confirmation, demand or deadline;
- a `next_deadline`.

### 9.4b Secondary configuration updates (D6-R1) [PROPOSED ABI-UPDATE]
S1-D9 addresses D8-R1 through D8-R4. S1-D10 resolves the two remaining C-host boundary findings in §13.4. All recommendations remain **PROPOSED — OWNER APPROVAL REQUIRED**.

Scope: every **successful** secondary configuration update at any boundary:
- Rust `Event::SecondaryChanged { config, epoch_nonce }`;
- a Device UAPI section that changes `pmtu_secondary*` or responder keys on a preferred peer;
- C `secondary_v2` (§13.4).

At the C boundary, ABI-PREC (§13.4) determines admission. Rust checks monotonic time, the current non-secondary config, a fresh nonzero `epoch_nonce` and generation capacity before recording `now`. Device returns EINVAL for rejected configuration with the section unapplied. A pre-admission rejection preserves the whole owner and controller state, including clocks, pending identity, deadlines, queues, claim state and both generations. An admitted call may finish unavailable (§13.4).

Base facts:
- R3 §3: a same-path profile, tier, qualification, session or **configuration** change invalidates evidence and pending identities without increasing the operational cap.
- cec3ec3 applies a same-path configuration change in one transition. `update_v1` reaches the controller as owner `ProfileChanged` (`wireguard_pmtu_update_v1` → `pmtu/owner.rs` `update_call`, `:3310-3383`), handled by `Controller::change` (`controller.rs:511-578`). It:
  - cancels pending work;
  - clears confirmed;
  - bumps the evidence generation with the event's fresh nonce;
  - keeps an existing demand's absolute deadline, or creates one bounded demand;
  - clears the failed-cycle flag and the E readiness handoff;
  - computes `recovery_cap = min(recovery_cap, initial, hard)`, and `min historical` when present (`:548-551`), and sets operational to it (`:569`). It writes `retained_bound = operational` (`:525`) but does not read it there. Part C shows why this cannot raise a numeric cap once INV-RC holds;
  - enters `Capability` on tier E, then `apply_policy`.

**Rule.** A committed secondary update **is** that same-path configuration change, applied exactly once, plus the secondary bookkeeping below.
- It is never a selection event. It never selects I or R, never enters `Readiness` and never issues secondary readiness.
- A secondary is selected only through §9.4: E's terminal failure under preferred.
- This is the same tier switch Branch R applies at rekey (§9.6). D-SEL2 concerns plain rekey only and stays unapproved. Keeping a selected secondary across an update would be a separate R3 exception, which is **not proposed** (ABI-UPDATE alternative, decisions part C).

**A. Common bookkeeping** (once per committed update, including an admitted time-overflow outcome):
1. Exactly one transition. `secondary_generation` +1 once; evidence generation +1 once, with the event's fresh nonce.
2. Retire any live pending initiated request with the update reason and clear its eligibility for later evidence. Cancel host-owned Ready/Blocked outputs of each class as for `ProfileChanged`. Kind 6 belongs to those unsent outputs, at most one per class and delivered first. Full Sent has already relinquished host ciphertext. Apply §13.4's ownership rule and barrier.
3. The early verified slot is cleared.
4. The resulting secondary configuration replaces the old one:
   - its `Ready` flag is cleared, since readiness is about a target and credential;
   - for a resulting I/R, a new adapter epoch is drawn (identifier or client port, `K_fill` or credential binding);
   - the previous epoch's discriminator is retained for claiming only, per §6.2, except after mask 4 (row SU-D/SU-E).
5. Confirmed → historical. Operational = the recovery target exactly as `change()` computes it. By INV-RC and CAP-CARRY (part C) this is at or below the previous numeric operational, so no same-path increase occurs (R3 §3). From `Error` (operational absent) it is at or below the last numeric operational before `Error`.
6. Hint quantities (`os_hint`, `sb_grid`/`sb_raw`/`sb_expiry`, `l_hint_cap`) are kept (§11.4). `rr_upper` follows §9.7.
7. The status and cancellation reason is the update's reason: I mask 1 → 23; R mask 3 → 23 once; R mask 2 → 24; mask 4 → 1 `config` (§13.4). If `apply_policy` (run at the end of `change()`) then selects a policy outcome (unsupportable, unqualified transport, configured L), that outcome's state and reason win, as in the base (part C, CT-7b′). A cancellation record keeps the update's reason.

**B. State-dependent consequences** (selected adapter before the update × resulting configuration):

| Row | Before | Update | Resulting tier / state | Pending, early slot and claim | Secondary readiness | Demand and scheduling |
| --- | --- | --- | --- | --- | --- | --- |
| SU-A | E selected (`Capability`, `Base`, `Recovery`, `Floor`, `Search`, `Complete`); secondary none or configured but not selected | enable or change (mask 1, 2 or 3) | tier E, `Capability` (`change()`, subject to `apply_policy`) | E request retired; kind 6 only for host-owned unsent output; early slot cleared; claim per §6.1/§6.2 | **not eligible**. The secondary is selected only after E's terminal failure (§9.4). | `change()` demand rule; CAP_REQ at the next pacing slot, FCFS, initiation budget |
| SU-B | `Error` or `LocalFallback` (E or a secondary failed earlier; R3 outage retry pending); secondary none or configured | enable, change or disable | tier E, `Capability` (`change()`, subject to `apply_policy`; operational per part C) | nothing pending | not eligible | `change()` demand rule; the first CAP_REQ waits until `max(retry, now)` (`start_demand`, `controller.rs:719-746`) |
| SU-C | I or R selected (`Readiness`, `Base`, `Recovery`, `Floor`, `Search`, `Complete`) | change, secondary still enabled (mask 1, 2 or 3) | tier E, `Capability` (`change()`, subject to `apply_policy`; operational per part C) | secondary request retired; kind 6 only for host-owned unsent output; early slot cleared; old epoch retained for claiming only (§6.2) | **not immediately.** The resulting secondary is reselected only after E's next terminal failure (§9.4), with a **new** secondary demand and readiness at `U_ready` for the resulting target and credential. | E runs under `change()`'s demand rule (an active demand keeps its absolute deadline). After reselection: §9.4/§9.5 demand, pacing max(1 s, SRTT), FCFS priority rules, initiation budget, SZ-ACCEPT recheck. |
| SU-D | I or R selected | disable (mask 4) | tier E, `Capability` (`change()`, subject to `apply_policy`; operational per part C). With no secondary left, E's terminal failure leads to R3 `fallback()` (configured/local L, or `Error`), never to a secondary. | secondary request retired (reason 1); kind 6 only for host-owned unsent output. `Ready`, early slot, claim filter, retained previous-epoch discriminator and fragment sink are **removed at once**; later replies are ordinary traffic, as for a forgotten epoch (§6.2). | never | `change()` demand rule |
| SU-E | E selected; secondary configured but not selected | disable (mask 4) | tier E, `Capability` (`change()`, subject to `apply_policy`; operational per part C) | E request retired (reason 1); kind 6 only for host-owned unsent output; secondary state removed as in SU-D | never | `change()` demand rule |
| SU-F | any | rejected update | unchanged | unchanged | unchanged | unchanged; clock not advanced |
| SU-G | policy disabled (Rust only; inert, §9.4a) | valid update | stays `Disabled` (`change()` runs, then `apply_policy` keeps `Disabled`) | nothing pending | never | no demand, deadline or work |

Required policy has no row: an enabling update is refused (-10 / EINVAL / `InvalidConfig`), and mask 4 with nothing configured is -3.

Cost, stated plainly: an update on a healthy E path restarts E capability, exactly as a cec3ec3 `update_v1` does today. Operational falls to the recovery target until E reconfirms; it is never raised (part C).

**C. Cap transfer through the restart (S1-D8, D7-R1) [PROPOSED CAP-CARRY].**

*Problem (coordinator D7-R1, a paper contract-composition finding, not executed code).* L1 lowered L operational to 1096 but left `recovery_cap` at 1200. `change()` computes `recovery_cap = min(recovery_cap, initial, hard)` (`controller.rs:548`) and assigns `operational = recovery_cap` (`:569`). It writes `retained_bound = operational` (`:525`) but does not read it for that assignment. So S1-D7 permitted 1096 → 1200 without evidence.

*Quantity that carries the cap.* The previous numeric cap is carried in **`recovery_cap`**, the base's own recovery target. No new field is added, and `retained_bound` keeps its base role (status provenance `RETAINED_RECOVERY`, `:1439-1441`).

*Invariant INV-RC.* Whenever `operational` is numeric, `recovery_cap ≤ operational`.

At cec3ec3 every write of a numeric `operational` either assigns `recovery_cap` the same value or applies the same minimum to both (paper induction over every write site):

| Base write site | `operational` | `recovery_cap` | INV-RC after |
| --- | --- | --- | --- |
| `new` (`:193-194`) | provisional | provisional | equal |
| `recompute_max` (`:509`) | — | `min(·, hard)` | can only shrink `recovery_cap` |
| `local_bound`, `Error`/`LocalFallback` (`:420-431`) | `min(op, hard)` | `min(·, hard)` via `recompute_max` | preserved |
| `local_bound`, other states (`:432-441`) | `recover` | `recover` | equal |
| `change` (`:548-569`) | `= recovery_cap` | `min(recovery_cap, initial, hard[, historical])` | equal |
| `session_changed` (`:594`, then `recover`) | `= recovery_cap` | unchanged / `recover` | equal |
| `select_fallback` (`:670-671`) | `= available` | `= available` | equal |
| `recover` (`:754-765`) | `= recovery_cap` | `min(recovery_cap, old op, initial, hard, historical)` | equal |
| failed base (`:923-924`) | floor | floor | equal |
| capability evidence (`:1069-1071`) | `min(op, hard)` | `min(·, hard)` via `recompute_max` | preserved |
| matched ACK (`:1090-1091`) | `= observed` | `= observed` | equal |
| `apply_policy`, `fail`, `fallback`, `select_fallback` else-branch (`:232, 239, 645, 675, 691`) | None | unchanged | not applicable (absent) |

S1-D7 left O7-2 open; this table closes it for the base. Hence for any numeric operational `op` before a same-path change, `change()` gives `op' = min(recovery_cap, initial, hard', historical) ≤ recovery_cap ≤ op`. (`hard'` is recomputed without `peer_max`, but `recovery_cap` is already at or below the old hard limit.)

*Task 7 obligation (the only extension).* Every Task 7 assignment that lowers a numeric `operational` outside `recover`, `select_fallback`, the failed-base transition or a matched receipt must apply the same minimum to `recovery_cap`, in the same step. Concretely:
1. **L1 (D-H3(a))**, in this order:
   1. `l_hint_cap = min(l_hint_cap, max(grid_floor(hint_u), floor))`;
   2. `operational = min(operational, l_hint_cap)`;
   3. **`recovery_cap = min(recovery_cap, operational)`**;
   4. provenance `OS_HINT` on the L value; `sb`, retry deadline and `retained_bound` unchanged.
2. **L entry while `l_hint_cap` exists.** Derive the eligible bound from `config.fallback.or(local_bound)`. If absent, leave fallback unavailable, regardless of the L cap. Otherwise compute `available = min(recovery_cap, bound, hard)` and apply `min(available, l_hint_cap)` before the floor/mandatory checks. On admission assign both `recovery_cap` and `operational` to the capped value.
3. **Secondary matched receipts** (§9.7) assign `confirmed`, `operational` and `recovery_cap` together, exactly as a matched ACK does (`:1088-1091`).
4. **D-H1, only if the owner chooses it:** its `operational = min(operational, hint_clamp)` also sets `recovery_cap = min(recovery_cap, operational)`.
5. **§9.4 secondary selection** ("operational kept or lowered"): any lowering applies the same minimum to `recovery_cap`.

No other recommended Task 7 transition assigns a numeric operational: S1 uses `recover`, B1 uses the failed-base transition, and every other row only tightens `sb` or observes.

*`change()` itself is unmodified.* §9.4b still applies it as the base does. The new state handling lives in the two places that lower L operational (items 1 and 2), so the state handed to `change()` already satisfies INV-RC.

*Validation addition.* A Rust `SecondaryChanged.config` must equal the controller's current `Config` in every non-secondary field, else `InvalidConfig` and nothing changes (SU-F). The current config already holds any local-bound reduction in `local_max` (`local_bound`, `:420`), so `hard'` keeps the current hard limits. Device and C build the config internally from current state, so they satisfy this by construction.

*What is not carried.*
- `l_hint_cap` is never applied to E. E probes, E matched evidence and secondary receipts may exceed it. A matched receipt resets `recovery_cap` to its observed size (base `:1091`), which is positive evidence, not a raise from a report.
- `l_hint_cap` keeps D-H3(a)'s lifetime: released only by a physical path change or detach plus fresh opt-in. It reapplies only at L entry (item 2).
- Hint observations, `sb_grid`/`sb_raw`/`sb_expiry` and `l_hint_cap` stay separate from `recovery_cap`. No report creates `confirmed` or counts as positive evidence.
- `change()` clears the base `hinted` (local-bound observation, `:532`) as it does for `update_v1`. That can make a later L fallback unavailable until the next `LocalBound` event, but it can never raise a cap. See report O8-1.

*Absent operational (`Error`).* None is not zero. With operational absent, `change()` assigns `operational = Some(recovery_cap')`. That is the base's explicit-restart behavior (O7-1, retained). `recovery_cap` was not raised on the way into `Error`: no write in the table raises it while operational is absent. So the restart resumes at or below the last numeric operational held before `Error`, and the first CAP_REQ still waits for `max(retry, now)`.

*Below the floor or the mandatory bound.*
- `l_hint_cap ≥ floor` by construction. With a qualified preferred IPv4 profile, hard 1472, op/rc 1200, mandatory/bootstrap 600 and retry 216000, a Matched ordinary 1200 report at 200000 (MTU 576, raw 548, grid 544) gives L1 cap and retained `recovery_cap` 548 before the too-small outcome. Status is `Error` / None, `operational` absent, retry 216000 and outage unchanged. The L admission failure uses `select_fallback`'s too-small outcome without the terminal discovery outage step.
- A tighter hard limit below the floor makes `unsupportable()` true. `change()` runs and then `apply_policy` returns `Error` (`BootstrapProfileTooLarge`, `:236-239`). Nothing is raised to the floor, and the carried value stays in `recovery_cap`.

**Numeric continuation HE-L → SU-B** (paper trace; IPv4, preferred, qualified; `initial` 1200, `floor` 548, `configured_max` = hard 1472, `fallback_u` 1300, `mandatory_control` 160, S4 0, D-H3(a)). Fields not listed are unchanged. `l_hint_cap` is shown as `lc`.

| # | Before | Event | After (state / tier; op; `recovery_cap`; `retained_bound`; `historical`; hard; `lc`) | Result |
| --- | --- | --- | --- | --- |
| CT-0 | E capability cycle failed terminally before any delivery evidence (no secondary) | R3 `fallback(CapabilityUnconfirmed)` → `select_fallback`: available = min(1200, 1300, 1472) = 1200 | `LocalFallback` / L; 1200; 1200; None; None; 1472; — ; retry 216000 | HE-L "Before" |
| CT-1 | CT-0 at 200000 | HE-L: Matched, MTU 1128 → `hint_u` 1100 (row L1) | `LocalFallback` / L; **1096**; **1096** (item 1.3); None; None; 1472; **1096** | S1-D7 left `recovery_cap` at 1200 |
| CT-2 (case 1) | CT-1 at 201000 | enable I (mask 1 / `SecondaryChanged`), row SU-B | `Capability` / E; `recovery_cap` = min(1096, 1200, 1472) = **1096**; op **1096**; `retained_bound` 1096; None; 1472; 1096 (inert while E). Reason 23; `sg`+1, `eg`+1. First CAP_REQ ≥ max(216000, now) = 216000. No readiness. | **1096 ≤ 1096: no increase.** The S1-D7 arithmetic gave 1200. |
| CT-3 (case 2) | CT-2 at 202000, no evidence | change I target (mask 1), row SU-A (E selected after CT-2) | `Capability` / E; min(1096, 1200, 1472) = **1096**; op 1096; `retained_bound` 1096; None; 1472; 1096 | no increase; the carried value survives a second update |
| CT-3b (carry control) | CT-3; fully Send all three paced E CAP_REQs from 216000 and take their ordinary timeouts, ending at 264000 | Select configured I at E terminal failure. Start I readiness demand per §9.4, fully Send three paced readiness probes at 264000, 280000 and 296000 with T=16000, no eligible replies; terminal I failure at 312000 selects L | hard 1472; available before L cap = min(1096, 1300, 1472) = 1096; both op and `recovery_cap` 1096, cap 1096 | carry across two updates and E→I→L |
| CT-3c (fresh delivery) | CT-2, enter E with op/rc 1096 and `lc` 1096; retry 216000 | Drive the current-binding capability, Base, handoff and candidate sequence below | E Search immediately after the ACK: `confirmed = operational = recovery_cap = 1200`, historical 1200, `retained_bound` absent, hard 1200, `lc` 1096 | fresh scheduled evidence can exceed the retained L-only cap |
| CT-3d (strict L entry) | CT-3c; mask 4 at 218100 on the same path, fresh epoch, no secondary left | Restart E with op/rc 1200, `peer_max` reset, hard **1472**, `lc` 1096. Fully Send paced CAP_REQs at 219000, 235000 and 251000 with no reply (terminal at 267000). Fallback 1300 exists; `available` before cap = **1200** | L admission sets **op=rc=1096**, hard 1472 and `lc` 1096. With only the L-entry minimum omitted, the same trace admits **op=rc=1200**. | isolate the entry minimum |
| CT-3e (no eligible bound) | Same evidence and disable sequence as CT-3c/d, but start CT-0 with no configured fallback and an accepted `LocalBound` 1472 as the original L source. CT-2 clears that observation and retains local_max. At this re-entry there is no new local bound | No `available` value; L is ineligible | `Error`, op absent, existing rc retained | the L cap alone cannot be the bound source |
| CT-4 (case 3) | secondary I configured; E failed → I selected; readiness timed out (TR-2) → `select_fallback` min(1200, 1300, 1472) = 1200 → L 1200; then the CT-1 report | L1, then disable (mask 4), row SU-B | after L1: L; 1096; 1096; `lc` 1096. After mask 4: `Capability` / E; min(1096, 1200, 1472) = **1096**; op 1096; `retained_bound` 1096; secondary, claim filter, retained epoch and fragment sink removed. Reason 1. | no increase; no readiness or secondary work exists |
| CT-5 (case 4, base control) | E `Complete`, C 1400: `recovery_cap` 1400, `historical` 1400, `retained_bound` None, no `lc` | enable R (mask 3), row SU-A | `Capability` / E; min(1400, 1200, 1472) = 1200, then historical 1400 → **1200**; op 1200; `retained_bound` 1400 | **equal to cec3ec3 `ProfileChanged`** on the same state (reason and generation sources aside); 1200 ≤ 1400 |
| CT-5b (base control) | L 1200 from CT-0, no hint | change (mask 1), row SU-B | `Capability` / E; 1200; 1200; `retained_bound` 1200 | equal to base |
| CT-6a (case 5, no bound: SU-7) | TR-2 with no `fallback_u`: `Error`, op absent, `recovery_cap` 1200, `historical` None, retry 164030 | change (mask 1), row SU-B | `Capability` / E; op **1200** = the last numeric operational before `Error`; first CAP_REQ ≥ 164030 | absent → provisional, as base (O7-1) |
| CT-6b (case 5, retained numeric bound) | no `fallback_u`. E `Search` C 1400 → S1 (`hint_u` 1272 < C) → `recover`: `recovery_cap` = min(1400, 1400, 1200) = 1200 → three base timeouts → failed base: `recovery_cap` = op = 548 → three floor timeouts → `fallback` → `select_fallback`, no bound → `Error`, op absent; `recovery_cap` **548**, historical 1400, retry R | change (mask 1), row SU-B | `Capability` / E; min(548, 1200, 1472, historical 1400) = **548**; op 548; first CAP_REQ ≥ R | resumes at the carried 548, **not** 1200. An L1-carried value would be carried the same way, because it lives in `recovery_cap`. |
| CT-7a (case 6, tighter hard) | CT-1 | `LocalBound` 1000 → `local_bound`: `local_max` 1000; hard 1000; `recovery_cap` min(1096, 1000) = 1000; L op min(1096, 1000) = 1000 | `LocalFallback` / L; 1000; 1000; None; None; **1000**; 1096 | base `local_bound` path |
| CT-7a′ | CT-7a | change (mask 1), row SU-B; `config.local_max` 1000 (validation addition) | `Capability` / E; min(1000, 1200, 1000) = **1000**; op 1000; `retained_bound` 1000 | no increase; hard limit kept |
| CT-7b (case 6, below floor) | CT-1 | `LocalBound` 500: hard 500; `recovery_cap` 500; L op 500; `unsupportable()` (500 < 548, bootstrap 548 > 500) → `Error`, op absent, `BootstrapProfileTooLarge` | `Error` / None; absent; 500; None; None; 500; 1096 | unavailable |
| CT-7b′ | CT-7b | change (mask 1), row SU-B | `change()` gives op Some(500); `apply_policy` → unsupportable → `Error`, op **absent**, reason `BootstrapProfileTooLarge`; `recovery_cap` 500 kept, tier E as in literal `change()` | **not raised to the floor**; stays unavailable |

**CT-3c/d scheduler prerequisites.** For CT-3b keep the same usable session, FCFS lane and initiation budget through the E and I cycles. The qualified I4 configuration admits readiness U=96 and its demand remains live through all three attempts. For CT-3c/d use the live qualified preferred IPv4 path and a usable session throughout, CAP_REQ 160, RTT 40 ms on the successful exchanges, and T=16000 throughout (no larger prior SRTT). Keep the FCFS lane and budgets available, avoid session/path changes, old candidate/upper/raise/suspension, other hints and LocalBound. The new E demand anchored at 216000 is live through 360000. At 216000 fully Send the current E CAP_REQ, then accept its verified current-binding capability reply at 216040 with `receive_max=1200` and a nonzero receiver nonce. This makes hard 1200 without changing op/rc 1096. At 217000 fully Send the scheduled Base 1096, and accept its verified exact ACK at 217040 (deadline 233000). It starts handoff through 233040 and a fresh lease (with jitter 1200, due 248240 and expiry 296240). Accept ordinary traffic in handoff at 217100, clearing the handoff and supplying live activity through the next paced slot. At 218000 the live lease is before confirmation due and Search sees gap 104 with no upper: it schedules 1200. Record the current path/profile/session/evidence-generation binding and candidate handle, request epoch nonce/sequence, receiver nonce and target 1200. Serialize and report full Sent at 218000 (network deadline 234000), then match a verified ACK in the same binding and identity at 218040. This yields the CT-3c values. Mask 4 uses a fresh evidence binding on the same physical path and preserves the L cap. A fresh bounded E demand and usable session permit all three specified CAP_REQ attempts before demand expiry (362100). Keep the continuation free of new cap inputs and positive evidence. Status may still be Search at 218040 because pacing delays the next choose step; the test samples before the disable.
The status reason is the update's reason (bookkeeping item 7) unless `apply_policy` then selects a policy outcome (unsupportable, unqualified transport, configured L). That outcome's reason wins, as in the base: CT-7b′ reports `BootstrapProfileTooLarge`. A pending cancellation record still carries the update's reason.

*Base-equivalence domain.* `secondary_update_matches_cec3ec3_change_for_e_fields` compares the E fields after `SecondaryChanged` with those a cec3ec3 `ProfileChanged` (same `config`) produces from the same controller state. The E fields are state, tier, operational, `recovery_cap`, `retained_bound`, confirmed, historical, hard limit, demand, failed-cycle, capability, receiver nonce and the evidence generation.
- **Domain:** start states the accepted base can reach. No Task 7 bound has lowered operational: `lc` absent, no D-H1 clamp, and no secondary receipt (CT-5, CT-5b, CT-6a, CT-6b no-hint control, CT-7a-NH′, CT-7b-NH′, and SU-1/SU-5/SU-7 when no `lc` exists).
- **Excluded fields:** status reason, `binding.profile` (`ProfileChanged` advances it; `SecondaryChanged` does not), secondary fields and generations, `l_hint_cap`.
- **Bound-bearing states** use literal CT-1..CT-4 including CT-3b and CT-3c→CT-3d, and CT-7a′/7b′ after CT-1. Keep CT-6b's bound-retention check as well. For base equivalence use CT-7a-NH′/CT-7b-NH′, starting at CT-0 before the hint: apply the identical `LocalBound` 1000/500 and then apply the update. Compare independent literal base `ProfileChanged` traces at the same input time and corresponding nonce/binding. CT-6b's no-hint control uses a base recovery from C=1400 before the two ordinary exhausted cycles.
- `secondary_update_never_raises_operational` stays separate and unweakened. For every SU row with a numeric operational before, operational after ≤ operational before. From `Error`, operational after is absent or ≤ the last numeric operational before `Error`.

**Paper acceptance cases** (§9.8 parameters: IPv4 outer, S4 0, base 1200, floor 548, hard 1472, T 16000, preferred, no `fallback_u`, no local bound; generations before each case: secondary `sg`, evidence `eg`). These are written expectations, not controller execution.

| # | Row | Before | Update | After: tier / state; pending and cancellation | Readiness | Generations and reason | Cap |
| --- | --- | --- | --- | --- | --- | --- | --- |
| SU-1 | SU-A (case 1) | t 50000; E `Search`, C 1400; candidate 1472 h4 accepted 49500 (net 65500); no secondary | enable I (Rust `SecondaryChanged` / C mask 1), target valid, SZ-ACCEPT passes | E / `Capability`; fully Sent h4 retired, no kind 6; duplicate Sent → -7; a timely old-binding ACK cannot confirm; I stored, `secondary` status None (configured, not selected) | not eligible; next initiated request is a CAP_REQ at the next pacing slot | `sg`+1, `eg`+1 once; reason 23 | C absent (historical 1400); op = recovery target ≤ 1400 |
| SU-2 | SU-A (case 2) | t 60000; E `Complete`, C 1400, nothing pending; R configured (key_id 7), not selected | R credential-only (mask 2, key_id 8). Variant: mask 3 with a new target | E / `Capability`; no cancellation record (nothing pending); key 7 dropped (wiped under D-ZERO-a) | not eligible | `sg`+1, `eg`+1; reason 24 (variant: 23 once) | as SU-1 |
| SU-3 | SU-C (case 3) | E failed terminally at 100000 → I selected (TR-1); Base h2 (1200) accepted 101015, net 117015, pending | at 101030, I target change (mask 1) | E / `Capability`; fully Sent h2 retired with reason 23 and no kind 6. Duplicate `Sent` for h2 → -7; an otherwise eligible delayed old-binding reply gives no evidence. Early slot cleared. New identifier and `K_fill`; the old identifier is claimed only until min(117015, 101030 + 16000) = 117015. | not immediately: CAP_REQs first under the retained demand (deadline 244000). After E's terminal failure, §9.4 reselects I with a new demand, and readiness at U 96 goes to the **new** target. | `sg`+1, `eg`+1 once; reason 23 | C absent; op = recovery target ≤ 1200 |
| SU-3R | SU-C | as SU-3 with R selected and its readiness/probe pending | mask 3 with a valid credential bound to the new target | as SU-3: **one** transition; fully Sent request retired with no kind 6 | as SU-3, with readiness at U 208 under the new key_id | `sg`+1 and `eg`+1 **once each**; reason 23, not 24 | as SU-3 |
| SU-4 | SU-D (case 4) | I selected, `Search`, C 1200 (`SECONDARY_RECEIPT`); candidate 1472 h6 accepted 120000 (net 136000) | at 120500, disable (mask 4) | E / `Capability`; fully Sent h6 retired (reason 1), no kind 6. `Ready`, early slot, claim filter, retained epoch and fragment sink removed, so a later reply to h6 is ordinary traffic. On E's terminal failure: R3 `fallback()` → `Error` (no `fallback_u` or local bound), outage step; no secondary. | never | `sg`+1, `eg`+1; reason 1 `config` | C absent (historical 1200); op = recovery target ≤ 1200; L/Error never raises |
| SU-5 | SU-E (case 5) | E `Search`, C 1400; candidate 1472 h7 returned and held unsent; I configured, not selected | disable (mask 4) | E / `Capability`; h7 canceled (kind 6, reason 1); secondary removed | never; no secondary-readiness work can be created | `sg`+1, `eg`+1; reason 1 | as SU-1 |
| SU-6 | SU-F (case 6) | any of SU-1..SU-5 | (a) C: R subject, mask 1 without a credential → -3; (b) C: mask 4\|1 → -3; (c) Rust: `epoch_nonce` equal to the current nonce → `InvalidBinding`; (d) Rust: `now` below the last time → `TimeRegression`; (e) Rust: `config` differs from the current config in a non-secondary field → `InvalidConfig` (part C) | unchanged: state, tier, pending handle, early slot, epoch, `Ready`, claim state, generations and the controller clock. A following call at the previous `now` is valid. | unchanged | unchanged | unchanged |
| SU-7 | SU-B | after TR-2: secondary unreachable at 148030, no `fallback_u` → `Error`, retry 164030 | at 150000, I target change (mask 1) | E / `Capability`; nothing pending | not eligible until E fails terminally again | `sg`+1, `eg`+1; reason 23 | op = recovery target; the first CAP_REQ is not before 164030 |
| SU-8 | SU-G | Rust controller, policy disabled, I stored inert | valid `SecondaryChanged` | `Disabled`; no actions; `next_deadline` None | never | `sg`+1, `eg`+1 (no output) | none |

Future tests: §14.1 and plan §2 (7.0 pure controller), plan §7 `pmtu_ffi_secondary_v2_update_effects` (7.F).

### 9.5 Readiness

Readiness requests are at `U_ready` (§4.4), with three accepted attempts and T as R3. Silence → `secondary_unreachable` → R3 `fallback()` (outage retry step). A local refusal is not an attempt (§4.6).

### 9.6 Rekey with an active secondary

Source fact: at cec3ec3, `session_changed` after a failed cycle restarts E capability with a bounded demand and sets `tier = E` (`controller.rs:579-616`).

**Branch R (applies unless the owner approves D-SEL2; R3-literal, mirrors cec3ec3):**
1. `SessionChanged` while a secondary is active cancels the secondary's pending request (no failure charged) and the early slot.
2. The tier switches back to E, with `recover(SessionChanged)`: confirmed → historical, operational = recovery target, never raised.
3. E capability runs under the bounded demand rules of cec3ec3.
4. If E fails terminally again, the secondary is reselected per §9.4 with a **new** demand and **readiness repeated** (a tier switch invalidates Ready).

Cost: about 3·T of E silence plus readiness on every rekey (about every 120 s). Secondary search rarely completes.

**Branch S (only if D-SEL2 is approved):** `SessionChanged` while a secondary is active:
1. cancels pending work and the early slot (no failure charged; completed accepted-timeout counts for the current candidate/base/readiness survive, as R3 does for E);
2. evidence generation +1;
3. `recover(SessionChanged)`: confirmed → historical, operational = recovery target = min(base, retained, previous operational, hard), never raised;
4. keeps `secondary = Ready` (readiness is about the target, not the session) and the tier;
5. keeps any active demand with its original deadline (not refreshed) and the lease's evidence-expiry deadline;
6. next request: if not Ready, readiness; otherwise **Base at the recovery target**, scheduled in the FCFS priority lane like a due confirmation, so it cannot be postponed behind upward work;
7. E is retried only on explicit Activate, configuration change or a new path.

### 9.7 Search with request/response evidence

R3 profile values apply to base, floor, search, lease and confirmation. A matched probe reply sets `confirmed`, the lease and SRTT with `SECONDARY_RECEIPT` provenance. It assigns `confirmed`, `operational` and `recovery_cap` together, exactly as a matched ACK does (`controller.rs:1088-1091`; CAP-CARRY item 3). Three accepted failures of a candidate (after lower-size reconfirmation) set `rr_upper = min(rr_upper, X-1)` (`REQUEST_RESPONSE` provenance). This steers the search like `upper`, never sets `upper`/`FAILED_CANDIDATE`, and is cleared at the raise deadline or a path change. There is no timing promise beyond the safety bounds (evidence expiry at the original evidence-issued due+3T, no same-path increase).

### 9.8 Paper traces (IPv4 outer, S4=0, base 1200, floor 548, hard 1472, T=16000, RTT 40 ms, jitter 1200)

E terminal failure at t=100000 → secondary I selected. Demand deadline 244000.

**TR-1: I readiness to base.**

| t | Event | State | Pending (kind/U/handle/local dl/net dl) | Confirmed | Operational | Other deadlines |
| --- | --- | --- | --- | --- | --- | --- |
| 100000 | select I | Readiness | Readiness/96/h1/116000/— | — | 1200 (provisional, retained) | demand 244000 |
| 100010 | Sent acc 100010 | Readiness | h1, net 116010 | — | 1200 | |
| 100050 | EchoReply(Readiness) arr 100050 | Base | none | — | 1200 | SRTT 40 |
| 101010 | pacing slot | Base | Probe/1200/h2/117010 | — | 1200 | |
| 101015 | Sent acc 101015 | Base | h2 net 117015 | — | 1200 | |
| 101060 | EchoReply(Probe 1200) | Search | none | 1200 | 1200 `SECONDARY_RECEIPT` | due 132260, expiry 180260, handoff 117060; demand ended |

**TR-1R: authenticated R readiness to Base.** In this IPv4-inner, IPv4-outer, S4=0 trace, start with a preferred/R subject, the designated target and its matching test credential, and terminal E failure at 100000. The request mapping is `U = L + 32 + S4`; readiness is `grid_up(20 + 8 + 144 + 32) = 208`. The responder verifies each complete request MAC and emits exactly one ACK per accepted identity. The subject must itself verify the request-bound ACK and match the live request (binding, handle, epoch, sequence, nonce, key ID, request tag, purpose, endpoints/port, U, L, Q and the echoed received length).

| Purpose | Request U / inner L / UDP length / payload Q / filler | ACK inner L / UDP length / payload | Full Sent / network deadline / ACK arrival |
| --- | --- | --- | --- |
| Readiness h1 | 208 / 176 / 156 / 148 / 36 | 172 / 152 / 144 | 100010 / 116010 / 100050 |
| Base h2 | 1200 / 1168 / 1148 / 1140 / 1028 | 172 / 152 / 144 | 101015 / 117015 / 101060 |

Request MAC coverage is Q−32 (116 or 1108 bytes, plus the §8.2 domain); ACK MAC coverage is the first 112 payload bytes plus its domain. Exact covered inner lengths apply even when the reverse carrier has padding. The readiness receipt produces Ready with confirmed absent; only the Base receipt confirms 1200, sets the same lease/handoff times as TR-1 and ends the demand. Operational stays 1200. The selected tier is R (numeric 2), the observed value is absent, and confirmed evidence has scope 2 for the tunnel-host assertion or 3 for the alternate path assertion. ABI request/reply flags are 512/1024 and reply dispositions are 2/1. The V2-07 oracle is in plan §7.

**TR-2: readiness timeout.** Accepted attempts at 100010, 116020 and 132030 have network deadlines 116010, 132020 and 148030. At 148030 the state becomes `secondary_unreachable`: L fallback with op = min(1200, fallback) if `fallback_u` is configured (e.g. 1100 → 1100), else unavailable. Retry 164030 (outage step 16 s). Confirmed is absent throughout.

**TR-3: reply before Sent.** h2 (1200) is serialized at 101010 and a verified reply arrives at 101012 → early slot.
- (a) Sent at 101020 with acc 101011: 101011 ≤ 101012 < 117011 → confirmed 1200.
- (b) Sent with acc 101013 > arrival: early evidence discarded. Pending is accepted until 117013. Only a later reply can confirm.
- (c) No Sent by 117010: local expiry at 117010 clears pending and early. A Sent at 117020 is stale. No attempt counted. Next request at the pacing slot.
- (d) Refused at 101020: canceled, early cleared, reason `confirmation_deferred`. No attempt.

**TR-4: wrong tier.** Tier I, pending Probe h2. A `VerifiedResponderReply` or a late E `VerifiedAck` (old evidence generation) → ignored, `evidence_wrong_tier` +1. Pending unchanged.

**TR-5: rekey during readiness at 100030** (h1 accepted).
- Branch S: h1 canceled (not counted), still Readiness, next readiness at ≥101010, demand 244000 unchanged, operational 1200, confirmed absent.
- Branch R: tier → E capability (recover; demand per cec3ec3 `session_changed`); the secondary comes back only after E fails again, with a new demand and readiness.

**TR-6: rekey during search** (confirmed 1200, lease expiry 180260, candidate 1472 accepted 110000 with 1 completed failure) at 110100.
- Branch S: candidate canceled (failure count 1 retained), confirmed → historical 1200, operational 1200, state Base, next Base 1200 at ≥111000 (priority lane), lease expiry still 180260. Ready kept. After base success, the candidate resumes with failure count 1.
- Branch R: E capability as cec3ec3.

**TR-7: rekey during maintained confirmation** (state Complete, confirmed 1400, due 140000, expiry 188000) at 139000.
- Branch S: recover → operational min(1200 base, 1400) = 1200, confirmed absent (historical 1400), Base 1200 next (priority lane), then search may return to 1400 only through matched evidence. Expiry 188000 carried (irrelevant once confirmed is absent).
- Branch R: as above, with E first.

## 10. OS hints — sources, grades and socket lifecycle (T7-D3, C-1)

### 10.1 Primary-source facts

- [DOC] `recv(2)` (man-pages 6.19, `MSG_ERRQUEUE`):
  - the original destination address of the datagram that caused the error is supplied in `msg_name`;
  - the payload of the original packet is passed as normal data;
  - the error arrives as an ancillary message (IPv4: `IP_RECVERR`) holding `sock_extended_err` with `ee_errno`, `ee_origin` (`SO_EE_ORIGIN_LOCAL 1`, `ICMP 2`, `ICMP6 3`), `ee_type`, `ee_code`, `ee_info`, `ee_data`;
  - `SO_EE_OFFENDER` gives the originating node;
  - for local errors no address is passed;
  - after an error is read, the pending socket error is regenerated from the next queued error and passed on the next socket operation;
  - `MSG_TRUNC`/`MSG_CTRUNC` report data/control truncation.
- [DOC] `IP_RECVERR(2const)`:
  - level `IPPROTO_IP`, type `IP_RECVERR`;
  - `ee_info` contains the discovered MTU for `EMSGSIZE`;
  - default disabled.
- [DOC] `ip(7)` BUGS: `msg_name` original destination did not work in some Linux 2.2 kernels.
- [DOC] `IP_MTU(2const)`: connected sockets only, no age.
- [DOC] `IP_MTU_DISCOVER(2const)`: PROBE sets DF and ignores the path MTU.
- [DOC] RFC 8899 §4.6.1: a PL MUST validate PTBs, MUST check the quoted packet's protocol information (addresses, protocol, ports), SHOULD use information not simple for an off-path attacker to determine, and an unvalidated PTB MUST NOT be further used. §6.1.6: an application receiving PTBs MUST perform ICMP validation (BCP 145).
- [SRC, not verified here] Linux delivers an ICMP error to a UDP socket by looking up the quoted UDP 4-tuple. For a reuse-port group the receiving member is not established. **[LAB Q-L8]**

Qualification items (exact kernel/platform; documentation does not replace them):

| ID | Item | Status |
| --- | --- | --- |
| Q-L1 | `msg_name` = original destination | [DOC] recv(2); exact-kernel confirmation [LAB] |
| Q-L2 | Normal data = UDP payload of the quoted packet (no IP/UDP header), and quote lengths from Linux routers (RFC 1812 576-byte router SHOULD; RFC 4443 1280-byte MUST-not-exceed) | Payload [DOC]; header exclusion and lengths [LAB] |
| Q-L3 | IPv6: level/type (`IPV6_RECVERR`), `ee_origin = ICMP6`, type 2, `ee_info` = PTB MTU | [LAB] (not stated in the pages read) |
| Q-L4 | Pending-error regeneration: whether `sendmsg` of the next datagram fails with it, and whether that datagram is transmitted | Regeneration [DOC]; send effect [LAB]; design D-H6 |
| Q-L5 | Local `EMSGSIZE` entry and its `ee_info` under PROBE | "no address" [DOC]; `ee_info` [LAB] |
| Q-L6 | `IP_RECVERR` changes no qualified property | [LAB] |
| Q-L7 | A PTB updating the route cache does not alter PROBE sends | [LAB] |
| Q-L8 | ICMP error delivery among reuse-port group members | [SRC concern]; shared sockets excluded from 7.L |

### 10.2 Socket lifecycle [PROPOSED H-LIFE]

7.L uses **qualified connected sockets only**. A connected socket belongs to one peer and its 4-tuple is unique. Shared qualified sockets never carry `IP_RECVERR` (Q-L8). The option is set **only at socket creation**, read back like the other qualification options, and never toggled.

| Scenario | Behavior |
| --- | --- |
| All peers hints-off | No socket has the option. Identical to Task 6. |
| First opt-in on an existing peer (`pmtu_os_hints=on`) | No socket is replaced and no path change is caused. The setting takes effect at the peer's next qualified connected-socket creation under the existing Device rules. Status `pmtu_os_hints=pending` until then. |
| New peer configured with hints on | Its connected socket is created with the option |
| Mixed peers | Each peer's connected socket is independent. Shared sockets are untouched. A peer without a connected socket has no hints (`unavailable_no_connected_socket`). |
| Disable (`pmtu_os_hints=off`) | Immediate: entries still drained (so the queue cannot fill) and counted `hints_disabled`, with no effect. The option stays on that socket until it is retired. Existing bounds keep their own release rules (§11.4); disabling never raises. |
| Socket replacement (endpoint, fwmark, retirement) | Existing path-change rules apply. The new socket gets the option iff hints are on at its creation. The old socket's queued entries are discarded on close. The ring entries of the old socket can no longer match. |

Alternative D-H5 (not recommended): forced replacement on opt-in as a same-path socket requalification carrying the cap. It needs a new event semantics.

**Pending-error interaction [PROPOSED D-H6]:** the receive handler drains at most 16 entries per readiness event before ordinary receive. If a `send` on a hints-on socket fails with an errno while the error queue is non-empty, the Device drains the queue. It reports that output as a terminal local `Refused` (`send_preempted_by_async_error`), not a loss and with no resend: R3 resends only after a definite WouldBlock. Alternative: one immediate same-bytes retry, which is an R3 exception (§17), not recommended.

### 10.3 Facts, sources and send-time correlation metadata

| Fact | Device source | FFI source | Trusted as |
| --- | --- | --- | --- |
| Delivering socket | semantic identity of the drained connected socket | `wgp_hint_v2.path_generation` (the host's token for the socket the report came from) | local kernel / host assertion |
| Original destination | `msg_name` (Q-L1) | `dst_family/port/address` from the host's own `msg_name` | kernel / host assertion |
| Current endpoint | the peer's endpoint | the endpoint the library learned from the last adopted `wgp_rx_v1` source. **Unknown before the first adoption.** | library |
| Type, code, MTU, origin | `sock_extended_err` | host-supplied record | kernel / host assertion |
| Quote | normal data (Q-L2), measured from the UDP payload start | host-supplied bytes ≤ 1280 (`WGP_QUOTE_UDP_PAYLOAD`) | kernel / host, then **matched by the library** |
| Datagram send generation and identity | **ring entry** recorded by the library at a full `Sent`: path, profile, session, socket identity, endpoint, U, window offset W, 32-byte correlation window, `sent_at` | same (ring entry keyed by the result's path token) | library |
| Receive time | drain time (local monotonic) | `received_at_ms` (≤ now) | local / host |

A report is **never** stamped with the current generation as proof of when its datagram was sent. Only a ring match supplies a datagram generation.

**Send-time correlation window (S1-D6, IR-1) [PROPOSED H-WINDOW].**

Source facts [SRC] at cec3ec3:
- A transport data datagram is `S4 prefix (W bytes) ‖ 16-byte transport header ‖ AEAD ciphertext and tag ‖ optional trailer`. `prepend_outbound_with_trailer` (`noise/amnezia.rs:2236-2330`) moves the message to offset `junk_size`, fills the prefix with `fill_outbound_junk`, masks only the header (`masked_len` = 16 for transport data, `:1947-1962`) and appends the trailer after the message.
- The prefix is uniformly random only without imitation. With QUIC, STUN, DNS or SIP shaping it is partly or wholly predictable (`fill_outbound_junk`, `:2582-2589`, and the measurements in the comment that follows it).
- Without header protection the 16 header bytes are predictable: a type tag, a receiver index that is visible on the wire, and an increasing counter.
- The ciphertext bytes are ChaCha20-Poly1305 output under the session key with a unique counter nonce. Without that key an off-path sender cannot predict them, on every profile.

Definition:
- **W** is the prefix length actually used when that datagram was framed. It is recorded at send time; for transport data it equals the resolved framing's `transport_junk_size()` at that moment. It is never taken from a later profile.
- **window** = `datagram[W .. W+32)`: the 16 header bytes as sent (masked when header protection is on), then the first 16 AEAD ciphertext bytes.
- Unpredictability rests only on bytes `[W+16, W+32)`, about 2^-128 per guess. The header bytes add session and counter identity but are not relied on for secrecy. Bytes before W, including every shaped prefix byte, are never compared.
- A quote **covers** entry e iff `quote_len ≥ W_e + 32`, with the quote measured from the UDP payload start.
- The rule is the same for plain WireGuard (W = 0), random prefixes, QUIC/STUN/DNS/SIP shaping, header protection on or off, and auto-resolved imitation.

Quote availability (minimum-header paper budgets; explanatory only, D6-N2):
- IPv4: RFC 1812 §4.3.2.3 says a router's ICMP error SHOULD contain as much of the original datagram as possible without exceeding 576 bytes. That is a router SHOULD, not a maximum or minimum for every received quote: other senders may quote less (historically only the IP header plus 8 bytes) or more.
  - Budget: a 576-byte error with minimum headers (20-byte ICMP IP header, 8-byte ICMP header, 20-byte quoted IP header without options, 8-byte UDP header) leaves 520 UDP-payload bytes, so W ≤ 488 is coverable **within that budget**.
  - IP options in either header reduce it.
- IPv6: RFC 4443 §2.4(c) says an ICMPv6 error MUST include as much of the invoking packet as possible without exceeding the minimum IPv6 MTU.
  - Budget: with minimum headers (40 + 8 + 40 + 8) a 1280-byte error leaves 1184 bytes, so W ≤ 1152 is coverable **within that budget**.
  - Extension headers in either packet reduce it, so this is not a guarantee of available bytes.
- Neither budget enters classification. Coverage is decided per report from the **measured** quote length and the entry's stored W (`quote_len ≥ W_e + 32`). Real quote lengths are lab items Q-L2 and U-12.
- The RFC 792 minimum (8 bytes after the IP header) leaves 0 payload bytes and never covers.
- A report that covers nothing is identity-limited (FlowOnly), never Matched.

**Sent-correlation ring:** 4 entries per peer (unchanged count).
- Entry fields: handle, slot class, U, W (u16), window (32 bytes), path/profile/session generations, socket identity, endpoint, `sent_at`, consumed bit.
- Correlation storage per entry: 34 bytes. This is the explicit delta from S1-D5's 64-byte prefix (-30 bytes per entry). The ring is internal and changes no ABI record.
- Only **transport data** datagrams are recorded, at a full `Sent`. Handshake, cookie, junk and imitation datagrams have no window and are never recorded.
- Slot 0 holds initiated requests (CAP_REQ, PROBE, R/I requests). Slots 1-3 hold the latest ordinary/response transport-data datagrams with U ≥ family floor + 8.
- Entries expire at elapsed age `T_start` from `sent_at` and are cleared at a path change. Capture the `T_start` ring window at send (16000 ms in the written traces). Keep it separate from the request timeout and the demand's captured timeout. Compare elapsed time after verifying `sent_at ≤ now`, so correlation needs no potentially overflowing absolute timestamp.
- Each entry can validate at most one report; it is then marked consumed.
- Same-path profile and session changes keep entries, each with its own send-time W (U-10, reconsidered: correct, because identity comes from the stored window and W, not from the current profile or session).
- **Retirement (S1-D4; unchanged):**
  - Slot 0 holds the most recently fully `Sent` initiated request.
  - A canceled or timed-out initiated request stays **stored** in slot 0 until the next initiated request is fully `Sent`, which overwrites the slot.
    - Until then it is a retained entry whose handle is **not** the current pending handle. A replacement request may already be pending: serialized, blocked by WouldBlock, but not yet `Sent`.
    - After the overwrite it is **retired**: it never moves into slots 1-3, and its youth relative to `T_start` does not restore it.
  - **Stored vs removed (S1-D5; unchanged):**
    - An entry is **removed** when it is overwritten (slot 0), evicted (slots 1-3), expired (`now − sent_at ≥ T_start` after checking order) or cleared by a path change. A removed entry leaves no record, consumption state included.
    - A **stored** entry keeps its window and its consumed bit until removal.
    - A unique covered equal entry that is already consumed gives `duplicate`.
    - A long quote that covers every stored entry and equals none gives `nonmatching_quote`, whatever any removed entry's past consumption.
  - Slots 1-3 never hold initiated requests. Each entry was sent within the operational cap that applied at its send time. A newer qualifying datagram evicts the oldest.

### 10.4 Classification [PROPOSED H-GRADE]

Common numeric and kind checks:
- `ee_errno = EMSGSIZE` with origin ICMP type 3 code 4 (IPv4), or origin ICMP6 type 2 code 0 (IPv6);
- MTU present, ≥ 68 (IPv4, RFC 1191 §3) or ≥ 1280 (IPv6);
- `hint_u = MTU - outer IP header - 8` ≥ 1.

| Grade | Requirements | Effect class |
| --- | --- | --- |
| **Matched** | Exactly one stored entry e is covered **and** has a window equal to `quote[W_e .. W_e+32)`. Also: e unconsumed, socket and endpoint equal, `sent_at ≤ received`, and `hint_u < U_e`. | Strong rows of §11.3. Consumes e. Produces `ValidatedHint { grade: Matched, hint_u, matched_u, matched_handle, entry generations, received_at }`. |
| **FlowOnly** (identity-limited) | Flow checks pass, but packet identity is not established: `short` (quote < 32 bytes), `insufficient` (no covered entry is equal, and at least one stored entry is not covered), or `ambiguous` (two or more covered entries are equal). | Bounded rows of §11.3 only. **Consumes no entry.** Produces `ValidatedHint { grade: FlowOnly, identity: Short \| Insufficient \| Ambiguous, hint_u, received_at }`. |
| Rejected (not a hint) | By reason: `inactive`, `hints_disabled`, `shared_socket`, `unqualified_family` (IPv6 until Q-L3, O-7), `other_errno`, `local_origin`, `no_mtu`, `mtu_invalid`, `impossible_age`, `too_old`, `nonmatching_quote` (a long quote that covers **every** stored entry and equals none: a definite mismatch, never downgraded), `duplicate` (the unique covered equal entry is already consumed), `stale_socket`, `wrong_flow`, `endpoint_unknown`, `not_smaller` | Counters only (row R0) |

**Evaluation order (S1-D6) [PROPOSED H-EVAL].** The first failing check gives the single reason.
1. Owner disabled, detached or stopped at the classifier boundary → `inactive`. An attached, otherwise eligible Error owner may proceed whether its optional retry is present or absent. Hints disabled → `hints_disabled`. Shared socket → `shared_socket`. Outer family not qualified for hints → `unqualified_family`.
2. Kind and numeric checks → `other_errno`, `local_origin`, `no_mtu`, `mtu_invalid`.
3. `received > now` → `impossible_age` (FFI: -3 at the API). Then `now - received > T_start` → `too_old`. (O-4: the future-time check now comes first.)
4. Apply the removals due at `now`: expiry, path change, overwrite.
5. Identity, for a quote of at least 32 bytes. Let E = {stored entries covered by the quote whose window equals `quote[W_e .. W_e+32)`}.
   - a. |E| ≥ 2 → identity `ambiguous` → step 6. No entry is chosen or consumed.
   - b. |E| = 1, entry e:
     - consumed → `duplicate`;
     - entry socket ≠ delivering socket → `stale_socket`;
     - entry endpoint ≠ original destination → `wrong_flow`;
     - `received < sent_at` → `impossible_age`;
     - `hint_u ≥ U_e` → `not_smaller`;
     - otherwise **Matched**, and e is marked consumed.
   - c. |E| = 0 and the quote covers every stored entry (including when nothing is stored) → `nonmatching_quote`.
   - d. |E| = 0 and some stored entry is not covered → identity `insufficient` → step 6.
   - A quote shorter than 32 bytes → identity `short` → step 6.
6. Identity-limited path:
   - socket not the current connected qualified socket → `stale_socket`;
   - destination ≠ endpoint → `wrong_flow`;
   - FFI endpoint unknown → `endpoint_unknown`;
   - operational present and `hint_u ≥` operational → `not_smaller`;
   - otherwise **FlowOnly** with its identity kind.

Rationale:
- RFC 8899 §4.6.1 requires the PL to check the quoted protocol information. It says validation SHOULD use information that is not simple for an off-path attacker to determine.
- Matched now rests only on AEAD ciphertext bytes, which are unpredictable on every accepted profile.
- FlowOnly meets only the tuple check, through kernel demux or host assertion, and so keeps its bounded effect.
- A shaped-prefix quote, however long, can reach Matched only if it also carries the exact ciphertext window of a stored datagram.

**Ownership (IR-3) [PROPOSED H-OWN].**
- The pure `pmtu::hints::HintState` owns:
  - the ring;
  - classification;
  - the diagnostic observation (`os_hint_u`, grade, identity kind, age);
  - the counters `hints_applied` (every validated report), `hints_ignored{reason}`, `identity_limited{short, insufficient, ambiguous}` and `below_min`.
- The `Controller` owns `search_bound`/`sb_raw`/expiry, `l_hint_cap` and `hint_contradicted`. It receives only `Event::Hint(ValidatedHint)`.
- A Rejected report never reaches the controller. It is represented as `HintOutcome::Rejected(HintRejection { reason })` returned by `HintState::ingest`.
- `HintState::ingest` and the classifier's restricted `ValidatedHint::new` exist in ordinary and test builds from 7.0. 7.0 has no runtime acquisition. A qualified Device report in 7.L and an admitted v2 host report in 7.F enter this same value-only path.
- On validation the classifier commits consumption, observation and applied accounting before dispatch. The controller reports deadline overflow as `Actions.error=TimeOverflow`, outside the classifier's rejection reasons. Do not undo classification on a controller error. Bound publication and the subsequent unavailable outcome follow §11.3.
- `wgp_status_v2` exports only the applied and ignored totals (O-8).

### 10.5 Written acceptance cases (paper)

HV-1..HV-13 use S4 = 0, so W = 0 and a 64-byte quote covers every entry.

HV-8 and HV-8b are inputs injected into the pure classifier (`HintState::ingest`), reachable only in 7.0 unit tests. On a real Device a shared qualified socket never carries `IP_RECVERR` (H-LIFE, §10.2), so no shared-socket report can be drained. H-LIFE, runtime qualification and the all-hints-off behavior are unchanged.

| # | Report | Grade |
| --- | --- | --- |
| HV-1 | Sent 1400 at t=200000 on socket S1; ICMP 3/4 MTU 1300; quote = 64 bytes of that datagram; drained 200050 | Matched, hint_u 1272 |
| HV-2 | Same, quote 0 bytes (RFC 792 minimum) | FlowOnly `short`, 1272 |
| HV-3 | Same, quote 64 bytes covering every stored entry, equal to none | Rejected `nonmatching_quote` |
| HV-4 | Datagram sent before a path change; report drained after it | Long quote: ring cleared, so nothing is stored → `nonmatching_quote`. Short quote on the same socket (fwmark change): FlowOnly with bounded effect. Short quote on a retired socket: `stale_socket`. |
| HV-5 | Reused endpoint, new socket S2; quote of a datagram sent on S1 | The socket replacement cleared the ring → `nonmatching_quote`. A short quote on S2 → FlowOnly (it may concern S1's datagram; the effect is bounded). |
| HV-6 | `msg_name` port ≠ endpoint port | `wrong_flow` |
| HV-7 | FFI `received_at` < entry `sent_at`; or `received_at` > now | `impossible_age`; the second case is -3 at the API |
| HV-8 | **Injected pure input** (D6-R2): active owner, hints logically enabled for the peer, delivering socket marked shared, outer family qualified; otherwise a well-formed ICMP 3/4 report | `shared_socket`: the first failing H-EVAL step-1 check. `hints_ignored{shared_socket}` +1; no observation; no controller event. |
| HV-8b | **Injected precedence input** (D6-R2): active owner, hints **disabled**, delivering socket marked shared; otherwise as HV-8 | `hints_disabled` (step 1 checks `hints_disabled` before `shared_socket`). `hints_ignored{hints_disabled}` +1 only; no observation; no controller event. |
| HV-9 | IPv6 PTB MTU 1200 | `unqualified_family` (step 1) while IPv6 hints are unqualified; `mtu_invalid` once Q-L3 qualifies IPv6 |
| HV-10 | MTU 1500 for a 1428-byte datagram (hint_u 1472 ≥ U 1400) | `not_smaller` |
| HV-11 | Origin LOCAL, `ee_info` 1500 | `local_origin` (never a hint; the H1 local bound comes from route facts) |
| HV-12 | The same matched report delivered twice while its entry is still stored | Second: `duplicate` |
| HV-13 | The same quote after its entry was removed (overwritten, evicted, expired or path-cleared), all remaining entries covered | `nonmatching_quote` (no history is kept) |
| HV-14 | **Shaped prefix** (IR-1): profile with predictable S4 = 64 bytes; stored entry E1 (W = 64); quote = the 64 prefix bytes only | Does not cover E1 (needs 96) → FlowOnly `insufficient`. No B1/F1/S1/L1 effect is reachable. |
| HV-15 | Same profile; quote = E1's first 96 bytes | Covers E1, window equal → Matched E1 |
| HV-16 | Two stored entries E1, E2 with **identical first 64 bytes** (shaped prefix) but different windows; quote = E2's first 96 bytes | Covers both; only E2 is equal → Matched **E2** (handle E2), never E1 |
| HV-17 | Same ring; quote = the predictable 64-byte prefix + 32 guessed bytes | Covers both; equals neither → `nonmatching_quote` (definite mismatch, not downgraded) |
| HV-18 | Two covered stored entries with equal windows (a synthetic fixture; AEAD output makes this practically unreachable) | `ambiguous` → FlowOnly; no entry consumed, no handle chosen |
| HV-19 | Quote of E1 truncated to W + 31 = 95 bytes | FlowOnly `insufficient` |
| HV-20 | **Profile change on the same path:** E_old sent with W = 64, E_new with W = 0 | Quote of E_old with length 80: covers E_new (not equal) but not E_old → FlowOnly `insufficient`. Quote of E_old with length 96: covers both; equal to E_old at its stored W = 64 → Matched E_old. |
| HV-21 | Valid IPv6 PTB (MTU 1300) while IPv6 hints are unqualified | `unqualified_family` |

The byte fixtures for HV-14..HV-20 are offline test-only data (`task7-vectors-output.json` `correlation_fixtures`). They use synthetic stand-ins for ciphertext and are not traffic.

## 11. Hint effects and provenance (T7-D4)

### 11.1 RFC 8899 reconciliation (read directly)

Sections read: [RFC 8899](https://www.rfc-editor.org/rfc/rfc8899.html) §4.6.1, §4.6.2, §5.2 and §3. Normative content (paraphrased; keywords as in the RFC):
- **§4.6.1:** a PL that uses PTB messages MUST validate them and MUST check the quoted protocol information (addresses, protocol, ports). Validation SHOULD use information not simple for an off-path attacker to determine. A PTB that fails validation MUST NOT be further used.
- **§4.6.2:** a validated PTB MAY be used but MUST NOT directly set the PLPMTU. By range of PL_PTB_SIZE:
  - `PL_PTB_SIZE < MIN_PLPMTU`: invalid; ought to be discarded (guidance, no BCP 14 keyword), PLPMTU not modified; it could be an input to a resilience mode (§5.3.3);
  - `MIN_PLPMTU < PL_PTB_SIZE < BASE_PLPMTU` (strict at both ends, as printed): a robust PL MAY enter an error state;
  - from BASE_PLPMTU up to (not including) PLPMTU: PLPMTU SHOULD be set to BASE_PLPMTU, and PL_PTB_SIZE can initialize a search;
  - between PLPMTU and PROBED_SIZE (exclusive): PLPMTU unchanged, and PL_PTB_SIZE can be the next search point;
  - PROBED_SIZE or more: discarded as inconsistent.
- **§5.2:**
  - BASE is left for ERROR when the probe count is exhausted or a received PTB message is validated. This transition names no PTB size range.
  - SEARCHING ends (SEARCH_COMPLETE) when a validated PTB reports PL_PTB_SIZE equal to PLPMTU.
  - ERROR is left when probes no longer detect the error.
  - Failure to validate MIN_PLPMTU leads to DISABLED after the probe count.
- **§3 item 6:** a PTB MUST NOT be used to increase the PLPMTU.

Mapping (proposed controller mapping, not RFC text):
- R3 base ↔ BASE_PLPMTU.
- R3 family floor ↔ MIN_PLPMTU, the smallest size the method attempts.
- R3 floor cycle ↔ ERROR at a conservative size.
- R3 unavailable ↔ DISABLED.
- `confirmed` ↔ PLPMTU.
- `operational` ↔ the offered MPS cap.

[PROPOSED H-POLICY] never assigns `confirmed` or `operational` from a report number for E/R/I. Its tools are:
- **below-minimum discard** (H-MIN, recommended): any validated report (Matched or FlowOnly) with `hint_u` < family floor → observation only (row M0);
- R3 `recover()` for `hint_u < C` (the "set to BASE_PLPMTU" analogue, row S1);
- a temporary **search bound** (the "initialize the search / next search point" analogue);
- **H-ACCEL-B** (base acceleration, recommended): a Matched report on the live pending Base request with floor ≤ `hint_u` < target enters R3's floor cycle only when its inherited successor is admissible. Otherwise B2 applies;
  - for floor < `hint_u` < base this is the §4.6.2 MAY;
  - **`hint_u` = floor is a project mapping, not RFC text** (D6-N1). `PL_PTB_SIZE = MIN_PLPMTU` lies in neither printed §4.6.2 interval. The draft treats it like the interior because §5.2's validated-PTB BASE→ERROR transition names no range, and a size equal to the R3 floor is the smallest size the method attempts, not an invalid below-MIN size. It needs owner approval with H-ACCEL-B (HE-25). Alternative: equality goes to B2 (TIGHTEN only);
- **H-ACCEL-F** (floor acceleration, **not** recommended): every applicable input is below MIN, where the RFC guidance is to discard. Terminal unavailability from one report is a separate **owner policy** beyond the cited guidance.

All strong effects require Matched under H-WINDOW (§10.3). A numeric resilience clamp (RFC §5.3.3) remains owner alternative D-H1 (§11.5).

### 11.2 Separate quantities

| Quantity | Meaning | Set by | Never set by |
| --- | --- | --- | --- |
| `local_bound` (H1) | Local interface hard bound | route facts / FFI Refused code 2 | OS reports |
| `configured fallback` (H0) | `pmtu_fallback_u` / `fallback_u` | configuration | anything else |
| `os_hint` (observation) | Last validated report: value, grade, identity kind, `received_at` and age `now − received_at` after the order check | `HintState` | — (diagnostic only) |
| `sb_grid` (`search_bound`) | Temporary upper bound for **upward candidates**, on the 8-byte grid (provenance `OS_HINT`); exported as `search_bound_u` | TIGHTEN (Matched only) | FlowOnly |
| `sb_raw` | The **effective raw threshold**: the smallest `hint_u` that set or tightened the current bound. Internal bookkeeping only, **no ABI field**. | TIGHTEN | FlowOnly |
| `sb_expiry` | Checked `now + 600000` at the last successful strict raw tightening or initial publication | TIGHTEN | — |
| `rr_upper` | Request/response failure bound (R/I) | §9.7 | reports |
| `retained cap` / recovery target | R3 `recovery_cap`/`retained_bound` | R3 recover | — |
| `l_hint_cap` | **Only under D-H3(a)**: L-tier cap from a Matched report with `hint_u` ≥ floor. Applies to L operational only, at L1 and at every L entry while it exists. Never applied to E. Whenever it lowers L operational, `recovery_cap` is lowered with it (CAP-CARRY, §9.4b part C). | Matched reports, tier L | FlowOnly, below-minimum reports |

Migration rule:
- `select_fallback` uses `config.fallback.or(local_bound)`. That is exactly today's semantics, because `hinted` at cec3ec3 is the LocalBound value.
- The configured/local bound supplies fallback eligibility. An available retained `l_hint_cap` further limits an eligible value before the admission checks (§9.4b part C). An OS observation and the search bound supply neither eligibility nor an L cap.
- v1 `hinted_u` keeps reporting `local_bound` only.
- OS observations appear only in v2/Device status lines.

### 11.3 Hint transition table (D2-R1, revised S1-D6) [PROPOSED H-TABLE]

Processing order for one report at time `now`:
1. After admission, commit `now` and process invalidations and deadlines (R3 order). A fresh time overflow during this entry or a latched owner stop at the FFI entry boundary finishes unavailable before classification, keeping any entry effects (§13.4). A prior controller arithmetic failure leaves the owner attached and eligible if it had no owner stop and still satisfies the hint gates. Error eligibility is independent of the optional retry. When the Device classifier receives an inactive owner fact, D1 applies.
2. `HintState::ingest` classifies the report (§10.4).
3. Rejected:
   - `hints_ignored{reason}` +1;
   - no observation;
   - `hint_v2` returns 1;
   - row R0.
4. Validated:
   - record the observation and consume the uniquely Matched ring entry once (§10.4);
   - `hints_applied` +1 (plus `identity_limited{kind}` +1 for FlowOnly);
   - pass `Event::Hint` to the controller. Finish with code-only `hint_v2` 0 on normal dispatch, including observation-only M0 and X1, or −11 for unavailable due to a new overflow below.
5. The controller selects exactly **one** row:
   - a. first: any validated report (Matched or FlowOnly) with `hint_u` < family floor → **M0**;
   - b. then by state and tier;
   - c. then by which entry matched (handle identity with the pending request);
   - d. then by the numbers and, for B1, the legal-floor successor predicate.
   `C` = confirmed (may be absent). `B` = R3 recovery target.

Helpers:
- **TIGHTEN(hint_u)** (IR-5): when `sb_raw` is absent or `hint_u < sb_raw`, compute `expiry = now.checked_add(600000)`, `raw = hint_u` and `grid = grid_floor(raw)` in temporaries. Publish raw/grid/expiry together with `OS_HINT` only after the time check succeeds. Expiry equal to `u64::MAX` is valid. A strictly smaller raw value in the same grid bucket refreshes expiry. For equal or larger raw values keep all three fields and do not evaluate the addition.
- **Checked row effects [PROPOSED H-TIME].** The row table describes the success path. Preflight TIGHTEN before any row-specific mutation, cancellation or recovery. For S2 completion compute the checked R3 raise deadline (checked `now + (600000 + jitter)` using R3's bounded jitter) against the prospective grid before publishing either the bound or the completion. Plan the row under the same owner serialization, including the R3 completion guards and prospective pending state after the row's permitted candidate retirement. Commit the selected jitter state only on successful preflight. Do not reset an already established raise deadline merely because another report arrives. If the unselected H-ACCEL-F alternative is chosen, its retry deadline must also fit before the row cancels or takes an outage step. On a failed preflight, skip the whole chosen row. Use the inherited scheduler after a successful row, with checked pacing and local-offer deadlines; any later scheduler failure retains the already committed row and enters the same unavailable state. Full Sent network deadlines, fresh demand, handoff and evidence lease arithmetic remain inherited checked operations; only their owning events may create them. S3 copies `now` into due and does not add time.
- **Admitted hint overflow.** Keep the entry clock and effects, the received-at observation, consumption of the uniquely Matched ring slot (until normal retirement) and exactly one applied increment (plus the applicable FlowOnly accounting). Do not increment ignored or record a classifier-rejection reason. A row preflight overflow preserves the entire post-entry bound (or its absence) and publishes no row effects. Apply R3 §3's unavailable outcome through `fail(TimeOverflow)`: Error, inactive/failed cycle; clear operational, confirmed, pending/early, demand, lease, readiness and idle; retain recovery cap, existing raise/retry and outage/failure accounting. Preserve the post-entry status reason on preflight failure, and the reason current at failure if an inherited scheduler operation fails afterward. Add no reason code and no fallback or new retry. The owner records the controller error and absorbs its cancellation (reason `no_return_evidence`), preserving notices already queued at entry. Cancel only the live initiated work through the ordinary controller cancellation ownership rules, release the matching queued initiation, retire any fully Sent pending identity without kind 6, and queue kind 6 only for a matching unsent Ready/Blocked handle. This event does not latch a codec/owner stop or cancel unrelated host-owned outputs. Emit no probe on failure. The v2 call returns **−11**, code-only. Device exposes the same unavailable status with no numeric operational cap. A later otherwise eligible receipt for the retired identity cannot apply.
- **CANCEL-LOCAL:** cancel the pending request with reason `os_hint`:
  - retire the pending evidence identity and clear its early slot. Queue kind 6 only for a matching host-owned Ready/Blocked output. Fully Sent output retirement has the positive receipt oracle in §13.4;
  - **not** a network attempt failure, timeout, candidate failure or contradiction;
  - `network_timeouts`, the attempt and failure counts, and the outage step are unchanged.
- **Search with a bound:** upward candidates satisfy `C < candidate ≤ sb_grid`. If no grid candidate exists (`sb_grid - C < 8`, including `sb_grid < C`), the search is complete.

Invariants for every row:
- A report never confers capability or readiness.
- A report never confirms or refreshes evidence.
- A report never creates or refreshes a demand or handoff.
- A report never counts as activity or starts a handshake.
- A report never sends a request while another is pending. A row that cancels leaves the next request to the ordinary scheduler (pacing, FCFS order, initiation budget).
- Lease evidence always has its original success time and expiry while retained. Under S3 a live lease may pull confirmation due forward to `now` once if due is strictly in the future and no confirmation is pending. Only an actual forward pull marks the lease. A pending upward candidate permits the pull. Its continued eligibility follows R3's deferred-confirmation and expiry checks, and its pending identity blocks a new initiation. A fresh eligible delivery can supply a new lease. Ordinary recovery and expiry retain their own R3 rules, and terminal overflow clears the lease.
- S2/H-COMPLETE alone applies ordinary search-completion bookkeeping to `RD`. S3 has no `RD` effect. The default successful rows do not set or move retry. The fail-closed terminal effect and the unselected H-ACCEL-F policy remain separate.

| Row | State / tier | Grade | Matched entry and numbers | Pending request | Effect after successful preflight | Next request permitted |
| --- | --- | --- | --- | --- | --- | --- |
| **R0** | any | Rejected | — | unchanged | counters only | unchanged |
| **D1** | inactive at classifier boundary: policy disabled (inert), latched stop, detached | any | — | — | Rejected `inactive` (row R0) when presented to classification, as in Device HE-18. At the C boundary an unavailable context or host-report feature is rejected before entry. A latched stop on an otherwise admissible context ends entry with −11, before classification. | none |
| **M0** | any eligible owner, including Error with either retry state and LocalFallback | Matched or FlowOnly | `hint_u` < family floor (below MIN) | kept | **Observation only** [PROPOSED H-MIN]: `below_min` +1; the Matched entry follows the common consumption rule. No TIGHTEN, cancellation, acceleration, recovery, confirmation pull or L-cap change. | unchanged (probes decide availability) |
| **X1** | attached, eligible `Error`, optional retry present or absent | Matched or FlowOnly (`hint_u` ≥ floor) | any | none | Observation only, return 0 after common classification bookkeeping. Keep reason, op/C absence, the entire post-entry bound or its absence, and the optional retry exactly as before this row. | none: no new evidence, cancellation, retry or request |
| **L1** | `LocalFallback` (tier L), owner choice D-H3(a) | Matched (`hint_u` ≥ floor) | any | none | In order: `l_hint_cap = min(l_hint_cap, max(grid_floor(hint_u), floor))`; L operational = min(op, `l_hint_cap`); **`recovery_cap = min(recovery_cap, operational)`** (S1-D8, CAP-CARRY, keeps INV-RC); provenance `OS_HINT`; `sb`, `retained_bound` and retry deadline unchanged. If the result is below `mandatory_control` (possible only when the mandatory datagram exceeds the floor): `select_fallback`'s too-small outcome, `Error` with operational absent, retry and outage unchanged, with the reduced `recovery_cap` retained. | **none**: L never probes |
| **L2** | `LocalFallback`, D-H3(b); or FlowOnly under either choice | Matched (b) / FlowOnly (`hint_u` ≥ floor) | any | none | observation only | none |
| **C1** | tier E `Capability` (CAP_REQ pending or between attempts) | Matched (`hint_u` ≥ floor) | any live entry (§10.3), including the CAP_REQ in slot 0 | kept | TIGHTEN; capability outcome, attempts, demand deadline and operational unchanged | none beyond R3's own capability schedule |
| **C2** | tier E `Capability` | FlowOnly | — | kept | observation only | unchanged |
| **Y1** | tier R/I `Readiness` | Matched (`hint_u` ≥ floor) | any live entry (§10.3), including the readiness request in slot 0 | kept | TIGHTEN; `secondary` stays Pending; attempts, demand and operational unchanged; **no Base is scheduled** | none beyond readiness's own schedule |
| **Y2** | tier R/I `Readiness` | FlowOnly | — | kept | observation only | unchanged |
| **B1** | `Base` or `Recovery` (base cycle; C absent), E/R/I | Matched | current live pending Base identity (handle and binding), **floor ≤ raw `hint_u` < U_m**, with **IPv4, `recovery_cap > floor`, and `floor ≥ mandatory_control`** | CANCEL-LOCAL | H-ACCEL-B reuses the legal R3 floor successor only (`controller.rs:915–926`): record failed Base size for lower-evidence history, clear the Base cycle and enter Floor recovery with op/rc = floor and zero failures for the new cycle. TIGHTEN once. No synthesized send/loss, counted attempt, contradiction, outage step, retry or demand change. | Floor at the next eligible pacing slot |
| **B2** | `Base` / `Recovery` (base cycle; C absent) | Matched (`hint_u` ≥ floor) | a different live entry, **or** the B1 identity and raw interval with the legal-floor predicate false (or acceleration unselected) | keep the live Base request and early slot | TIGHTEN once after the common observation/consumption. Preserve op/rc, Base counts, pending identity and original network deadline, outage/retry/demand and contradiction state. Ordinary actual timeouts retain R3 handling. | no Floor request from the report |
| **B3** | `Base` / `Recovery` | FlowOnly | — | kept | observation only (no confirmed, so nothing to pull) | unchanged |
| **F1** | Floor cycle (C absent) | Matched | handle equals the pending Floor request's handle (`hint_u` < U_m = floor) | — | **Unreachable under the recommendation:** every such input is below MIN, so M0 applies first. Only under owner alternative **H-ACCEL-F** (§11.5) does F1 replace M0 for this case: CANCEL-LOCAL, then R3 terminal unavailable via `fallback()` with an outage step (owner policy beyond the RFC guidance). | — |
| **F2** | Floor cycle | Matched (`hint_u` ≥ floor) | any other live entry: slots 1-3, or a previous initiated request still stored in slot 0 whose handle differs from the pending Floor handle | kept | TIGHTEN only | unchanged |
| **F3** | Floor cycle | FlowOnly | — | kept | observation only | unchanged |
| **S1** | `Search` / `Complete` (C present), E/R/I | Matched (`hint_u` ≥ floor) | any live entry with `hint_u < C` | CANCEL-LOCAL (candidate, confirmation or reconfirmation), if any | `recover(OsHint)`: C → historical; operational = B, never raised; state Base. TIGHTEN. Lease fields as R3 `recover` leaves them (no refresh). | Base at B, priority lane, next pacing slot |
| **S2** | `Search` / `Complete` | Matched | any live entry with `C ≤ hint_u < U_m` | CANCEL-LOCAL only if the pending request is an upward candidate with U > `sb_grid` (after TIGHTEN) | TIGHTEN. When `sb_grid - C < 8` and the R3 completion guards hold, apply H-COMPLETE with checked RD. C, lease and operational unchanged. | an upward candidate ≤ `sb_grid` at the next pacing slot, or none if complete |
| **S3** | `Search` / `Complete` | FlowOnly | floor ≤ `hint_u` < C | kept | With a live lease, `now < due`, unused pull and no pending confirmation: due = `now` and mark the pull used; success and expiry untouched. Otherwise observation only. | Confirmation at C requires no pending request of any purpose and ordinary live-lease, pacing, lane and initiation-budget gates. |
| **S4** | `Search` / `Complete` | FlowOnly | `hint_u ≥ C` | kept | observation only | unchanged |

**B1/F1 range partition (IR-6, with the coordinator's qualification):**

| Pending request | `hint_u` < floor (below MIN) | `hint_u` = floor | floor < `hint_u` < U_m | `hint_u` ≥ U_m |
| --- | --- | --- | --- | --- |
| Base (U_m = base 1200, IPv4) | **M0** (recommended H-MIN); H-MIN-b would require its separately approved below-floor mapping | **B1 if legal, B2 otherwise** (equality is the project mapping in §11.1) | **B1 if legal, B2 otherwise** (§4.6.2 MAY) | Rejected `not_smaller` |
| Floor (U_m = floor 548, IPv4) | **M0** (recommended); alternative H-ACCEL-F → F1 | Rejected `not_smaller` (`hint_u` = U_m) | — (empty range) | Rejected `not_smaller` |
| Base or Floor (IPv6; base = floor = 1232) | impossible (a valid IPv6 MTU gives `hint_u` ≥ 1232) | Rejected `not_smaller` | — | Rejected `not_smaller` |

Completeness:
- D1 applies at the classifier boundary for a disabled, detached or stopped owner. After classification and M0, X1 covers every eligible Error owner. The remaining states are LocalFallback, Capability, Readiness, Base/Recovery, Floor and Search/Complete. Retry presence adds no dispatch branch.
- The grade splits Rejected / Matched / FlowOnly. Any validated report below the floor goes to M0 before any state row; C2, Y2, B3, F3, L2 and S3/S4 therefore see FlowOnly values ≥ floor only.
- Within Matched (≥ floor), the rows split pending against other entry **by handle identity**.
- For S, the rows split `hint_u < C` against `hint_u ≥ C`.
- `hint_u ≥ U_m` is already Rejected.

**Contradiction rule (IR-5) [PROPOSED H-CONTRA]:**
- Matched delivery evidence at U **strictly greater than `sb_raw`** (a successful base, floor, candidate or confirmation, from any tier) clears `sb_grid`, `sb_raw` and `sb_expiry` together and adds 1 to `hint_contradicted`.
- Evidence at U ≤ `sb_raw` agrees with the report. It keeps the bound and does not count a contradiction; this includes equality, where §5.2 completes the search.
- Clearing the bound raises nothing by itself.

R/I note: rows S1-S3 never touch `rr_upper`. `rr_upper` changes only through §9.7.

### 11.4 Lifetimes and events

| Event | `os_hint` observation | `sb_grid` / `sb_raw` / `sb_expiry` | `l_hint_cap` (D-H3a) | Operational |
| --- | --- | --- | --- | --- |
| `now ≥ sb_expiry` | — | all three cleared together: permission to **probe** above again, not a raise | unchanged | unchanged; rises only through matched evidence |
| Matched evidence at U > `sb_raw` | — | all three cleared (`hint_contradicted` +1) | unchanged | per the evidence (R3) |
| Matched evidence at U ≤ `sb_raw` | — | kept (no contradiction) | unchanged | per the evidence (R3) |
| Observation age > 600 s (compare elapsed `now − received_at` after checking order) | cleared from status | — | — | — |
| Path change (new physical path) | cleared | cleared | cleared | R3 new provisional bound |
| Profile / session / tier / secondary change (same path) | kept | kept | kept (L-only; reapplied at the next L entry) | R3 same-path rule: never raised. The reduced value is carried in `recovery_cap` (§9.4b part C) |
| Explicit Activate | kept | kept | kept | R3 restart/recover: never raised |
| Hints turned off | cleared (diagnostic) | kept | kept | unchanged |
| Detach and fresh opt-in (`pmtu_policy=disabled`, then enable) | new owner: nothing carried | nothing carried | nothing carried | new owner under R3 rules (administrative, reported as configuration) |

### 11.5 Owner alternatives

- **D-H1 resilience clamp (not recommended initially):**
  - On a Matched report with floor ≤ `hint_u` < B, set `clamp_raw = hint_u` and `hint_clamp = max(grid_floor(hint_u), floor)` (provenance `OS_HINT`). Operational = min(operational, `hint_clamp`), and `recovery_cap = min(recovery_cap, operational)` in the same step (CAP-CARRY item 4).
  - Released only by matched evidence at U **strictly greater than `clamp_raw`** received after the clamp was set, or by a path change. Evidence at or below `clamp_raw` keeps it.
  - A later report with a smaller `hint_u` tightens both values, as TIGHTEN does.
  - RFC §4.6.2 already supplies base-plus-search, and the clamp is a numeric operational assignment, which §5.3.3 offers only as a "could".
- **D-H3, L tier:**
  - (a) recommended: a Matched report with `hint_u` ≥ floor sets `l_hint_cap = min(previous cap if present, max(grid_floor(hint_u), floor))`, and L operational = min(L operational, `l_hint_cap`), with `recovery_cap` lowered alongside (CAP-CARRY). While unreleased, it also bounds every later L entry (`select_fallback`, CAP-CARRY item 2); that clarifies the existing lifetime and is not a new policy. It never bounds E probes or E/secondary matched evidence. Released only by a physical path change or detach plus fresh opt-in; not by Activate, expiry, profile change or hints-off. L has no evidence path, so no contradiction rule applies.
  - (b) alternative: L treats reports as diagnostic only.
- **H-ACCEL-B (recommended; owner approval needed):** B1 as in §11.3, for the Matched live Base identity and floor ≤ `hint_u` < pending target, only if IPv4, `recovery_cap > floor`, and floor ≥ mandatory control. Otherwise the matching in-range report takes B2. The interior is the §4.6.2 MAY; equality at the floor is the project mapping of §11.1 (equality-to-B2 variant available). Alternative **H-ACCEL-B-alt**: send B1 inputs to B2 (TIGHTEN only) and let three probe timeouts decide.
- **H-ACCEL-F (not recommended; separate owner policy):** a Matched report on the pending Floor request (necessarily below MIN) gives CANCEL-LOCAL and R3 terminal unavailable via `fallback()` with an outage step. This goes beyond the RFC guidance, which discards such reports. Recommended instead: M0.
- **H-MIN (recommended):** validated reports (Matched or FlowOnly) below the family floor are observation only (M0) in every state. Alternative **H-MIN-b**: apply the state rows to them as S1-D5 did (S1 recovery, TIGHTEN, L1, an S3 confirmation pull), which acts on reports the RFC says ought to be discarded.
- **H-COMPLETE (recommended):** S2 completing a search runs R3's ordinary completion bookkeeping with checked `RD` under H-TIME. Alternative: stay in Search without candidates until the bound expires; this needs a new "search blocked" status.

### 11.6 Written traces (paper; each derived from exactly one §11.3 row)

Shared parameters (unless stated). The inherited raise anchor may precede the receipt that renewed the lease:
- IPv4 outer, base 1200, floor 548, hard 1472, S4 0 (so W = 0, and every 64-byte quote covers every entry), T 16000, SRTT 40 ms (pacing 1000 ms);
- preferred, no `fallback_u`, no local bound;
- confirmed C=1400 with lease due 220000 and expiry 268000; R3 raise deadline RD = 760000.

Conventions:
- "Applied" means `hints_applied` +1 plus the observation, present in every validated row.
- `timeouts` (`network_timeouts`) are unchanged in every trace.
- "Data" = application traffic permitted at the operational cap.
- "R3 failed-base transition" = exactly the state change cec3ec3 makes after a third base timeout, with no synthesized attempt (pinned by a future test).

| # | Row | Before (t, state, pending) | Report | After: pending; sb_grid / sb_raw (expiry); op / C | Next request | Deadlines (lease / demand / RD / retry) | Data |
| --- | --- | --- | --- | --- | --- | --- | --- |
| HE-1 | S1 | 200000, Complete C 1400, none | Matched ordinary 1400, MTU 1300 → 1272 | none; sb 1272 / 1272 (800000); op 1200, C absent (historical 1400) | Base 1200, priority lane, ≥ 200000 | lease 220000/268000 as left by `recover`; RD 760000 | yes @1200 |
| HE-2 | S2 | 200000, Search C 1400, candidate 1472 (h5) accepted 199000 (net 215000) | Matched to that candidate, MTU 1468 → 1440 | h5 canceled (1472 > 1440; no failure); sb 1440 / 1440 (800000); op/C 1400 | candidate 1440 at ≥ 200000 | lease unchanged; RD unchanged | yes @1400 |
| HE-2b | S2 continuation, IR-5 | after HE-2: candidate 1440 (h9) `Sent` 200000, matched ACK 200050 | — (evidence) | C = 1440 = `sb_raw` → **no contradiction**; sb kept 1440 / 1440; `sb_grid - C` = 0 < 8 → search complete (H-COMPLETE: R3 completion sets RD = 200050 + 600000..660000); **no re-probe of 1472**; `hint_contradicted` 0 | none upward | lease from the 200050 ACK per R3 | yes @1440 |
| HE-3 | S1 | as HE-2 | Matched to the candidate, MTU 1300 → 1272 (< C) | h5 canceled; sb 1272 / 1272 (800000); op 1200, C absent | Base 1200 at ≥ 200000 | as HE-1 | yes @1200 |
| HE-4 | **M0** | as HE-1 | Matched ordinary 1400, MTU 520 → 492 (< floor 548) | observation only; `below_min` +1; entry consumed; **C 1400 and op 1400 kept**; no sb | none new (R3 confirmation schedule decides) | unchanged | yes @1400 |
| HE-5 | B1 | 200000, Base (new path), C absent, Base 1200 accepted 199000 (net 215000) | Matched to the pending Base, MTU 1100 → 1072 (floor ≤ 1072 < 1200) | Base canceled (no timeout); R3 failed-base transition → Floor cycle; sb 1072 / 1072 (800000) | Floor 548 at ≥ 200000 | demand unchanged; no outage step; no retry change | per the R3 transition |
| HE-6 | S3 | 200000, Complete C 1400, none | FlowOnly `short` 1272 (0-byte quote) | none; due 220000 → 200000 (first pull this lease); expiry 268000 unchanged; sb none; op/C 1400 | Confirmation 1400 at ≥ 200000 | as stated | yes @1400 |
| HE-7 | B1 | after HE-1: 201000, Base 1200 accepted 200500 (net 216500); sb 1272 / 1272 | Matched to the pending Base, MTU 1220 → 1192 | Base canceled; R3 failed-base transition → Floor; TIGHTEN: 1192 < 1272 → sb **1192 / 1192 (801000)** | Floor 548 at ≥ 201500 | RD unchanged | per R3 |
| HE-8 | B2 | after HE-1: 201000, Base 1200 accepted 200500 | Matched to **another** pre-recovery ordinary 1400 entry (sent 199900, not the entry HE-1 consumed), MTU 1380 → 1352 | Base kept; 1352 ≥ `sb_raw` 1272 → sb unchanged (expiry **not** refreshed) | none new | unchanged | yes @1200 |
| HE-9 | — (R3 event) | after HE-1 | profile change | R3 recover: op stays 1200; sb kept; observation kept | Base per R3 | unchanged | yes |
| HE-10 | — (lifetime) | after HE-1 | hints turned off | observation cleared; sb kept until 800000 | unchanged | unchanged | yes |
| HE-11 | — (lifetime) | after HE-1, t = 800000, no evidence > 1272 meanwhile | `sb_expiry` | sb_grid / sb_raw cleared together; op unchanged | upward candidates per R3 schedule may exceed 1272 | RD per R3 | yes |
| HE-12 | — (R3 event) | after HE-1 | explicit Activate | R3 restart/recover: op ≤ 1200 (never raised); sb kept | per R3 | per R3 | yes |
| HE-13 | C1 / **M0** | 200000, E Capability, CAP_REQ (U 160) accepted 199500 (net 215500), demand 300000, op 1200 provisional | (a) Matched ordinary 1200, MTU 1128 → 1100; (b) Matched to the CAP_REQ, MTU 150 → 122 | CAP_REQ kept; capability Pending. (a) C1: sb 1096 / 1100 (800000). (b) **M0** (122 < 548): observation only, no sb | none new (CAP_REQ attempt continues) | demand 300000 unchanged | yes @1200 provisional (preferred) |
| HE-13c | contradiction, IR-5 | after HE-13(a): capability confirmed 201000; base 1200 `Sent` 202000; matched ACK 202050 | — (evidence) | C = 1200 **> `sb_raw` 1100** → sb cleared; `hint_contradicted` +1; search per R3 | per R3 | per R3 | yes @1200 |
| HE-14 | Y1 (I) | 200000, I Readiness (U 96) accepted 199500 (net 215500), demand 343490 | Matched ordinary 1200, MTU 1128 → 1100 | readiness kept; `secondary` Pending; sb 1096 / 1100 (800000); **no Base scheduled** | none new | demand unchanged | yes @1200 provisional |
| HE-14R | Y1 (R) | as HE-14 with readiness U 208 | same | same | same | same | same |
| HE-15 | Y2 | as HE-14 | FlowOnly `short` 1100 | observation only | unchanged | unchanged | yes |
| HE-16 | **M0** (recommended) | after HE-5: 200100, Floor 548 accepted 200050 (net 216050) | Matched to the pending Floor, MTU 520 → 492 (< floor) | **Floor kept** (attempt continues); observation only; `below_min` +1; floor entry consumed; sb 1072 / 1072 unchanged. A second identical report while the floor entry is stored (until 216050) → `duplicate`. Under alternative H-ACCEL-F: F1, Error, op None, retry 216100, sb 488 / 492. | none new | net 216050 | yes (per the R3 floor-cycle cap) |
| HE-17 | X1 | independent: floor failed by three accepted timeouts → attached Error at 248150 (R3), retry 264150 | FlowOnly `short` 900 at 249000 | observation age 0, applied +1, ignored +0, short +1, admitted 0; retry 264150 unchanged | none | unchanged | no (op None) |
| HE-18 | D1 → R0 | Device peer with latched stop | any | Rejected `inactive`; `hints_ignored` +1; no observation | none | — | per the stop rules |
| HE-L | L1 (D-H3a) | 200000, LocalFallback (`fallback_u` 1300, op = min(recovery 1200, 1300) = 1200), retry 216000 | Matched ordinary 1200, MTU 1128 → 1100 | `l_hint_cap` = max(1096, 548) = 1096; op 1096 (OS_HINT); `recovery_cap` 1200 → **1096** (S1-D8, CAP-CARRY); sb unchanged. Continued in §9.4b CT-2..CT-7b′. | **none (L)** | retry 216000 unchanged | yes @1096 |
| HE-Lb | L2 (D-H3b) | as HE-L | same | observation only; op 1200 | none | unchanged | yes @1200 |
| HE-19 | **R0** (retired candidate) | Tier E, preferred: Search C 1400. Candidate 1472 `Sent` at 195000 (slot 0, net 211000). Rekey at 196000: cec3ec3 `session_changed` cancels it; `recover` gives op 1200 with C absent; state Capability. CAP_REQ (U 160) `Sent` at 197000 → **slot 0 overwritten; candidate retired**. At 200000: Capability, CAP_REQ pending (net 213000). | Long quote (64 bytes) of the retired candidate, MTU 1476. Age 5000 < `T_start`. The quote covers every stored entry (W = 0) and equals none. | **Rejected `nonmatching_quote`**: `hints_ignored` +1; **no** observation, TIGHTEN or cancellation; CAP_REQ kept; sb unchanged; op 1200 | none new | CAP_REQ net 213000; demand and RD unchanged | yes @1200 provisional |
| HE-20 | S1 | 220100, Complete C 1400, confirmation 1400 accepted 220000 (net 236000) | Matched to the confirmation, MTU 1300 → 1272 | confirmation canceled (no failure); op 1200, C absent; sb 1272 / 1272 (820100) | Base 1200 at ≥ 221000 | lease fields as `recover` leaves them | yes @1200 |
| HE-21 | S3 → observation | after HE-6 at 200100, same lease; hold issuance until 200500 using normal scheduler admission | FlowOnly `short` 1300 | second observation, due stays 200000, expiry stays 268000 and C/op=1400; no second pull | confirmation no earlier than 200500 | success, expiry, RD and retry unchanged | yes @1400 |
| HE-22a | **B2** (previous slot-0 entry) | Tier E: Search C 1400; h7 (1472) fully `Sent` 195000. At 196000 a same-path `LocalBound` reduction to 1300 cancels h7 and recovers to op 1200, C absent, state Recovery. The fully Sent h7 is retired without a kind-6 record. At 196100 Base h8 (1200) is serialized, then WouldBlock (**not `Sent`**). At 196500: pending h8 (blocked). | Long quote of h7, MTU 1476 → 1448; same socket/endpoint/path; age 1500 | Matched on h7; h7 ≠ pending h8 → **B2**: h8 kept (no cancellation, failure or acceleration); sb 1448 / 1448 (796500); h7 consumed | h8 after Writable | none changed | yes @1200 |
| HE-22b | **R0** | after HE-22a: Writable 196600, h8 fully `Sent` → slot 0 overwritten, h7 removed. At 197000. | The same h7 quote (age 2000) | `nonmatching_quote` (covers all stored entries, none equal); `hints_ignored` +1; nothing else; sb unchanged | h8 continues | h8 net 212600 | yes @1200 |
| HE-22c | **R0** | variant of HE-22b without HE-22a | h7 quote at 197000 | `nonmatching_quote` (removal is independent of consumption) | unchanged | unchanged | yes |
| HE-23a | **S2** (= HE-2) | after HE-2's first report at 200000: h5 canceled; entry h5 stored and consumed; sb 1440 / 1440 | — | — | — | — | — |
| HE-23b | **R0** | 200100, Search C 1400. The controller holds the next candidate 1440 as its pending request, serialized or not yet emitted, but **not `Sent`** (O-10); slot 0 still stores h5. | An identical copy of HE-2's report | **`duplicate`**: h5 stored and consumed. `hints_ignored{duplicate}` +1; no second observation, confirmation, cancellation or TIGHTEN | candidate 1440 per pacing | unchanged | yes @1400 |
| HE-23c | **R0** | candidate 1440 (h6) fully `Sent` 201000 → slot 0 overwritten; h5 removed. At 201500. | The h5 quote again (age 2500) | `nonmatching_quote`; `hints_ignored` +1; nothing else; h6 kept | h6 continues | h6 net 217000 | yes @1400 |
| HE-24a | S1 (IR-5 same bucket) | 300000, Complete C 1472, op 1472; three ordinary 1472 datagrams in slots 1-3 sent 299700/299800/299900 | Matched to the 299700 entry, MTU 1479 → 1451 | recover: op 1200, C absent; TIGHTEN: sb 1448 / **1451** (900000) | Base 1200 (priority) | RD unchanged | yes @1200 |
| HE-24b | B2 | 300100, Base 1200 pending (unsent) | Matched to the 299800 entry, MTU 1477 → 1449 | Base kept; TIGHTEN: 1449 < 1451 → sb 1448 / **1449**, expiry **refreshed** to 900100; `sb_grid` unchanged | unchanged | unchanged | yes @1200 |
| HE-24c | B2 | 300200, same | Matched to the 299900 entry, MTU 1483 → 1455 | 1455 ≥ `sb_raw` 1449 → no change (expiry stays 900100) | unchanged | unchanged | yes |
| HE-24d | evidence | base 1200 confirmed at 302000; the search reaches candidate 1448, confirmed at 330000 | — | 1200 and 1448 both ≤ `sb_raw` 1449 → bound kept, no contradiction; `sb_grid - C` = 0 → complete (H-COMPLETE) | none upward | RD per R3 completion | yes @1448 |
| HE-25 | B1 (floor boundary) | 200000, Base 1200 (h) accepted 199000, C absent | Matched to h, MTU 576 → **548 = floor** | B1 (equality at the floor: project mapping, §11.1, not §4.6.2 text): Base canceled; Floor cycle; sb **544 / 548** (800000) | Floor 548 at ≥ 200000 | no outage step | per R3 |
| HE-25b | evidence | after HE-25: Floor 548 `Sent` 200000; matched ACK 200050 | — | C = 548 = `sb_raw` → no contradiction; `sb_grid` 544 < C → no upward candidate → complete; no underflow | none upward | RD per R3 completion | yes @548 |
| HE-26 | **M0** (B1 range partition) | 200000, Base 1200 (h) accepted 199000 | Matched to h, MTU 575 → **547 < floor** | observation only; `below_min` +1; Base **kept** (no acceleration) | Base attempt continues | net 215000 | yes @1200 provisional |
| HE-27 | B3 (IR-1 shaped prefix) | profile with predictable S4 = 64 (W = 64); Base 1200 (h) accepted 199000 | Report whose quote is the 64 predictable prefix bytes only, MTU 576 | **FlowOnly `insufficient`** (the quote covers no window) → B3: observation only; Base kept. The S1-D5 B1/F1 effect is unreachable without the 32-byte window of h. | Base attempt continues | unchanged | yes @1200 provisional |
| HE-R | S1 (required) | HE-1 inputs under required | as HE-1 | as HE-1, via the `recover()` path that cec3ec3 `LocalBound` recovery uses; gates behave as after a local-bound recovery (pinned by `os_hint_her_required_gate_matches_local_bound`) | Base 1200 | as HE-1 | per the R3 gate |

**HE-28a/b (B1/B2 successor control).** Use a qualified preferred IPv4 E session, floor 548, initial/op/rc 1200, hard 1472, CAP_REQ 160, active demand anchored at 198000 and ending at 342000. Fully Send CAP_REQ at 198000 and match its verified reply at 198040 with receive_max 1472. In both cases the first current-binding Base h, U=1200, is serialized and fully Sent at 199000, network deadline 215000. With no existing search bound, process a uniquely Matched live slot-0 quote of h at 200000, with IPv4 MTU 1128 → raw 1100/grid 1096. Record observation and applied +1, consume h's ring entry once (a duplicate before overwrite is rejected), and set raw/grid/expiry to 1100/1096/800000 once.

| Case | Successor eligibility and event | State, counters and scheduling |
| --- | --- | --- |
| HE-28a | bootstrap/mandatory 600/600. The current Base identity and interval match, rc > 548, floor < mandatory. B2. | Live h and 215000 network deadline remain. Op/rc 1200/1200; C absent. One Base Sent and zero Base failures/timeouts as before. No failed Base marker, contradiction, outage or retry/demand change. The Floor predicate remains false and h remains eligible for ordinary matching evidence. No Floor is scheduled. At 215000, with no ACK, the ordinary first timeout counts and continues the normal Base cycle. Three actual failed Base attempts use the inherited unavailable arm. |
| HE-28b | bootstrap/mandatory 600/548. Same identity, timing, and raw value. All successor guards pass. B1. | Retire fully Sent h (no kind 6), clear its network deadline and evidence eligibility, record failed Base size 1200 for lower-evidence history and start the Floor cycle at op/rc 548/548. A later report cannot accelerate the retired Base and rc now equals the floor. Base Sent total still one; no extra attempt or network timeout, no contradiction or outage and no retry/demand change. Floor cycle failures start at zero. With pace 1000, free lane and initiation budget, a new Floor 548 can be offered at 200000. Its attempts count on legitimate network outcomes only. |

**HE-6 pending-confirmation control.** On a separate active copy without HE-6, let normal due 220000 make confirmation hC pending at 220000. Apply the equivalent FlowOnly report at 220100 before the live request expires. Keep hC, due 220000, expiry 268000, pull flag unused, C/op=1400 and RD 760000. A synthetic pure-row control with hC and a future due isolates the pending-confirmation guard. With due already reached and no pending, a separate lane hold keeps issuance gated and the pull unused. An expiry of 248000 after HE-6 (due+3T), or a new expiry derived from the report as if it were an ACK, fails the invariant.

**HE-6.candidate (D11-R2, fixture repaired by D12-R1).** Use a fresh qualified preferred IPv4 E subject with 20-byte IPv4 headers, floor 548, initial 1200, hard 1472 and no tighter cap or prior delivery evidence. Establish the current usable session with active demand at 188950. Offer, serialize and fully send the capability request at 188950, then accept its matching reply at 189000 with version 1 and receive max 1472. Demand is live until 332950 and the capability initiation at 188950 with SRTT 50 gives pace 1000. The first Base pacing slot is 189950. With confirmed capability and C absent, choose the provisional op of 1200 as the Base target. Offer, serialize and fully send hB at 189950 with a network deadline of 205950. At 190000 accept the ACK with hB's probe ID, current binding, handle and receiver nonce, observed 1200, within its accepted network window. The ACK enters Search with C/op 1200 and success 190000. With T=16000 and zero lease jitter, due is 220000, expiry is 268000 and the pull is unused. The Base ACK consumes demand and sets readiness handoff to 206000.

Accept real ordinary traffic at 199000 to clear handoff and set idle to 229000. Keep the current binding, free probe lane and initiation budget, with no upper or search bound, suspension or active RD. Pacing allows initiation from 190950 and the lease is still before due. The gap is 1472−1200=272, so the no-upper branch selects the hard limit 1472. Offer, serialize and fully send the upward Candidate hU at 199000. Record its purpose, handle, accepted time 199000 and network deadline 215000.

At 200000 submit the current connected IPv4 short report with MTU 1100, received_at=200000, a zero-byte quote and flags 0. It is FlowOnly with raw 1072, so 548 ≤ 1072 < 1200. S3 pulls due to 200000 and marks the pull used. At 200100 submit the equivalent report with MTU 1128 and received_at=200100. It is FlowOnly with raw 1100, so 548 ≤ 1100 < 1200. Record its observation at age 0 and leave due and the pull flag as they were after the first report. Both snapshots have C/op 1200, success 190000, expiry 268000, RD absent, the same fully Sent hU and network deadline 215000, zero new initiations and no delivery evidence from either report. With confirmation due, deferred-confirmation cancellation requires an unsent candidate or a network deadline strictly beyond expiry. hU was fully Sent and 215000 ≤ 268000, and both report times precede 215000. The surviving request blocks another initiation even with pacing and the lane open.

For the Base negative control, deliver an ACK for the actual hB with the otherwise correct receipt identity and observed 1400. The size mismatch leaves the lease and handoff absent and the Base request pending. An initial IPv4 size of 1400 also fails configuration validation. For the S3 negative controls, reject suppressing the pull merely because hU is pending and reject issuing a second request while hU survives. The standalone HE-6 and HE-21 controls and the pending-confirmation and already-due controls use their separate established C/op 1400 fixture. [Corrected paper trace and oracle](verification/11-d13-paper.stdout)

**HE-28a time limit (H-TIME).** Translate the entire HE-28a setup by `n−200000`. Let M = `u64::MAX`. Use 20-byte IPv4 outer headers, S4=W=0, hard 1472, mandatory/bootstrap 600, floor 548, the same current h and usable binding, and a 64-byte quote with exactly one match. Set the observation timestamp to `received_at=n`. Demand/initial CAP Sent is at `n−2000`, CAP ACK `n−1960`, Base full Sent `n−1000`, its local and network deadlines and the ring entry's expiry boundary `n+15000`, and demand deadline `n+142000`. CAP's deadline was `n+14000`. Use a stable session with no other competing expiry and pre-report reason `config` (1), for example after explicit Activate/restart. The ring age is 1000 and report age is 0. All these times fit at both inputs, and mandatory 600 > 548 selects B2.

| Variant | Bound arithmetic | State and observable result |
| --- | --- | --- |
| HE-28a.MAX, `n=M−600000` | raw 1128−20−8=1100; grid 1096; expiry M | Admitted 0, clock n, h still fully Sent and eligible until `n+15000`; consumed slot 0, Matched observation 1100/age 0, applied +1, ignored +0. Base, op/rc 1200/1200, C absent, same demand and reason 1; entire triple 1100/1096/M installed. No cancellation, extra attempt, timeout, failure, Floor, contradiction, outage or retry change. |
| HE-28a.overflow, `n=M−599999` | desired expiry M+1 | Admitted −11, clock n, observation/consumption/applied as above, ignored +0. Error (6), tier E, operational/confirmed presence clear, recovery 1200 retained, reason `config` (1). No bound, no pending/early, demand/lease/readiness/idle absent; fully Sent h retired, no kind 6, late Sent −7, otherwise eligible late receipt cannot confirm. No extra attempt, timeout, Base failure marker, contradiction, Floor, outage or retry step. A status at `n` publishes the terminal state and diagnostic; status at `n−1` returns −3 with the record preserved. |
| HE-28a.keep at the overflow time | install a live triple 1099/1096/`M−1` at `n−2` from a different, previously Sent ordinary entry with U>1099; 1100 is non-tightening | Admitted 0, full old triple and pending h kept, observation and accounting updated. No expiry addition is evaluated. |
| HE-28a.keep-on-error at the overflow time | install a live triple 1101/1096/`M−1` at `n−2` from another ordinary entry with U>1101; 1100 would tighten in the same bucket | Admitted −11 with the full old triple preserved after entry, including raw 1101. Same fail-closed effects as HE-28a.overflow. |

Check wrap-to-zero, saturation-to-M and partial triple publication variants. For a separate S2/H-COMPLETE control use `n=M−600000`, live C/op=1400, due in the future, no RD and a current fully Sent 1472 upward candidate. The pre-existing live triple is 1440/1440/`M−1`. Use a pure injected row state for this pre-existing-triple control. A Matched raw 1403 maps to grid 1400 and requires retiring the excluded candidate to complete the search. Its checked bound expiry is M. With jitter 0, RD=M and both effects commit. With jitter 1, RD would be M+1: retain the old triple and pre-row completion/raise bookkeeping before fail-closed cancellation. Include a reachable empty-old-bound version with the live 1472 candidate. Separately verify preservation of previously queued unsent notices. For an unsent pending cancellation case, match a distinct prior fully Sent ring entry while a replacement Ready/Blocked handle owns host bytes (HE-22a pattern); overflow queues kind 6 for the replacement only.

**HE-28a.post-overflow (D11-R1).** Use the actual postconditions of `.overflow` on the same attached owner at the same `n`: Error in tier E, current session/path and qualified connected endpoint, clock `n`, Matched observation 1100 at age 0, consumed slot 0, op/C and pending/early absent, no bound, absent retry, no owner stop and reason `config` (1). Keep the session/path stable with no fresh entry failure. Submit a distinct otherwise valid IPv4 ICMP size-too-big report (type 3/code 4, current path generation and adopted endpoint), with MTU 1100, received_at=`n`, empty quote (C NULL plus length 0) and quote_flags=0. With 20 IPv4 header bytes and 8 UDP bytes, §10.4 gives raw 1072. The empty quote takes the short identity path. The absent op permits the FlowOnly comparison, and 1072 ≥ floor 548 bypasses M0. X1 is the first applicable state row.

The second call returns **0**, code-only. It records FlowOnly 1072 at age 0 with applied +1, ignored +0 and short +1 (insufficient, ambiguous and below_min +0). It consumes no new ring entry and retains the first call's consumed slot while it is stored. Error, reason 1, recovery 1200, absent op/C, absent bound/retry and no pending/early, evidence, request or cancellation persist. In the independent `.keep-on-error` variant the same second report preserves the entire still-live 1101/1096/`M−1` bound. HE-17 preserves a present retry. An independent valid short report of MTU 575 (raw 547) on the same attached Error prestate takes M0, returns 0, and adds one below_min with the common observation/counters. HE-18 tests D1 for a latched-stopped Device owner presented to classification. A latched stop on an otherwise admissible C context or a current entry overflow returns −11 before classification and contributes zero per-report applied, ignored or short deltas. The prior arithmetic failure does not reoccur at the second entry.

Read a separate `status_v2` at `n` after each call. Both reads return 0. The first shows Error=6, reason=1, op/C presence clear and numeric zeros, Matched grade 1, `os_hint_u=1100`, age 0, `value_flags2=12`, `search_bound_u=0`, applied +1 and ignored +0. The second keeps the state, reason and presence fields, shows FlowOnly grade 2, `os_hint_u=1072`, age 0, applied another +1 and ignored +0. Use unsaturated starting totals in this fixture. In the bound variant both reads show `value_flags2=44` and `search_bound_u=1096`. The C return and status expose the new observation and totals. Assert the exact row, short kind, ring bit, raw bound/expiry, stop latch, optional retry and absence of new pending work separately in Rust/Device instrumentation.

Run the B1/B2 successor pair with identical pre-report observation, ring, timeout and scheduler facts. Unconditional acceleration either retires h and invents a 548 request in HE-28a or takes the inherited terminal arm, both failing the oracle. Disabling acceleration everywhere fails HE-28b.
### 11.7 Ring reachability and identity audit of the traces

The audit is on paper. Columns:
- **Entry:** slot and contents.
- **Send:** send time and the cap that permitted it.
- **Recv:** report receipt (= processing time).
- **Live and identity:** not retired, evicted, expired (age ≤ 16000) or consumed; path unchanged; quote coverage of W + 32 with a unique equal window.
- **Grade → row.**

Unless a trace says "after HE-n", it is an independent scenario. Assumption A1 (slots 1-3): no more than the stated number of later qualifying transport-data datagrams (U ≥ 556) was sent before the report.

| Trace | Entry (slot) | Send / permitted by | Recv | Live and identity | Grade → row |
| --- | --- | --- | --- | --- | --- |
| HE-1, HE-4, HE-R | ordinary 1400 (1-3) | 199950, op = C = 1400 | 200000 | age 50; A1 ≤ 2 later; W 0, quote 64 covers all, unique equal | Matched → S1 / M0 / S1 |
| HE-2, HE-3, HE-23a | candidate 1472 h5 (0) | 199000, candidate cap | 200000 | current slot 0; age 1000; unique | Matched → S2 / S1 |
| HE-5, HE-26 | Base 1200 (0) | 199000, new path | 200000 | current slot 0 | Matched → B1 / M0 |
| HE-6, HE-6.candidate (both calls), HE-15, HE-21, HE-17 | none (short quote) | — | — | FlowOnly needs no entry | FlowOnly → S3 / S3 / Y2 / S3 / X1 |
| HE-7 | Base 1200 (0), after HE-1 | 200500 | 201000 | current slot 0; age 500 | Matched → B1 |
| HE-8 | ordinary 1400 (1-3), after HE-1 | 199900, op 1400 | 201000 | age 1100; distinct and unconsumed; A1: at most one newer | Matched → B2 |
| HE-13(a), HE-14/14R, HE-L/Lb | ordinary 1200 (1-3) | 199800, provisional / L op 1200 | 200000 | age 200; A1 ≤ 2 later | Matched → C1 / Y1 / L1 / L2 |
| HE-13(b) | CAP_REQ (0) | 199500, control cap | 200000 | current slot 0 | Matched → M0 |
| HE-16 | Floor 548 (0), after HE-5 | 200050 | 200100 | current slot 0; age 50 | Matched → M0 |
| HE-18 | — | — | — | owner inactive | Rejected `inactive` → R0 |
| HE-19 | retired candidate (was 0) | 195000 | 200000 | **not stored**: overwritten at 197000; the quote covers all stored entries, none equal | `nonmatching_quote` → R0 |
| HE-20 | confirmation 1400 (0) | 220000, candidate cap | 220100 | current slot 0 | Matched → S1 |
| HE-22a | h7 (0, stored, not pending) | 195000, candidate cap | 196500 | stored: h8 not `Sent`; unconsumed; LocalBound is no path change | Matched → B2 |
| HE-22b/c, HE-23c | h7 / h5 | 195000 / 199000 | 197000 / 201500 | **removed** by overwrite | `nonmatching_quote` → R0 |
| HE-23b | h5 (0, consumed) | 199000 | 200100 | stored; consumed | `duplicate` → R0 |
| HE-24a/b/c | three ordinary 1472 entries (1-3) | 299700 / 299800 / 299900, op = C = 1472 | 300000 / 300100 / 300200 | each age ≤ 500; each unconsumed until its own report; no later qualifying sends (op dropped to 1200 after HE-24a, and 1200-byte data still qualifies, so A1 assumes no ordinary sends in [300000, 300200]) | Matched → S1 / B2 / B2 |
| HE-28a/b | Base 1200 h (0) | 199000 | 200000 | current slot 0, full Sent in the current binding and uniquely covered | Matched → B2 / B1 by admissibility |
| HE-28a.post-overflow (second call) | none (short quote) | — | `n` | current connected endpoint, absent op, MTU 1100 and quote flags 0 | FlowOnly `short` → X1; no ring consumption |
| HE-28a.MAX / .overflow / .keep / .keep-on-error | Base 1200 h (0) | `n−1000` | `n` | same current binding, 64 bytes at W=0, uniquely covered, live (elapsed 1000 < 16000) | Matched → B2; verify checked bound/controller outcome separately |
| HE-25 | Base 1200 (0) | 199000 | 200000 | current slot 0 | Matched → B1 |
| HE-27 | Base 1200 (0), W = 64 | 199000 | 200000 | the 64-byte quote does not cover W + 32 = 96 | FlowOnly `insufficient` → B3 |

HE-2b, HE-9..HE-12, HE-13c, HE-24d and HE-25b are evidence or lifetime events, with no report.

Audit conclusions:
- No trace uses a fifth entry, an initiated request in slots 1-3, or age-based resurrection.
- Every Matched result has a stored, unconsumed entry with a unique equal window covered by the quote.
- The S2 fixture uses the live current candidate (HE-2).
- Retired and removed entries give `nonmatching_quote`; a stored consumed entry gives `duplicate`.
- Shaped prefixes never reach Matched without the ciphertext window (HE-27, HV-14..HV-17).
- Below-minimum validated reports go to M0 in every state (HE-4, HE-13(b), HE-16, HE-26).

## 12. Status, reasons and provenance [PROPOSED STATUS]

- `Scope` adds `ResponderTunnelHost`, `ResponderTunnelPlusPath`, `EchoTunnelHost` and `EchoTunnelPlusPath`. Scope is derived from the tier and the asserted scope while confirmed. `observed` is E-only.
- New `Status` fields: `secondary: {None, Pending, Ready, Unreachable}`, `rr_upper`, `local_bound`, `os_hint { value, grade, age }`, `search_bound`, `l_hint_cap`, `reverse_envelope_u`.
- `hinted` = `local_bound` (v1 meaning).
- New `Reason` values (v2 and Device only): 22 `secondary_unreachable`, 23 `target_changed`, 24 `credential_changed`, 25 `request_response_failure`, 26 `os_hint`, 27 `target_not_routed`, 28 `secondary_unsupported_profile`.
- New `Provenance` bits: 256 `OS_HINT`, 512 `REQUEST_RESPONSE`, 1024 `SECONDARY_RECEIPT`.
- Counters (`HintState` unless noted):
  - `hints_applied`: every validated (Matched or FlowOnly) report, including observation-only rows and validation followed by admitted `TimeOverflow`;
  - `hints_ignored{reason}`: Rejected reports;
  - `identity_limited{short, insufficient, ambiguous}` and `below_min`: Rust/Device status only;
  - `hint_contradicted`: owned by the controller (§11.3); Rust/Device status only.
  - `wgp_status_v2` keeps only the `hints_applied` and `hints_ignored` totals, so its layout is unchanged. A C host therefore cannot tell `duplicate` from `nonmatching_quote` (O-8, retained limitation; the Rust tests pin reasons).
  - (O-9) Internal counters are u64. Exported u32 fields **saturate** at `u32::MAX` and never wrap.

An admitted hint overflow is a controller error, with the current reason preserved as in §11.3. For Rust/Device expose Error, no operational value and the retained diagnostic/counter. Device reports `pmtu_operational_u=none` with the current `pmtu_reason` (in HE-28a.overflow, `config`). For C, `status_v2` at the admitted time succeeds, clears OPERATIONAL and CONFIRMED presence and writes zero to their numeric fields, reports Error=6 and the same reason, and retains the OS observation and age bits (4 and 8 in value_flags2). For HE-28a.MAX value_flags2 is 44, and for HE-28a.overflow it is 12 with search_bound_u=0. Bound presence continues to describe the live published triple; its grid is diagnostic, including in Error. No overflow reason bit or ABI field is added. The zero encoding of an absent value is never passed as a usable cap.

## 13. ABI v2 (T7-D6) [PROPOSED ABI-V2]

### 13.1 Compatibility model: versioned outputs

- v1 records, constants, functions and semantics are unchanged. `WGP_ABI_VERSION` stays `1u`. New `WGP_ABI_VERSION_2 2u`.
- A **v2-created context** (`create_v2`) must use the result-bearing v2 calls: `write_v2`, `read_v2`, `poll_v2`, `status_v2`. The v1 forms `write_v1`, `read_v1`, `poll_v1` and `status_v1` on it return **-2 and write nothing**. The reason: v1 results could not represent its reasons, scopes and flags.
- `path_v1`, `update_v1` and `event_v1` (no result record; existing return namespace) and `destroy_v1` remain valid on both kinds.
- **v2 result-bearing calls on a v1-created context** are valid. They never produce values ≥ 22, scopes ≥ 2, or flags 512/1024, because a v1 context has no secondary or hint features.
- `secondary_v2` and `hint_v2` on a v1-created context return -10.
- The alternative, a context-negotiated extension of v1 results (D-ABI2), is **not** recommended. It would need an explicit owner exception to R3 §9's "new values only in a new supported version".
- New exported symbols, **seven**: `wireguard_pmtu_create_v2`, `wireguard_pmtu_write_v2`, `wireguard_pmtu_read_v2`, `wireguard_pmtu_poll_v2`, `wireguard_pmtu_status_v2`, `wireguard_pmtu_secondary_v2`, `wireguard_pmtu_hint_v2`. The nine v1 symbols are unchanged.

### 13.2 Records

Paper-calculated. All fields are `uint32_t`, `uint8_t[]` or `wgp_u64` (alignment 4), so i686 and x86_64 offsets are identical and there is no padding. The layouts are cross-checked with ctypes in `task7-paper-checks-output.json`, which confirms size, alignment 4 and every offset.

`wgp_config_v2` — **120**:

| Off | Field |
| --- | --- |
| 0 | hdr (abi 2) |
| 16..52 | policy, family, base_u, floor_u, maximum_u, fallback_u, bootstrap_u, receive_max_u, host_features, profile_id (u32 each, v1 meaning) |
| 56 | secondary_tier |
| 60 | secondary_scope |
| 64 | inner_family |
| 68 | target_port |
| 72 | target_address[16] |
| 88 | source_address[16] |
| 104 | hint_features |
| 108 | reserved[3] |

`wgp_credential_v2` — **64**: hdr 0; key_id 16; reserved0 20; secret[32] 24; reserved[2] 56.

`wgp_secondary_v2` — **80**: hdr 0; update_mask 16; secondary_tier 20; secondary_scope 24; inner_family 28; target_port 32; target_address[16] 36; source_address[16] 52; reserved[3] 68.

`wgp_hint_v2` — **96**: hdr 0; origin 16; icmp_type 20; icmp_code 24; kind 28; mtu 32; path_generation (wgp_u64) 36; received_at_ms (wgp_u64) 44; dst_family 52; dst_port 56; dst_address[16] 60; quote_flags 76; reserved[4] 80.

`wgp_result_v2` — **112**: bytes 0..96 identical to `wgp_result_v1` (kind 16, code 20, handle 24, path 32, session 40, profile 48, evidence 56, output_len 64, required_len 68, allowed_len 72, input_consumed 76, next_deadline 80, event_flags 88, reason 92); secondary_disposition 96; reserved[3] 100.

`wgp_status_v2` — **272**: bytes 0..192 identical to `wgp_status_v1` (including its reserved[4] at 176); then:

| Off | Field |
| --- | --- |
| 192 | secondary_outcome |
| 196 | rr_upper_u |
| 200 | local_bound_u |
| 204 | os_hint_u |
| 208 | os_hint_grade |
| 212 | value_flags2 |
| 216 | os_hint_age_ms (wgp_u64) |
| 224 | secondary_generation (wgp_u64) |
| 232 | reverse_envelope_u |
| 236 | hints_applied |
| 240 | hints_ignored |
| 244 | claimed_unmatched |
| 248 | secondary_scope_asserted |
| 252 | search_bound_u |
| 256 | l_hint_cap_u |
| 260 | reserved[3] |

### 13.3 Numeric values

| Name | Values |
| --- | --- |
| `secondary_tier` | 0 none, 2 R, 3 I. 1 and 4 → -3. |
| `secondary_scope` | 0 (iff tier 0), 1 tunnel_host, 2 beyond_peer |
| `inner_family` | 0 (iff tier 0), 4, 6 |
| `host_features` additional bit | 8 `WGP_HOST_TARGET_ROUTED` |
| `hint_features` | 1 `WGP_HINT_HOST_REPORTS`. Others → -2. |
| `update_mask` | 1 `WGP_SEC_UPDATE_TARGET`, 2 `WGP_SEC_UPDATE_CREDENTIAL`, 4 `WGP_SEC_DISABLE`. Others → -2. |
| `origin` | 1 local, 2 icmp, 3 icmp6 |
| `kind` | 1 size_too_big, 2 other |
| `quote_flags` | 1 `WGP_QUOTE_UDP_PAYLOAD`. Others → -2. |
| `secondary_disposition` | 0 none, 1 evidence, 2 readiness, 3 consumed_unmatched, 4 consumed_stale, 5 consumed_malformed, 6 consumed_fragment, 7 consumed_inexact |
| `secondary_outcome` | 0 none, 1 pending, 2 ready, 3 unreachable |
| `os_hint_grade` | 0 none, 1 matched, 2 flow_only |
| `value_flags2` | 1 rr_upper, 2 local_bound, 4 os_hint, 8 hint age, 16 reverse envelope, 32 search_bound, 64 l_hint_cap |
| v2 `event_flags` additions | 512 secondary request output, 1024 secondary reply consumed |
| `evidence_scope` (v2) | 0 none, 1 endpoint_forward, 2 responder_tunnel_host, 3 responder_tunnel_plus_path, 4 echo_tunnel_host, 5 echo_tunnel_plus_path |
| Reasons (v2) | 22-28 (§12) |
| Provenance (v2) | 256, 512, 1024 |

### 13.4 Validation, admission and ownership (PROPOSED ABI-PREC / ABI-UPDATE / ABI-RETIRE)

The first failing check in the order below determines the result. ABI 1 call paths retain their existing behavior. An ABI 1 input record passed to a v2 function uses version 1 and its existing field rules, within the v2 function's validation order.

**Memory phase (all seven functions).**

1. Check mandatory pointer presence and alignment in declaration order (records at 4, opaque handles and the create output slot at native alignment). For non-NULL optional records check alignment here, even if the record will prove unexpected. Check buffer pointer/length admissibility: src/dst may be NULL only at length 0, while a hint quote must be NULL exactly at length 0. These failures are **-1**. A zero-length data range is empty and is never dereferenced.
2. For each supplied record in declaration order, check the representable 16-byte header range before reading that header. Require a declared size in `known..=1024`, then check its full end with checked arithmetic. For the fixed embedded ABI 1 path in read RX, check its exact known size after establishing the outer RX range and before any body or tail access beyond the embedded header. Check representable ends for data and the create pointer slot before forming slices or writing. Return **-1** for a size or arithmetic failure. A supplied credential with a short header-declared size in otherwise valid R mask 3 returns **-1**, as `record` does in v1 for short/oversized size. Version rejection is separate.
3. Compare all nonempty declared ranges pairwise, including input records, credential even when unexpected, source/quote, destination and result/status or create slot. Reject overlap **-1** before writing or reading record bodies or extension tails. Embedded fields are part of their parent extent. Host-owned ranges must also be disjoint from live opaque handle storage. Opaque pointers must be valid library handles under the inherited lifetime, serialization and exclusivity obligations. The caller provides an initialized readable header for each supplied record and live accessible memory of each admitted declared extent for the entire call, writable where required, including at output. A numeric range check cannot establish mapped memory or validate an arbitrary dangling/fabricated address. Such caller violations are outside the ABI, and are not fixtures for an error code.
4. **Create only.** Once steps 1–3 pass, store NULL in the aligned, writable, proven-disjoint out slot. Every failure through step 3 preserves caller storage. Every later negative result and disabled return 1 leaves the slot NULL. Return 0 alone publishes the newly attached context. All inputs are read-only. A safely observed non-NULL value that was already in the slot after early rejection is preserved storage and conveys no context provenance.

**Create observations.** For an isolated early failure with a valid disjoint slot, compare its native pointer representation before and after. For an overlapping slot compare the shared allocation before and after through its independent valid byte view. When the out argument is misaligned, compare valid backing bytes through such a view, where available. For NULL, record that there is no slot and compare any other supplied valid storage through independent views. Never load through a rejected NULL or misaligned pointer. Distinguish a known absent slot from a missing required snapshot. For a post-publication refusal or disabled validation, verify NULL in the valid slot. On 0 verify the actual new attached pointer. Context tokens and concrete evidence for these conditions are specified in plan §7. Version 1 create retains its own publication behavior.

**Record phase.** In declaration order, check each supplied record's outer header version (ABI 1/2 per §13.6), header flags/reserved and extension tail. For input records also check applicable body reserved fields and known input flag bits. Failures in this phase are **-2**. This includes the embedded candidate path header/reserved fields, receive/address/qualification flags and v2 host/hint/quote flags. In create, an unsupported shared profile selector (profile_id other than 1) is **-2** in this phase. Then check the known update mask bits (**-2**). A supplied credential is an input even with wrong presence for a tier/mask. Key ID and secret content are semantic inputs.

| Region (half-open offsets) | Caller contents and admission read | Publication and preservation |
| --- | --- | --- |
| Input header [0,16) and known body [16,known) | Initialized header and defined request values. Memory phase reads the header to establish size/range and checks the embedded path size where required. The record and semantic phases check applicable input fields, including reserved words, flags and nested headers. | Preserve the entire input, including its header, body and any extension. |
| Output header [0,16) | Initialized native-endian size, version for the called symbol, header flags 0 and header reserved 0. Size participates in the memory phase. Version, flags and reserved participate in the record phase. | Preserve all 16 bytes on every outcome. |
| Known output-only body [16,known) | Initial bytes may be arbitrary, including output flags, values and reserved fields. Admission does not read or validate these bytes. | On publication initialize every byte from defined fields, including flags and zero reserved words. Preserve the whole body when the function does not publish. |
| Caller extension [known,declared_size), input or output | All bytes must be zero for record admission. Empty for an exact-size record. | Preserve every byte, including the actual nonzero pre-call byte on malformed-tail rejection. |

Result v2 publishes the known body [16,112), including reserved [100,112). Status v2 publishes [16,272), including inherited reserved [176,192) and v2 reserved [260,272). The extension begins at 112 or 272 respectively. An output flag is produced from the applicable result or status value and its defined mask. No field requires a pre-zeroed known output body. The same region distinction already applies to v1 result and status under the accepted v1 reader and publishers, with known sizes 96 and 192. Existing v1 entry-point ordering and semantics apply on v1 contexts.

**Semantic and entry order.** Apply the remaining rows below in order, under the relevant owner and tunnel locks when context state is consulted. Validate opaque context identity/magic before checking its version/kind (bad identity or attached-owner capability **-1**). Shared meanings and valid ranges of ABI 1 request fields come from the accepted v1 API. Once memory and record phases pass, the following rules govern which errors win.

| Call | Ordered checks and final admission |
| --- | --- |
| `create_v2` | (C1) Credential presence against tier (R=2 requires a credential, I=3 and none=0 require NULL), **-1**. Unknown tier is a C2 value error. (C2) Shared config/path values (valid policy/families, matching config/path family, path/profile generations, header count and hard bound, then accepted v1 `Settings::new` payload ranges), then tier, scope, inner family, source/target, port and credential fields, **-3**. Tier 0 requires secondary fields zero. IPv4 addresses occupy the first four bytes with zero tail. Use unicast rules in §7.1, distinct source and target, I port zero, R port 1–65535, nonzero key_id and a nonzero secret. (C3) Features: configured I/R requires host bits 1/2/4/8, hints bit 1 requires 1/2/4, and each selected feature must be provided by the authorized binary, **-10**. (C4) SZ-ACCEPT for selected secondary using the tunnel profile and configured bootstrap/family floor, **-10**. (C5) Required + secondary **-10**. Disabled returns **1**, releasing any temporary credential copy under D-ZERO. Preferred or required/none then attempts attachment in accepted owner order: missing host controls or direct UDP **-10**, remaining transport qualification **-5**, mandatory/bootstrap fit **-6**, busy **-4**, entropy **-9**, then allocation/attach **-4** if unavailable. Accepted residual owner bounds checks use **-3**. No usable context is published until attachment succeeds. The creation time initializes a fresh context, so there is no existing per-context clock or generation to compare. |
| `secondary_v2` | (U1) Credential pointer must be present exactly when mask bit 2 is set, **-1**. (U2) Live v2 context and applicable built/routed feature support for a recognized selected I/R, **-10** for v1 or unavailable feature. (U3) Required plus an enabling mask **-10**. (U4) Mask combinations and active/inactive fields, then credential values, **-3**. Mask 0 is invalid. Mask 4 must be alone, require a configured secondary, and all other fields zero. Mask 1 sets the target and tier using C2 address/scope/port rules; new R target requires bit 2. Bit 2 requires current or resulting R. Fields outside the mask must be zero. Config changes to non-secondary fields are forbidden. (U5) SZ-ACCEPT for the resulting configured secondary, **-10**. Compare readiness size with configured bootstrap/floor; admitted `apply_policy` handles the current hard limit. (U6) Owner capability, then clock below last `now` **-3**. (U7) Already stopped owner **-11**; check/reserve generation headroom **-4**, and prepare fresh nonce(s) **-9** on failure. Admission begins only after U7 succeeds. |
| `hint_v2` | Live v2 context with enabled host reports, **-10** otherwise. Validate origin 1..3, kind 1..2, zero ICMP type/code for origin 1, quote ≤1280, quote flag bit 1 iff length >0, nonzero path generation, valid destination family, encoding and port, and received time ≤ supplied now, **-3**. Check owner capability and monotonic call time (**-3** for regression), then admit and process entry. Fresh entry overflow or latched owner stop at the entry boundary → **-11**, with entry effects and no classification. Classifier rejection (stale path/age, duplicate, endpoint, inactivity, etc.) → **1**, ignored +1. Validated with normal controller dispatch → **0**, including X1 for an eligible attached Error owner with or without a retry. Validated with a checked controller deadline overflow → **-11**, preserving the observation and consumption under §11.3. All returns are code-only. |
| `write_v2`, `read_v2`, `poll_v2` | Accept live v1 or v2 subjects. Validate limits, write inner facts and original length 1..65535, or read RX facts including candidate path, source family/port and original length vs copied length/flag, as applicable (use accepted v1 semantic codes). Poll has limits only. Check owner capability then monotonic clock before entry. Destination capacity for the actual operation is an admitted size outcome, e.g. **-8**. Read authentication, classification and stale evidence are admitted outcomes. |
| `status_v2` | Accept live v1 or v2 subjects. Check owner capability then monotonic clock (**-3** for regression). After entry publish the live snapshot on **0**. |

**Admission and result publication.** A pre-admission rejection preserves the owner/controller/Noise clock, output ledger, pending/early state, epoch and secondary generations, deadlines and event queues. Output publication is independent of that guarantee. Create follows memory step 4. Secondary and hint have no result record. Status writes `[16,272)` on 0 only. I/O structural/identity **-1/-2** leaves the entire result and destination untouched. A semantic pre-admission I/O error publishes `[16,112)` with kind/handle/length/consumed 0 and its positive error code. A field rejected during FFI record translation uses the early refusal shape (other fields zero). Owner-level bounds or clock rejection publishes the read-only current generations, next deadline, reason and pending-work flag from the owner outcome, as in v1, without entering. Add no secondary disposition or flags on these refusals. Admitted I/O publishes `[16,112)` using the actual owner outcome. All publication uses the byte regions above. For a no-publication result or status, equality is against the actual pre-call bytes of the entire safely observable record. On an admitted error, no destination bytes are published unless the result explicitly owns such output. A short write **-8** has positive code 8, kind 0, handle 0, output_len 0, required_len set, input_consumed 0. An admitted write on an owner stopped during entry or already stopped returns **-11** (v1 Unavailable), with positive code 11, kind/handle/output_len/consumed 0 and the current owner status facts. A return code alone cannot establish call admission.

Entry commits `now`, refreshes Noise/session state and processes controller deadlines, owned-output expiry and activation settlement before using live state (base `Owner::check_entry/enter`, `owner.rs:1688–1719`). It can therefore expire work even if the operation later returns an error. A v2 context with an ordinary unsent handle expiring at `d=t+1` provides the paired acceptance trace. Offer ordinary output at 34001 with captured T=16000, so d=50001 and t=50000. At `t` record the held handle and deadline. An otherwise valid I mask 1 with NULL credential and a multicast target (one U4 fault), or R mask 1 with a valid changed unicast target and NULL credential (target-only R is the U4 fault), must reject at `d` before entry; then `status_v2(t)` succeeds with the same observable snapshot, and the original deadline still governs the handle. On that trace, with a usable preferred session, legal data, adequate host caps and no other barrier, call `write_v2(d)` with a safely disjoint short destination. The old ordinary output expires at `d`, write returns -8 as above, and subsequent valid Sent at that same time for the old handle returns -7. Require no kind 6 from ordinary local-deadline expiry. A later status at `t` returns -3 with its record untouched. Rust/FFI can directly inspect the ledger and clock in addition to the C observations. On a distinct subject for U6, submit an otherwise valid changed unicast I mask 1 with NULL credential, or R mask 3 with a matching credential, at `t−1`. Time regression is the first failing check. Use plan §7's separate S4 and S5.clock fixture keys.

An admitted hint overflow differs from a classifier rejection and from update overflow. The hint has no secondary configuration commit. §10.4/§11.3 define its classifier and controller commit points. Use the existing unavailable code (−11) with the Error/absence status and the retained reason above. An earlier-time status still rejects and preserves its record. Entry or a later ordinary wake can independently change observables according to R3.

**Update preflight and terminal outcomes.** Under the existing locks, U7 checks `secondary_generation.checked_add(1)` and the evidence increment for `SecondaryChanged` against the evidence generation that will exist at commit. It accounts for any session-generation bump entry at this time will apply before the update. Use a read-only admission calculation from the same locked inputs and reserve the necessary headroom and fresh nonces before mutation, with the entry sequence consuming exactly its reservation. Both increments must be available even if the current evidence generation could increment once but entry would spend that increment. Rust validates its direct controller event against the actual current binding and returns `EventError::Exhausted` before recording `now`; C returns -4; Device rejects the configuration without applying it. No wrapping, cancellation, clock movement or partial generation bump on rejection. A fresh-nonce failure returns -9 at C and also precedes entry. These checks guard the inherited `change`/ `bump_epoch` sequence, which would otherwise cancel before discovering exhaustion.

Once admitted at the C owner boundary, process entry and then commit exactly one `SecondaryChanged` (§9.4b) if the owner remains usable. Expiry in entry can end existing work at equality before this commit. At the direct Rust controller boundary, a validated `SecondaryChanged` is an invalidation event in the controller's invalidation-before-expiry order, as `ProfileChanged` is in `on_event`. If entry itself stops the owner, return **-11** with the entry effects and no secondary commit. On commit the two update generations advance once each, in addition to independently admitted session work if any. Keep an active demand's absolute deadline when the base rules retain it. A fresh demand with a usable session uses checked `T=max(16000,3*SRTT)`, `anchor=max(now,retry if any)`, and `anchor + 9*T`. Scheduler pace/offer/receipt deadlines use the inherited checked operations too. For an admitted update whose new demand or subsequent controller deadline arithmetic fails, keep the committed configuration and generations. Apply R3's unavailable terminal state through `fail(TimeOverflow)` (state Error, inactive/failed cycle, no operational or confirmed value, pending/demand/lease/readiness/idle cleared, recovery retained, no new retry/outage step). Preserve the reason current at failure (update reason in the fresh-demand case) and the update's already queued unsent cancellation(s). Report **-11** to C, no result record; Rust `Actions.error=TimeOverflow`. An independent outcome selected by `apply_policy` returns **0** for the applied update, even when policy gives Error and absent operational. That outcome uses the policy reason (CT-7b′: `BootstrapProfileTooLarge`, tier E). Rejecting before admission, admitted failure, and successful apply-policy unavailability have distinct state oracles.

**Ownership.** Accepted `owner.rs` `absorb`/ `cancel` (1252–1277/1373–1400) cancel matching Ready/Blocked output and queue its original public handle and reason once. `sent` (3122–3170) releases host ownership and retains only Accepted metadata while the initiated identity remains live. `expire_outputs` (1517–1545) silently prunes completed/deadline-ended Accepted metadata. V2 keeps kind 6 unsent-only. When hint or update processing retires a fully Sent pending identity, clear pending/early evidence eligibility and remove its Accepted owner metadata and the corresponding live codec request identity before any subsequent candidate can be offered. Keep the correlation ring's send record and its independent consumption/lifetime rules. No kind 6, no second codec Sent or generic unsent cancellation completion. An authentic timely old reply then has no eligible pending identity, even if still parsed/claimed. A later update on already completed or naturally expired Accepted metadata emits no retired-handle notice, and cannot undo its prior evidence or timeout accounting. Any duplicate host event on a fully Sent handle is stale **-7**, even while Accepted metadata is live. Existing `event_v1` on both kinds of context keeps its input/return semantics. The allocation guard (1403–1412) and three-class queue hold only actual unsent cancellations, deliver kind 6 first via poll, and allocate no new handle until drained. Hints and secondary updates have no separate result slot.

**V2-09 retirement oracle.** After a fully Sent, ring-matched 1472 candidate, the admitted connected report for MTU 1400 gives raw 1372/grid 1368 with C=1200. Record status before and immediately after the report, and then deliver a verified ACK for the original binding/epoch/sequence/receiver nonce/target before its recorded deadline and before a replacement can be admitted. With a valid read buffer, no concurrent returnable work and no path/session change, `read_v2` returns 1 with kind 0 and no application or network output, and `input_consumed=1` for the processed datagram. Require it to leave C, op, lease due/expiry and bound unchanged. Establish eligibility of those same receipt facts in the matched no-hint control. Confirm the next paced initiated candidate has a new handle and target ≤1368. No kind 6 is the expected output shape, and both the receipt and scheduler assertions are required to prove retirement. V2-08 separately exercises an actually unsent output and its kind-6 barrier. The owner alternative is a new v2-only retirement notification for fully Sent live requests, with a defined original-handle queue and ordering. Choosing it requires separate contract and qualification changes.

**Update effects table.** A committed update follows §9.4b and preserves the reduced cap under CAP-CARRY. I/R readiness follows E terminal failure and reselection. Apply the following mask reasons even when a later policy outcome determines status.

| Update | Tier | Mask / credential | Reason | Notes |
| --- | --- | --- | --- | --- |
| Target-only | I | 1, credential NULL | 23 `target_changed` | new epoch identifier and `K_fill`; E first (§9.4b) |
| Target + credential | R | 1\|2 (3), valid credential bound to the new target | **23 `target_changed`** (takes precedence over 24, because the target identity changed; the credential generation also advances inside the same transition) | one transition, not two |
| Credential-only | R | 2, valid credential | 24 `credential_changed` | same target; E first (§9.4b) |
| Target-only | R | 1 without 2 | -3 (a credential is bound to one target) | nothing changes |
| Disable | I/R | 4, credential NULL | 1 `config` | secondary and its readiness/early/claim state removed; §9.4b SU-D (was selected) or SU-E (was not) |

### 13.5 Alias inventory

| Surface | Behavior |
| --- | --- |
| C v1 entry points | unchanged; on v2 contexts as §13.1 |
| C v2 entry points | the seven above |
| Rust `PmtuTunnel::attach` | unchanged (v1 context) |
| Rust `PmtuTunnel::attach_with_secondary` | new = `create_v2`; requires `status_v2`-equivalent `status()` (`OwnerStatus` gains `Option` fields) |
| Rust `PmtuTunnel::secondary`, `PmtuTunnel::hint` | new = `secondary_v2` / `hint_v2` |
| `ResponderCredential` | private secret in a redacting wrapper around `Zeroizing<[u8; 32]>` (D-ZERO-a; no wipe claim under D-ZERO-b); no secret in `Debug` |
| JNI | no new entry. Error-20 guards apply to any attached context (v1 or v2). Guard test extended. |
| `tunnel_free` | destroy first (unchanged) |

The exact future commands (layout probes, symbols, old caller, i686 Rust layout, JNI, the v2 C host) are in the plan §7 and §8.4.

### 13.6 Complete C declarations (D2-R3)

The opaque context type stays `wireguard_pmtu_v1` for both v1- and v2-created contexts; one type, one `wireguard_pmtu_destroy_v1`. Record ABI versions:
- **ABI 1, unchanged:** `wgp_path_v1`, `wgp_rx_v1` (including its nested path), `wgp_limits_v1`, `wgp_inner_v1`, `wgp_event_v1`, `wgp_update_v1`.
- **ABI 2:** `wgp_config_v2`, `wgp_credential_v2`, `wgp_secondary_v2`, `wgp_hint_v2`, `wgp_result_v2`, `wgp_status_v2`.

Pointer rules follow R3 §9: mandatory records non-NULL and 4-byte aligned; a data pointer may be NULL only with length 0; no overlap among one call's ranges. Result and status callers initialize the header and any zero extension tail. Their known bodies are output-only. §13.4 specifies preserved regions and publication on error.

```c
#define WGP_ABI_VERSION_2 2u
#define WGP_HOST_TARGET_ROUTED 8u
#define WGP_HINT_HOST_REPORTS 1u
#define WGP_SEC_UPDATE_TARGET 1u
#define WGP_SEC_UPDATE_CREDENTIAL 2u
#define WGP_SEC_DISABLE 4u
#define WGP_QUOTE_UDP_PAYLOAD 1u
#define WGP_EV_SECONDARY_OUTPUT 512u
#define WGP_EV_SECONDARY_CONSUMED 1024u

/* Attach (policy 1/2) or validate-only (policy 0: returns 1, *out = NULL).
 * tunnel: non-NULL. config: non-NULL, abi 2. credential: non-NULL iff
 * config->secondary_tier == 2, abi 2, otherwise must be NULL. path: non-NULL,
 * abi 1. out: aligned, writable and disjoint per §13.4. Untouched through
 * memory-phase rejection; NULL from structural admission; context only on 0. */
int32_t wireguard_pmtu_create_v2(const struct wireguard_tunnel *tunnel,
                                 const struct wgp_config_v2 *config,
                                 const struct wgp_credential_v2 *credential,
                                 const struct wgp_path_v1 *path,
                                 struct wgp_u64 now_ms,
                                 wireguard_pmtu_v1 **out);

/* As wireguard_pmtu_write_v1 but writes result [16, 112). ctx: non-NULL (v1- or
 * v2-created). src may be NULL only with src_len 0. inner, limits: non-NULL,
 * abi 1. dst may be NULL only with dst_len 0. result: non-NULL, abi 2,
 * struct_size >= 112. */
int32_t wireguard_pmtu_write_v2(wireguard_pmtu_v1 *ctx,
                                const uint8_t *src, uint32_t src_len,
                                const struct wgp_inner_v1 *inner,
                                const struct wgp_limits_v1 *limits,
                                struct wgp_u64 now_ms,
                                uint8_t *dst, uint32_t dst_len,
                                struct wgp_result_v2 *result);

/* As wireguard_pmtu_read_v1 (same dst sizing rule) but writes wgp_result_v2,
 * including secondary_disposition and flag 1024 for a claimed reply.
 * rx, limits: non-NULL, abi 1. result: non-NULL, abi 2. */
int32_t wireguard_pmtu_read_v2(wireguard_pmtu_v1 *ctx,
                               const uint8_t *src, uint32_t src_len,
                               const struct wgp_rx_v1 *rx,
                               const struct wgp_limits_v1 *limits,
                               struct wgp_u64 now_ms,
                               uint8_t *dst, uint32_t dst_len,
                               struct wgp_result_v2 *result);

/* As wireguard_pmtu_poll_v1; cancellation records (kind 6) first; a secondary
 * request output carries flag 512. dst may be NULL with dst_len 0. */
int32_t wireguard_pmtu_poll_v2(wireguard_pmtu_v1 *ctx,
                               const struct wgp_limits_v1 *limits,
                               struct wgp_u64 now_ms,
                               uint8_t *dst, uint32_t dst_len,
                               struct wgp_result_v2 *result);

/* After validation, processes now. Writes [16, 272) only on 0.
 * status: non-NULL, abi 2. See §13.4. */
int32_t wireguard_pmtu_status_v2(wireguard_pmtu_v1 *ctx, struct wgp_u64 now_ms,
                                 struct wgp_status_v2 *status);

/* v2-created context only (else -10). update: non-NULL, abi 2. credential:
 * non-NULL iff (update->update_mask & WGP_SEC_UPDATE_CREDENTIAL), abi 2,
 * otherwise NULL. Pre-admission rejection preserves state and time. Admitted
 * calls process time and may finish unavailable (-11). No result record;
 * poll_v2 returns cancellations of unsent outputs only. See §13.4. */
int32_t wireguard_pmtu_secondary_v2(wireguard_pmtu_v1 *ctx,
                                    const struct wgp_secondary_v2 *update,
                                    const struct wgp_credential_v2 *credential,
                                    struct wgp_u64 now_ms);

/* v2-created context with WGP_HINT_HOST_REPORTS (else -10). hint: non-NULL,
 * abi 2. quote: NULL iff quote_len == 0; quote_len <= 1280. Returns 0 for
 * normal validated dispatch, 1 for classifier rejection after entry, -11
 * for admitted deadline overflow or an entry stop, and the applicable
 * pre-entry validation code otherwise. Normal dispatch includes eligible
 * attached Error observation with either retry state. No result record.
 * See §§11.3, 13.4. */
int32_t wireguard_pmtu_hint_v2(wireguard_pmtu_v1 *ctx,
                               const struct wgp_hint_v2 *hint,
                               const uint8_t *quote, uint32_t quote_len,
                               struct wgp_u64 now_ms);
```

Return namespace uses the assigned v1 numbers 0, 1, 2 and -1 … -14. §13.4 defines output per function and phase. R3 §7/§9 governs host ownership:
- every network output's bytes are host-owned until Sent, a terminal outcome, kind-6 cancellation or the local deadline;
- one `event_v1` completion per attempt; full Sent is terminal for host ownership.

Old callers: a binary built against the base (cec3ec3) header only links the nine v1 symbols plus the legacy calls, and sees unchanged behavior on contexts it creates.

## 14. Rust API, versioning and 7.0 test reachability

- New variants and fields on exhaustive public enums/structs are breaking. That is acceptable only while 0.9.0 is unpublished (D-REL); otherwise a new minor. `#[non_exhaustive]` is D-REL2.

### 14.1 Per-tier test construction (D2-R2) [PROPOSED T7-REACH]

Mechanism: one private, test-only constructor `Controller::new_for_tier_tests(config, epoch_nonce, allowed: TestTiers)`.
- It is declared `#[cfg(test)] pub(super)` in `pmtu/controller.rs`, so it is absent from every non-test build.
- `TestTiers` is a `#[cfg(test)]` set that the constructor checks against `Config.secondary`'s tier, panicking otherwise.
- The constant `TEST_ONLY_TIERS: TestTiers` is the only place listing which tiers may still bypass the public refusal.
- The public `Controller::new` refuses a secondary tier until that tier's enabling stage. Every door (UAPI, owner, FFI) refuses it too.
- The bypass, `TestTiers` and `TEST_ONLY_TIERS` are the test-only symbols. The I/R receipt constructors remain library-private as in the accepted `VerifiedAck` pattern; crate tests can use them, while production matcher callers are gated by stage. The hint constructor is library-private and available to the pure classifier in both build kinds from 7.0. The public controller accepts only validated evidence values.


The tier stays in `TEST_ONLY_TIERS` until its runtime adapter is authorized. Once it is removed, the tier's tests are routed through `Controller::new`. **No test is deleted, ignored, skipped or replaced by a vacuous refusal.** Each moves constructor, unchanged in assertions.

| Stage | `TEST_ONLY_TIERS` | Public `Controller::new` | Doors (UAPI / owner / FFI) | Representative required tests and constructor |
| --- | --- | --- | --- | --- |
| 7.0 | {I, R} | refuses I and R under every policy (stage gating, §9.4a) | refuse I and R under every policy | `secondary_evidence_table_i`, `secondary_tr1_i_readiness_to_base` (test-only); `secondary_evidence_table_r`, `secondary_tr1r_r_readiness_to_base` (test-only); `public_constructor_refuses_i`, `public_constructor_refuses_r`, `uapi_refuses_secondary`, `ffi_v1_cannot_express_secondary` (public); the pure hint core tests `hint_hv*`, `hint_ring_*`, `hint_eval_order_*` and the §11.3 row tests (IR-3); the §9.4b update tests `secondary_update_su1_*`…`secondary_update_su8_*` (I/R cases through `new_for_tier_tests`, D6-R1) and the CAP-CARRY tests `secondary_update_carries_reduced_cap_task7_states`, `l1_synchronizes_recovery_cap`, `l_entry_respects_l_hint_cap`, `inv_rc_holds_after_every_transition` (D7-R1) |
| 7.L | {I, R} | unchanged | unchanged | as 7.0, plus the Linux error-queue, socket-lifecycle and Device wiring tests (`device_hints_*`, `pmtu_hints_*`, `task7_l_*`; no secondary needed) |
| 7.I | {R} | **accepts I** (preferred active; disabled inert; required refused, per §9.4a); refuses R under every policy | UAPI/owner accept I, refuse R; FFI unchanged (refuses) | `secondary_evidence_table_i`, `secondary_tr1_i_readiness_to_base` → **public constructor**; `secondary_evidence_table_r`, `secondary_tr1r_r_readiness_to_base`, `secondary_tr*_r_*` → **still test-only, still asserted**; `public_constructor_accepts_i`, `public_constructor_refuses_r`, `uapi_accepts_echo`, `uapi_refuses_responder` |
| 7.R | {} (constructor and set removed) | accepts I and R per §9.4a | UAPI/owner accept I and R; FFI unchanged | every R test → public constructor; `public_constructor_accepts_r`, `uapi_accepts_responder` |
| 7.F | {} | unchanged | FFI `create_v2`/`secondary_v2` accept the Device-accepted tiers (§9.4a) | `pmtu_ffi_create_v2_*` |

| Stage | Test construction / pure hint core | Authorized ordinary producers and reachable input | Future evidence gate |
| --- | --- | --- | --- |
| 7.0 | Bypass {I,R}; crate fixture receipt construction; same pure classifier and restricted hint constructor in both build kinds | Ordinary classifier is compiled; no acquisition caller. Neither I nor R has a runtime receipt path. | Source and external privacy checks; pure row/classification tests, ordinary build and door refusals. |
| 7.L | {I,R}; same pure core | Qualified connected Device error queue → plain report → classifier → validated event → controller. I/R remain closed. | Ordinary Device build and adapter/lifecycle evidence with unchanged pure core, Q-L1–8. |
| 7.I | {R}; I tests use public controller | The I matcher on authenticated, AllowedIPs-validated Device receive; Device hint acquisition is present if 7.L was accepted. R runtime receipt construction stays closed. | I source/door gates, privacy and authorized Device capture. |
| 7.R | Bypass and tier set removed; I/R tests use public controller | Device R matcher adds authenticated request-bound ACK input. Carry forward previously accepted Device paths. | R source/door gates, privacy and authorized Device capture with test responder. |
| 7.F | No bypass; same pure core | Only authorized Device-accepted features through v2 host doors. Each authorized I/R input passes the relevant library matcher; host hints require accepted 7.L and enter the same classifier. | v2 provenance, receipt, phase/byte, layout/symbol and compatibility gates. |

Stage removal rule:
- 7.I removes I from `TEST_ONLY_TIERS`.
- 7.R deletes `new_for_tier_tests`, `TestTiers` and `TEST_ONLY_TIERS` together.

A source gate in each stage plan checks:
- the constant's contents;
- that every use or definition of `new_for_tier_tests`, `TestTiers` and `TEST_ONLY_TIERS` is inside `#[cfg(test)]` code, with no source matches from 7.R onward;
- ordinary availability and private visibility of `classify_size_hint` and `ValidatedHint::new`, plus their callers and the stage-specific direct matcher/constructor call sites for `VerifiedEchoReply`/`VerifiedResponderReply`;
- external `compile_fail` doctests for each type's literal and constructor. Check separately that the type imports successfully and the expected failure is privacy, not a missing type or disabled core. The 7.L ordinary build must show that qualified Device input reaches the unchanged core.

An R responder adapter (`pmtu/responder.rs`, its claim filter and UAPI keys) does not exist before 7.R. 7.I adds no R runtime path.

## 15. Vectors

The S1-D1 vectors (I-V1..I-V3, R-K, R-V1, R-V2) and the S1-D2 sections (`size_domain`, `max_s4_accepted`, `boundary_cases`, `layouts`) are carried over unchanged in S1-D6.

S1-D6 **adds** three offline sections, so the calculator, output and checker hashes change:
- `padded_receive` (IR-4): padded I/R carriers, aligned/unaligned/truncated/invalid-length cases, IPv4 and IPv6;
- `correlation_fixtures` (IR-1): synthetic shaped-prefix entries, coverage and equality facts, expected grades for HV-14..HV-20;
- `hint_bounds` (IR-5): `grid_floor`/`sb_raw` arithmetic for HE-2b, HE-13c, HE-24 and HE-25, plus the boundary fixture HB-next-grid (`sb_raw` 1451: delivered 1448 is kept, delivered 1456, the next grid point, is a contradiction).

All values are test-only.

Negative examples:
- I: payload or filler byte flipped; L±1; identifier/sequence ±1; wrong source; IHL 6; MF=1; IPv6 Fragment header; bad checksums; old-session decrypt; duplicate; reply before Sent with later acceptance; user ping (not claimed); echo request from the target (not claimed).
- R: tag_req bit flip (service drops); nonzero filler or flags; payload_len ≠ received; wrong inner_len; replay (RP cases); wrong key_id/epoch/nonce/sequence/request_tag; received_len ≠ Q; ACK length 143/145; bad UDP checksum; ACK after a credential change; wrong port (not claimed).

## 16. Hint/R3 consistency notes

- No hint creates or refreshes confirmed delivery, extends a lease, demand or handoff, counts as activity, starts a handshake, or raises a cap.
- Removing a hint, expiring a bound, a same-path invalidation or disabling hints never raises the operational cap by itself.

## 17. Differences from R3 and earlier vocabulary

| Item | R3 / plan | This draft (S1-D13) | Status |
| --- | --- | --- | --- |
| Accelerated base failure (B1) | R3 §8: ordinary attempts and the inherited legal Floor successor | A Matched live Base report with floor ≤ raw < target accelerates only the legal IPv4 successor (`recovery_cap > floor`, floor ≥ mandatory); otherwise B2 TIGHTEN keeps the live attempt. No synthetic timeout, attempt, outage step or contradiction. | **PROPOSED H-ACCEL-B / H-TABLE**; equality remains the project choice, H-ACCEL-F is independent. |
| Accelerated floor failure (F1) | R3 §8 | Not recommended: every applicable input is below MIN (M0 applies). Only alternative H-ACCEL-F would make one report terminal. | **Owner policy beyond the RFC guidance** if chosen; unapproved |
| Below-minimum reports (M0) | — | Observation only in every state, for Matched and FlowOnly | **PROPOSED H-MIN** (RFC 8899 §4.6.2 "ought to be discarded") |
| Search completion from a report (S2, H-COMPLETE) | R3 completion sets the raise deadline | Ordinary completion bookkeeping with a checked `RD` when S2 completes a search | **PROPOSED H-COMPLETE**; separate from the S3 due pull |
| Error observation (X1) | Controller Error and a latched owner stop are distinct | Eligible attached Error observes with either retry state, preserving the optional retry and post-entry bound | **PROPOSED H-TABLE**, D11-R1 |
| FlowOnly due pull (S3) | R3 stores due separately from expiry | One guarded earlier due per live lease with no pending confirmation. A retained upward candidate still gates issuance. | **PROPOSED H-TABLE**, D11-R2 |
| Hint deadline overflow | R3 §3 time-addition overflow produces unavailable | Keep entry/classification effects; preflight row additions, publish no failed triple, surface controller Error and code-only −11 while retaining the current status reason | **PROPOSED H-TIME**, §§10.4–13.4 |
| Secondary configuration update | R3 §3 same-path evidence invalidation; cec3ec3 `change()` | Same committed state transition and E-first restart, with CAP-CARRY and v2 preflight for both generation increments. Exhaustion rejection precedes clock/ownership effects; admitted time overflow follows R3 unavailable handling. | **PROPOSED ABI-UPDATE / ABI-PREC / CAP-CARRY**, §9.4b and §13.4. |
| Candidate cap for secondary probes (SZ-CAPS, O-11) | R3 §6/§9 reserve the one-call candidate cap for PROBE | `SecondaryProbe` requests also use `candidate_u` | **PROPOSED SZ-CAPS** difference; owner approval needed |
| Direct `zeroize` dependency (D-ZERO-a) | accepted base lock `581bb6be…` | One manifest line plus one lock edge from 7.I; a new notice-policy digest | **PROPOSED D-ZERO**; the repository is unchanged in Phase A |
| Secondary settings under disabled policy | R3 §9: policy 0 creates no attachment | Validate, then inert at every boundary (§9.4a) | consistent; D-SEL3 |
| E capability retry on rekey while a secondary is active | R3 §5: retry on session restart (cec3ec3 `session_changed` does) | Branch S: not on plain rekey | **Exception D-SEL2, unapproved.** Default Branch R follows R3. |
| Resend after async-error-preempted send | R3 §7: resend only after definite WouldBlock | Recommended: no resend (R3-literal) | Alternative D-H6b would be an exception |
| v1 results on v2 contexts | R3 §9: new values only in a new version | Versioned v2 I/O; v1 result calls refused on v2 contexts | No exception needed. D-ABI2 alternative would be one. |
| Plan event names | `VerifiedResponderReply`, `VerifiedEchoReply`, `ValidatedSizeHint` | `EchoReply`/`ResponderReply`/`Hint` variants carrying the verified types | naming |
| "Fair round robin" | R3 §8 wording | Accepted Task 6 FCFS queue | accepted in Task 6 |
| PTB → cap | design: hints may lower the ceiling | E/R/I: recover + search bound only. L: D-H3a cap. Optional D-H1 clamp. | consistent with RFC 8899 §4.6.2 |
| Readiness state | — | new internal `Readiness` state, reported as v1 `capability` (1) | v2 adds `secondary_outcome` |
| v2 Sent retirement | cec3ec3 owner emits kind 6 only for host-owned Ready/Blocked outputs | Preserve unsent-only delivery. Task 7 hint and secondary invalidations explicitly retire fully Sent live requests. The V2-09 assertion changes to a timely otherwise eligible receipt being ignored and bounded replacement. | **PROPOSED ABI-RETIRE / V2-HOST**; owner alternative is a new v2-only retirement notice. |
| v2 call boundary | v1 create clears out before checking overlap; v1 size errors are -1 | v2 create initializes the disjoint output at the structural boundary. v2 preserves -1 for size and pins structural-before-semantic precedence and admission effects. Output headers and zero tails are caller inputs, and the known output body is initialized only by the publisher. | **PROPOSED ABI-PREC / ABI-DECL**; no v1 change. |

## 18. Approval record

Owner approval: **absent** for every [PROPOSED] item and for D-SEL2. Approval must record this document's SHA-256, the approved decision IDs, any exceptions, and the owner message and date. Then a documentation-only commit of the companion spec (proposed `docs/superpowers/specs/2026-11-12-dplpmtud-secondary-contract.md`) descending from cec3ec3 with R3 unchanged. Coding needs a separate authorization naming one stage and its base.
