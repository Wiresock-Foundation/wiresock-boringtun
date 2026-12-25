# DPLPMTUD inner-packet helper

Status: crate-private implementation of DPLPMTUD plan Task 3 under the approved R3 contract. The helpers run only for opted-in peers and contexts: the Linux Device owner (Task 4, [DPLPMTUD_DEVICE.md](DPLPMTUD_DEVICE.md)) and the owning C API (Task 5, [DPLPMTUD_FFI.md](DPLPMTUD_FFI.md)) call them. Paths that are not opted in behave as before. The measured scope is in [DPLPMTUD_QUALIFICATION.md](DPLPMTUD_QUALIFICATION.md); no other platform qualification is claimed.

The Task 7 secondaries (the configured echo and the configured responder, [DPLPMTUD_DEVICE.md](DPLPMTUD_DEVICE.md)) do not use these helpers. They build their own inner packets (`pmtu::echo`, `pmtu::responder`), which are never classified, fragmented or answered with feedback, and take from this module's owner only the feedback source address as the inner source.

## Components

| Item | Location | Role |
| --- | --- | --- |
| `classify_inner` | `boringtun/src/pmtu/inner.rs` | Size class of one valid inner packet against the effective inner MPS |
| `make_feedback` | same | One ICMP fragmentation-needed or ICMPv6 Packet Too Big packet, or an explicit suppression |
| `FeedbackLimiter`, `SharedFeedbackLimiter` | same | Caller-owned per-peer and process-wide token buckets |
| `Ipv4Fragmenter` | same | Owned one-fragment-at-a-time cursor for DF=0 IPv4 |
| `inject_feedback`, `FeedbackSink` | `boringtun/src/device/inner_mtu.rs` | Thin TUN write of generated feedback, with an honest write outcome |

The portable module is compiled without the `device` feature and has no Device, Unix or TUN dependency, so a Windows FFI owner can reuse it. It has no public Rust API or C entrypoint, no unsafe code, clock, thread, socket, address enumeration or hidden process state. Diagnostics (`Debug`) report lengths, counts and reasons only: no packet bytes, quotes or addresses.

## Inputs and units

`allowed` is an `InnerIpBytes`: the complete effective inner IP MPS that the owner has already derived from U through the current serializer and profile arithmetic. It is not U and not the outer UDP ceiling; the helper subtracts no outer or transport header a second time. Accepted limits are 1..=65535; zero is refused, never unbounded, and larger values are refused rather than truncated into a 16-bit MTU field. IPv4 needs an MPS of at least 68 (RFC 791: a 60-byte header plus 8 bytes); a smaller value is `InvalidLimit`.

Packets are validated before any read: exact declared length against the supplied bytes, IPv4 IHL, header checksum, option framing, the reserved flag, non-final fragment alignment and the 65535-byte datagram end; IPv6 base length. A zero IPv6 payload length followed by bytes is reported as an unsupported jumbogram representation; a bare 40-byte header is a valid empty packet. There is no reassembly, offload, GSO or partial-checksum interpretation, and existing tunnel calls keep their own, looser checks.

## Classification

`InnerDisposition` is one of `Fits` (length equal to the MPS fits), `Ipv4FragmentationRequired` (DF=0), `Ipv4DfDenied` (DF=1), `Ipv6TooBig` (MPS at least 1280) or `Ipv6PathUnsupported` (any IPv6 packet, fitting or not, while the MPS is below 1280). A classification is a size fact only. It does not grant controller readiness, required-mode permission or delivery; the owner must still honor the controller before sending a fitting packet or a fragment.

## Source feedback

`make_feedback` writes only the reported prefix of `dst`, never modifies the original and leaves the destination tail untouched.

- IPv4 DF=1: ICMP type 3 code 4 (RFC 792, RFC 1191 section 4) from the owner's local IPv4 source to the original source. 20-byte header, TOS 0xc0 (precedence 6, normal TOS, RFC 1812 4.3.2.5), TTL 64, atomic (DF=1, MF=0, fragment offset 0, identification 0; see below); unused high half zero and the effective MPS in the low 16 bits; the original quoted unchanged up to 548 bytes so the packet is at most 576 bytes (RFC 1812 4.3.2.3). Both checksums are computed.
- IPv6 at MPS 1280 or more: ICMPv6 type 2 code 0 (RFC 4443 section 3.2) from the owner's local IPv6 source, hop limit 64, traffic class and flow label zero, 32-bit MTU, pseudo-header checksum (section 2.3), quote up to 1232 bytes so the packet is at most 1280 bytes. Forwarded IPv6 is never fragmented.
- Below MPS 1280, IPv6 gets `Ipv6PathUnsupported`: no small-MTU PTB, no IPv6 fragments, no TUN MTU change.
- DF=0 IPv4 and fitting packets get `NotApplicable`; in particular a canceled DF=0 drain never produces fabricated fragmentation-needed feedback.

### IPv4 feedback identification and fragmentation

Generated IPv4 feedback is an atomic datagram in the sense of RFC 6864 section 4: DF=1, MF=0 and fragment offset 0. Every generated message for the same source, destination and protocol, from one peer or from many, is therefore a complete datagram that no conforming hop fragments (section 4.3) and no receiver reassembles with another, so parts of two messages can never combine under one reassembly key. The identification of an atomic datagram may be any value (section 4.1); the helper writes 0 and keeps no identification state, so there is no counter, wrap, lifetime or reset to own, and refusals, suppression, rate limiting and short storage cannot advance anything.

A stateful identification allocator for DF=0 feedback was not chosen. RFC 6864 section 4.3 requires uniqueness per source, destination and protocol within the maximum datagram lifetime, but the feedback source is a local host address that the host's own ICMP and any other process or tunnel instance may also use toward the same destination. An allocator inside this helper could only order its own messages and could not establish that uniqueness without an operating-system identification service.

Limits and owner obligations:

- A return hop toward the original source whose MTU is smaller than the message (at most 576 bytes; 28 bytes plus the quote) drops it rather than fragmenting it, and nothing reports that loss. RFC 1812 4.3.2.3 bounds the quote, not the return path; delivery is not claimed for any path.
- The required quote is not shortened to fit an unknown return path. An owner that knows a smaller return path may decline to inject, but must not rewrite DF, the identification or the length of a generated message.
- This policy covers generated feedback only. Original application packets keep their own DF, identification and fragmentation (`Ipv4Fragmenter` preserves them).
- IPv6 feedback is unaffected: IPv6 is never fragmented in flight, and the PTB carries no identification.

Suppression is protocol-specific and explicit (`Suppression`):

- IPv4 (RFC 1812 4.3.2.7, 5.3.7): noninitial fragments, without reading their payload as ICMP; ICMP errors (types 3, 4, 5, 11, 12) and unknown ICMP types, while echo, timestamp, information, address mask, router discovery and extended echo are answered; sources in network 0 or 127, multicast or class E (which includes 255.255.255.255); limited broadcast and multicast destinations.
- IPv6 (RFC 4443 2.4(e)): ICMPv6 errors (type below 128) and redirects (137); unspecified, loopback or multicast sources. The PTB exception applies: a multicast destination and link-layer multicast or broadcast delivery do not suppress. A bounded extension-header walk (at most eight headers; hop-by-hop only first; AH in 4-byte units; ESP and no-next-header end the walk) finds the upper layer. A noninitial fragment is suppressed conservatively because its upper-layer type is unknown. A hop-by-hop header out of place, more than eight headers, experimental headers 253/254 or an ICMPv6 header with no type byte give `Ineligible`. The walk returns `Malformed(Ipv6ExtensionChain)`, with no feedback and no token charge, for a header running past the packet; an AH shorter than its 12 fixed bytes or not a multiple of 8 bytes (RFC 4302 sections 2-2.2); a Hop-by-Hop or Destination Options header whose option framing leaves the header (Pad1 is one byte, every other option needs its length byte and data inside the header; RFC 8200 section 4.2); and a fragment with M set whose data after the Fragment header is not a multiple of 8 bytes (RFC 8200 section 4.5). Option types, AH contents and reserved fields are not interpreted, and nothing is reassembled or answered with Parameter Problem.

### Owner-supplied context

`FeedbackContext` carries facts that cannot be inferred from bytes. `None` means unknown and suppresses wherever the fact matters (`UnknownHostFact`); nothing is guessed from a remote destination.

| Field | Owner must establish |
| --- | --- |
| `local_ipv4`, `local_ipv6` | A unicast address of that family actually assigned to the local interface the feedback re-enters, routable and correctly scoped toward the original source (RFC 1812 4.3.2.4, RFC 4443 2.2). Missing or wrong-family: `NoLocalSource`; unspecified, loopback, multicast or class E: `InvalidLocalSource`. No remote router identity is ever invented. |
| `link_layer` | How the triggering packet arrived. An L3 tunnel interface reports `Unicast`. Consulted for IPv4 only. |
| `ipv4_directed_broadcast_destination` | Whether the IPv4 destination is a directed broadcast on a locally known prefix. IPv4 only. |
| `source_not_unique` | Whether the original source is an IPv4 directed broadcast or a known IPv6 anycast address. |

These are internal preconditions, not new C record fields. The approved `wgp_inner_v1` record carries only local addresses and their validity flags, so a Task 5 owner either derives the remaining facts itself (for example, `Unicast` and no directed broadcast on a point-to-point tunnel) or leaves them unknown and accepts the conservative suppression; it does not invent new ABI flags.

### Rate limits

Per peer 10 generated packets per second with a burst of 10 (one token per 100 ms); process-wide 100 per second with a burst of 100 (one token per 10 ms). Time is the caller's explicit `MonotonicMillis`; same-time calls earn nothing, a regressing clock earns nothing and does not move the reference, large gaps refill only to the burst, and all arithmetic is checked. One peer bucket serves all of that peer's source addresses, so changing the source cannot reset admission without an unbounded address map. The shared limiter must be one object reused across peers. Admission is atomic: malformed input, suppression and short storage spend nothing; a generated packet spends one token in each bucket only after it has been written. Generation is not injection, and a failed injection does not refund tokens or trigger a retry.

## IPv4 fragmentation

`Ipv4Fragmenter::new(packet, allowed, path)` takes ownership of one validated DF=0 IPv4 packet (at most 65535 bytes) and captures the cap and a nonzero path token. Refusal returns the same allocation, unchanged, in `FragmentInitError` with the reason (`InvalidLimit`, `InvalidPath`, `Malformed`, `NotFragmentable` with the actual disposition, or `TooManyFragments`). No other buffer is allocated.

`next_fragment` writes at most one fragment per call (RFC 791): the first carries the original header and every option; later fragments carry only copy-flagged options, zero-padded to a 4-byte boundary. Identification, addresses, protocol, TOS and TTL are preserved, non-final payloads are multiples of 8, the original fragment offset and MF are honored when refragmenting a fragment, and every header checksum is recomputed. Fragment counts are bounded by 8192 (under the accepted limit domain the worst case is 8185). Short storage returns `DestinationTooSmall` and the same fragment on retry.

Any later cap or path difference, larger or smaller, terminates the cursor and returns `FragmentStep::Canceled` with the original packet and the number of fragments the helper had emitted (not a delivery count). Cancellation is terminal and idempotent: the original is transferred exactly once, later calls return `Terminated` and nothing is replayed. A completed drain releases the original. No fragment queue exists.

## Thin Device injection

`inject_feedback(sink, packet)` routes a generated packet to `write4` or `write6` by its version nibble, once, and reports `Injected` only for an exact complete count. Linux TUN writes count IP bytes; Darwin `sendmsg` counts the 4-byte address-family prefix as well, which the sink reports and the helper removes. Zero, short, prefix-only or inconsistent counts are `Incomplete` with the raw count and normalized IP bytes; they are not delivered and are not retried. Darwin normalization is tested with a fake sink only; Darwin runtime behavior is not qualified.

## Duties of the future owners

- Compute the per-peer effective inner MPS before encryption, recheck it before every encryption and send, and never truncate.
- Before accepting an oversized original, reserve its copy in the process-wide 8 MiB retained-inner pool (R3 section 9); refusal before acceptance is backpressure with `input_consumed=0`. Keep at most one bounded original copy and one fragmenter per peer; release the reservation when the cursor completes or the canceled original is dropped.
- Encrypt each fragment immediately, as an ordinary output with its own completion handle; cancel any unsent oversized ciphertext on a cap or path change and report R3 `partial_drop` (reason 18) with `input_consumed=1` for the original write, never replaying emitted fragments.
- After cancellation, call `make_feedback` on the returned original if feedback is wanted; it decides eligibility. Then release the original.
- Supply truthful `FeedbackContext` facts and one shared limiter, inject feedback toward the source and report injection separately from generation.
- Treat no feedback, fragment preparation or injection outcome as `RealTraffic { accepted: true }`, delivery evidence or path evidence, and honor required-mode permission before sending a fitting packet or fragment.
- Never log plaintext or packet contents.
