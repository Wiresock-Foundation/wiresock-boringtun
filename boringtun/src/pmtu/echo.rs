// Copyright (c) 2026 Vadim Smirnov (doing business as WireSock). All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

//! Tier I: a configured inner ICMP echo (stage 7.I, contract sections 4-7).
//!
//! Pure functions only -- no socket, clock or entropy source of its own:
//! - [`write_request`] builds the one inner IPv4 or IPv6 echo request of an
//!   exact length L (section 4.2 headers, section 7.2 payload);
//! - [`delimit`] finds the inner packet X inside an authenticated transport
//!   plaintext (section 5.1a); trailing transport padding is never read;
//! - [`pre_claim`] is the stateless structural predicate that reserves the
//!   section 6.1 discriminators of both secondary tiers (the responder's ACK,
//!   [`super::responder`], is the UDP one) and applies the section 6.4/6.5
//!   fragment rules;
//! - [`match_echo_reply`] is the section 7.3 matcher and the only runtime
//!   caller of [`VerifiedEchoReply::new`]. The Device calls it only after the
//!   reply was authenticated, replay-checked and its source found inside the
//!   peer's AllowedIPs.
//!
//! The payload is `"BTPMTUI1" | sequence (u64 LE) | nonce (16) | filler`,
//! where filler block i is `HMAC-SHA256(K_fill, "BTPMTUD I1 filler" | nonce |
//! u32le(i))`. An exact echo therefore shows the full request reached the
//! target; the filler is regenerated block by block when a reply is checked.

// The runtime caller is the Linux Device adapter; other builds keep the
// pure functions for their tests.
#![cfg_attr(not(all(feature = "device", target_os = "linux")), allow(dead_code))]

use super::responder::AckReservation;
use super::secret::FillKey;
use super::*;
use ring::hmac;
use std::convert::TryFrom;
use std::fmt;
use std::net::IpAddr;

/// Stand-in for nonce bytes, which never reach formatted output.
struct Redacted;
impl fmt::Debug for Redacted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

/// The first eight payload bytes of every request and reply.
pub(crate) const MAGIC: [u8; 8] = *b"BTPMTUI1";
const FILLER_LABEL: &[u8] = b"BTPMTUD I1 filler";
/// Magic, sequence and nonce: the smallest payload (P >= 32).
pub(crate) const MIN_PAYLOAD: usize = 32;
const V4_HEADER: usize = 20;
const V6_HEADER: usize = 40;
const ICMP_HEADER: usize = 8;
const FRAGMENT_HEADER: usize = 8;
const ICMP: u8 = 1;
const ICMPV6: u8 = 58;
const UDP: u8 = 17;
const IPV6_FRAGMENT: u8 = 44;
const BLOCK: usize = 32;

/// IP plus ICMP header bytes of a request of `family`.
pub(crate) fn overhead(family: Family) -> usize {
    match family {
        Family::Ipv4 => V4_HEADER + ICMP_HEADER,
        Family::Ipv6 => V6_HEADER + ICMP_HEADER,
    }
}

/// The smallest inner request length L (60 for IPv4, 80 for IPv6).
pub(crate) fn min_inner(family: Family) -> usize {
    overhead(family) + MIN_PAYLOAD
}

pub(crate) fn family_of(addr: IpAddr) -> Family {
    match addr {
        IpAddr::V4(_) => Family::Ipv4,
        IpAddr::V6(_) => Family::Ipv6,
    }
}

/// The configured inner endpoints: our TUN source and the echo target, one
/// family.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct EchoFlow {
    source: IpAddr,
    target: IpAddr,
}

impl EchoFlow {
    pub(crate) fn new(source: IpAddr, target: IpAddr) -> Option<Self> {
        (family_of(source) == family_of(target) && source != target)
            .then_some(Self { source, target })
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn source(self) -> IpAddr {
        self.source
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn target(self) -> IpAddr {
        self.target
    }

    pub(crate) fn family(self) -> Family {
        family_of(self.target)
    }
}

/// One adapter epoch: the nonzero ICMP identifier and the filler key. A new
/// epoch is drawn with every evidence-generation change (section 6.2).
pub(crate) struct EchoEpoch {
    identifier: u16,
    key: FillKey,
}

impl EchoEpoch {
    /// `None` for a zero identifier: every epoch's identifier is nonzero.
    /// The key wrapper is moved in, never copied out of.
    pub(crate) fn new(identifier: u16, key: FillKey) -> Option<Self> {
        (identifier != 0).then_some(Self { identifier, key })
    }

    /// Draw a fresh epoch from `fill` (contract section 6.2): the identifier
    /// first -- a zero draw is refused, not redrawn, before any key byte
    /// exists -- then the key, straight into its wiped storage
    /// ([`FillKey::draw`]). `None` on any failure, a partial one included;
    /// nothing drawn survives it.
    pub(crate) fn draw<E>(mut fill: impl FnMut(&mut [u8]) -> Result<(), E>) -> Option<Self> {
        let mut id = [0u8; 2];
        fill(&mut id).ok()?;
        let identifier = u16::from_be_bytes(id);
        if identifier == 0 {
            return None;
        }
        let key = FillKey::draw(|k| fill(k)).ok()?;
        Self::new(identifier, key)
    }

    pub(crate) fn identifier(&self) -> u16 {
        self.identifier
    }

    #[cfg(test)]
    pub(crate) fn key(&self) -> &FillKey {
        &self.key
    }

    fn hmac_key(&self) -> hmac::Key {
        hmac::Key::new(hmac::HMAC_SHA256, self.key.bytes())
    }
}

impl fmt::Debug for EchoEpoch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EchoEpoch")
            .field("identifier", &self.identifier)
            .field("key", &self.key)
            .finish()
    }
}

/// The fields one serialized request fixed: what its reply must repeat.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct EchoRequest {
    pub(crate) flow: EchoFlow,
    pub(crate) identifier: u16,
    pub(crate) sequence: u64,
    pub(crate) nonce: [u8; 16],
    pub(crate) len: usize,
}

impl fmt::Debug for EchoRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EchoRequest")
            .field("flow", &self.flow)
            .field("identifier", &self.identifier)
            .field("sequence", &self.sequence)
            .field("nonce", &Redacted)
            .field("len", &self.len)
            .finish()
    }
}

/// Why a request could not be written. Each refusal precedes any byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EchoError {
    /// L below the family minimum or above what the header can express.
    Size,
    /// A zero sequence or nonce.
    Identity,
}

/// One's-complement Internet checksum of `chunks`, as one byte stream.
pub(crate) fn checksum(chunks: &[&[u8]]) -> u16 {
    let mut sum = 0u32;
    let mut odd: Option<u8> = None;
    for chunk in chunks {
        for &b in *chunk {
            match odd.take() {
                Some(hi) => sum += u32::from(u16::from_be_bytes([hi, b])),
                None => odd = Some(b),
            }
        }
    }
    if let Some(hi) = odd {
        sum += u32::from(u16::from_be_bytes([hi, 0]));
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn v6_pseudo(src: &[u8; 16], dst: &[u8; 16], len: usize) -> [u8; 40] {
    let mut p = [0u8; 40];
    p[..16].copy_from_slice(src);
    p[16..32].copy_from_slice(dst);
    p[32..36].copy_from_slice(&(len as u32).to_be_bytes());
    p[39] = ICMPV6;
    p
}

/// Filler block `i`.
fn filler_block(key: &hmac::Key, nonce: &[u8; 16], i: u32) -> hmac::Tag {
    let mut ctx = hmac::Context::with_key(key);
    ctx.update(FILLER_LABEL);
    ctx.update(nonce);
    ctx.update(&i.to_le_bytes());
    ctx.sign()
}

/// Write the filler for `nonce` into `out`.
fn fill(key: &hmac::Key, nonce: &[u8; 16], out: &mut [u8]) {
    for (i, chunk) in out.chunks_mut(BLOCK).enumerate() {
        let tag = filler_block(key, nonce, i as u32);
        chunk.copy_from_slice(&tag.as_ref()[..chunk.len()]);
    }
}

/// Whether `got` is the filler for `nonce`, checked in 32-byte blocks.
fn filler_matches(key: &hmac::Key, nonce: &[u8; 16], got: &[u8]) -> bool {
    got.chunks(BLOCK).enumerate().all(|(i, chunk)| {
        let tag = filler_block(key, nonce, i as u32);
        tag.as_ref()[..chunk.len()] == *chunk
    })
}

/// Build the one echo request of length `dst.len()` = L.
pub(crate) fn write_request(
    epoch: &EchoEpoch,
    flow: EchoFlow,
    sequence: u64,
    nonce: [u8; 16],
    dst: &mut [u8],
) -> Result<EchoRequest, EchoError> {
    let len = dst.len();
    let family = flow.family();
    if len < min_inner(family) || len > usize::from(u16::MAX) {
        return Err(EchoError::Size);
    }
    if sequence == 0 || nonce == [0; 16] {
        return Err(EchoError::Identity);
    }
    let ip = match family {
        Family::Ipv4 => V4_HEADER,
        Family::Ipv6 => V6_HEADER,
    };
    let (header, icmp) = dst.split_at_mut(ip);
    let (icmp_header, payload) = icmp.split_at_mut(ICMP_HEADER);
    payload[..8].copy_from_slice(&MAGIC);
    payload[8..16].copy_from_slice(&sequence.to_le_bytes());
    payload[16..32].copy_from_slice(&nonce);
    fill(&epoch.hmac_key(), &nonce, &mut payload[MIN_PAYLOAD..]);
    icmp_header[0] = match family {
        Family::Ipv4 => 8,
        Family::Ipv6 => 128,
    };
    icmp_header[1] = 0;
    icmp_header[2..4].copy_from_slice(&[0, 0]);
    icmp_header[4..6].copy_from_slice(&epoch.identifier.to_be_bytes());
    icmp_header[6..8].copy_from_slice(&(sequence as u16).to_be_bytes());
    match (flow.source, flow.target) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            header[0] = 0x45;
            header[1] = 0;
            header[2..4].copy_from_slice(&(len as u16).to_be_bytes());
            header[4..6].copy_from_slice(&[0, 0]);
            header[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
            header[8] = 64;
            header[9] = ICMP;
            header[10..12].copy_from_slice(&[0, 0]);
            header[12..16].copy_from_slice(&src.octets());
            header[16..20].copy_from_slice(&dst.octets());
            let c = checksum(&[header]);
            header[10..12].copy_from_slice(&c.to_be_bytes());
            let c = checksum(&[icmp_header, payload]);
            icmp_header[2..4].copy_from_slice(&c.to_be_bytes());
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            header[..4].copy_from_slice(&[0x60, 0, 0, 0]);
            header[4..6].copy_from_slice(&((len - V6_HEADER) as u16).to_be_bytes());
            header[6] = ICMPV6;
            header[7] = 64;
            header[8..24].copy_from_slice(&src.octets());
            header[24..40].copy_from_slice(&dst.octets());
            let pseudo = v6_pseudo(&src.octets(), &dst.octets(), len - V6_HEADER);
            let c = checksum(&[&pseudo, icmp_header, payload]);
            icmp_header[2..4].copy_from_slice(&c.to_be_bytes());
        }
        _ => unreachable!("EchoFlow holds one family"),
    }
    Ok(EchoRequest {
        flow,
        identifier: epoch.identifier,
        sequence,
        nonce,
        len,
    })
}

/// The delimited inner length `ip_len` of an authenticated transport
/// plaintext (section 5.1a), or `None` when its declared length is invalid:
/// IPv4 needs `20 <= IHL*4 <= total length <= carrier`, IPv6
/// `40 + payload length <= carrier`. Trailing bytes are padding.
pub(crate) fn delimit(carrier: &[u8]) -> Option<usize> {
    match carrier.first()? >> 4 {
        4 if carrier.len() >= V4_HEADER => {
            let ihl = usize::from(carrier[0] & 0x0f) * 4;
            let total = usize::from(u16::from_be_bytes([carrier[2], carrier[3]]));
            (V4_HEADER <= ihl && ihl <= total && total <= carrier.len()).then_some(total)
        }
        6 if carrier.len() >= V6_HEADER => {
            let total = V6_HEADER + usize::from(u16::from_be_bytes([carrier[4], carrier[5]]));
            (total <= carrier.len()).then_some(total)
        }
        _ => None,
    }
}

/// The one retained fragment-sink record of a peer (section 6.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FragmentSink {
    pub(crate) source: IpAddr,
    pub(crate) destination: IpAddr,
    pub(crate) protocol: u8,
    pub(crate) id: u32,
    /// Absolute expiry, ms.
    pub(crate) expires: u64,
}

/// One reserved discriminator: an epoch's flow and identifier. The current
/// epoch's has no expiry; a retained previous epoch's is claim-only until
/// its absolute expiry (section 6.2), which may belong to an old target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Reservation {
    pub(crate) flow: EchoFlow,
    pub(crate) identifier: u16,
    pub(crate) expires: Option<u64>,
}

impl Reservation {
    fn live(&self, now: u64) -> bool {
        self.expires.map_or(true, |e| now < e)
    }
}

/// The reserved discriminators of a configured secondary -- the current
/// epoch's and at most one retained previous epoch's, each of the tier that
/// epoch belongs to -- and the fragment sink.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ClaimFilter {
    /// Echo replies (tier I).
    pub(crate) reserved: [Option<Reservation>; 2],
    /// Responder ACKs (tier R).
    pub(crate) acks: [Option<AckReservation>; 2],
    pub(crate) sink: Option<FragmentSink>,
}

impl ClaimFilter {
    /// A filter reserving only `flow` with `identifier` (the current epoch).
    #[cfg(test)]
    pub(crate) fn current(flow: EchoFlow, identifier: u16) -> Self {
        Self {
            reserved: [
                Some(Reservation {
                    flow,
                    identifier,
                    expires: None,
                }),
                None,
            ],
            ..Self::default()
        }
    }

    fn sink_matches(
        &self,
        source: IpAddr,
        destination: IpAddr,
        protocol: u8,
        id: u32,
        now: u64,
    ) -> bool {
        self.sink.is_some_and(|s| {
            s.source == source
                && s.destination == destination
                && s.protocol == protocol
                && s.id == id
                && now < s.expires
        })
    }
}

/// What [`pre_claim`] reserved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Claim {
    /// An unfragmented echo reply or responder ACK carrying a reserved
    /// discriminator.
    Reply,
    /// A first fragment carrying it; consumed, it creates the sink record.
    FirstFragment {
        source: IpAddr,
        destination: IpAddr,
        protocol: u8,
        id: u32,
    },
    /// A non-initial fragment matching the live sink record.
    Fragment,
}

fn icmp_discriminator(icmp: &[u8], reply_type: u8, identifier: u16) -> bool {
    icmp.len() >= ICMP_HEADER + MAGIC.len()
        && icmp[0] == reply_type
        && icmp[1] == 0
        && u16::from_be_bytes([icmp[4], icmp[5]]) == identifier
        && icmp[ICMP_HEADER..ICMP_HEADER + MAGIC.len()] == MAGIC
}

/// The addresses, protocol, fragment identification, offset and More flag
/// of `x`, and where its transport header starts when it is an unfragmented
/// or first fragment carrying ICMP/ICMPv6 or UDP directly (after one Fragment
/// header for IPv6). `None` for anything else, including other extension
/// headers.
struct Shape {
    source: IpAddr,
    destination: IpAddr,
    protocol: u8,
    id: u32,
    offset: u16,
    more: bool,
    transport: usize,
}

fn shape(x: &[u8]) -> Option<Shape> {
    match x.first()? >> 4 {
        4 if x.len() >= V4_HEADER && matches!(x[9], ICMP | UDP) => {
            let frag = u16::from_be_bytes([x[6], x[7]]);
            let ihl = usize::from(x[0] & 0x0f) * 4;
            (ihl >= V4_HEADER).then(|| Shape {
                source: IpAddr::from([x[12], x[13], x[14], x[15]]),
                destination: IpAddr::from([x[16], x[17], x[18], x[19]]),
                protocol: x[9],
                id: u32::from(u16::from_be_bytes([x[4], x[5]])),
                offset: frag & 0x1fff,
                more: frag & 0x2000 != 0,
                transport: ihl,
            })
        }
        6 if x.len() >= V6_HEADER => {
            let source = IpAddr::from(<[u8; 16]>::try_from(&x[8..24]).ok()?);
            let destination = IpAddr::from(<[u8; 16]>::try_from(&x[24..40]).ok()?);
            match x[6] {
                ICMPV6 | UDP => Some(Shape {
                    source,
                    destination,
                    protocol: x[6],
                    id: 0,
                    offset: 0,
                    more: false,
                    transport: V6_HEADER,
                }),
                IPV6_FRAGMENT => {
                    let f = x.get(V6_HEADER..V6_HEADER + FRAGMENT_HEADER)?;
                    matches!(f[0], ICMPV6 | UDP)
                        .then(|| Shape {
                            source,
                            destination,
                            protocol: f[0],
                            id: u32::from_be_bytes([f[4], f[5], f[6], f[7]]),
                            offset: u16::from_be_bytes([f[2], f[3]]) >> 3,
                            // A Fragment header with offset 0 and M clear is
                            // never an unfragmented reply.
                            more: f[3] & 1 != 0,
                            transport: V6_HEADER + FRAGMENT_HEADER,
                        })
                        .filter(|s| s.offset != 0 || s.more)
                }
                _ => None,
            }
        }
        _ => None,
    }
}

/// The structural claim predicate over a delimited inner packet `x`
/// (sections 6.1, 6.4 and 6.5). Pure: it reads only `x`, the filter and the
/// time. Anything it does not reserve -- user pings, requests from the
/// target, other UDP traffic, other extension headers -- stays ordinary data.
pub(crate) fn pre_claim(x: &[u8], filter: &ClaimFilter, now: u64) -> Option<Claim> {
    let s = shape(x)?;
    if s.offset != 0 {
        return filter
            .sink_matches(s.source, s.destination, s.protocol, s.id, now)
            .then_some(Claim::Fragment);
    }
    let transport = x.get(s.transport..)?;
    let reserved = match s.protocol {
        UDP => filter
            .acks
            .iter()
            .flatten()
            .any(|r| r.reserves(s.source, s.destination, transport, now)),
        protocol => {
            let reply_type = match protocol {
                ICMP => 0,
                _ => 129,
            };
            filter.reserved.iter().flatten().any(|r| {
                r.live(now)
                    && r.flow.target == s.source
                    && r.flow.source == s.destination
                    && icmp_discriminator(transport, reply_type, r.identifier)
            })
        }
    };
    // An IPv6 Fragment header is a fragment whatever its M flag says.
    let fragmented = s.more || (x[0] >> 4 == 6 && s.transport != V6_HEADER);
    reserved.then(|| match fragmented {
        true => Claim::FirstFragment {
            source: s.source,
            destination: s.destination,
            protocol: s.protocol,
            id: s.id,
        },
        false => Claim::Reply,
    })
}

/// Why a claimed packet produced no evidence. Each is counted as
/// `claimed_unmatched{reason}`; the packet is consumed either way.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Unmatched {
    /// A fragment, or a packet with an IPv6 extension header.
    Fragment,
    /// IHL other than 5.
    Header,
    IpChecksum,
    /// `ip_len` is not the L sent (padding never fills a gap).
    Length,
    /// Not an echo reply of code 0, or not from the target.
    Type,
    Source,
    IcmpChecksum,
    Identifier,
    Sequence,
    /// Magic or the sequence copy inside the payload.
    Payload,
    Nonce,
    Filler,
    /// Decrypted by another session than the request's binding.
    StaleSession,
    /// A truncated or length-inconsistent receive.
    Inexact,
    /// No pending request, or at or after its network deadline.
    Late,
    /// Its read adopted a new path, which retired the request first.
    StalePath,
    /// The request's evidence was already produced.
    Duplicate,
    /// A retained previous epoch's identifier: claimed, never evidence.
    PreviousEpoch,
    // Tier R only (contract section 8.6).
    /// The ACK's UDP length or checksum.
    Udp,
    KeyId,
    /// Another client epoch than the request's.
    Epoch,
    /// `request_u`, `inner_len` or `payload_len` is not the request's.
    Mapping,
    /// `received_len` is not the Q sent.
    ReceivedLength,
    RequestTag,
    AckTag,
}

impl Unmatched {
    pub(crate) const ALL: [Unmatched; 25] = [
        Unmatched::Fragment,
        Unmatched::Header,
        Unmatched::IpChecksum,
        Unmatched::Length,
        Unmatched::Type,
        Unmatched::Source,
        Unmatched::IcmpChecksum,
        Unmatched::Identifier,
        Unmatched::Sequence,
        Unmatched::Payload,
        Unmatched::Nonce,
        Unmatched::Filler,
        Unmatched::StaleSession,
        Unmatched::Inexact,
        Unmatched::Late,
        Unmatched::StalePath,
        Unmatched::Duplicate,
        Unmatched::PreviousEpoch,
        Unmatched::Udp,
        Unmatched::KeyId,
        Unmatched::Epoch,
        Unmatched::Mapping,
        Unmatched::ReceivedLength,
        Unmatched::RequestTag,
        Unmatched::AckTag,
    ];

    /// Whether a claimed packet of `tier` can be counted under this reason:
    /// what that tier's status line lists.
    pub(crate) fn applies(self, tier: Tier) -> bool {
        match self {
            Unmatched::Type | Unmatched::IcmpChecksum | Unmatched::Filler => tier == Tier::I,
            Unmatched::Udp
            | Unmatched::KeyId
            | Unmatched::Epoch
            | Unmatched::Mapping
            | Unmatched::ReceivedLength
            | Unmatched::RequestTag
            | Unmatched::AckTag => tier == Tier::R,
            _ => true,
        }
    }

    pub(crate) fn name(self) -> &'static str {
        match self {
            Unmatched::Fragment => "fragment",
            Unmatched::Header => "header",
            Unmatched::IpChecksum => "ip_checksum",
            Unmatched::Length => "length",
            Unmatched::Type => "type",
            Unmatched::Source => "source",
            Unmatched::IcmpChecksum => "icmp_checksum",
            Unmatched::Identifier => "identifier",
            Unmatched::Sequence => "sequence",
            Unmatched::Payload => "payload",
            Unmatched::Nonce => "nonce",
            Unmatched::Filler => "filler",
            Unmatched::StaleSession => "stale_session",
            Unmatched::Inexact => "inexact",
            Unmatched::Late => "late",
            Unmatched::StalePath => "stale_path",
            Unmatched::Duplicate => "duplicate",
            Unmatched::PreviousEpoch => "previous_epoch",
            Unmatched::Udp => "udp",
            Unmatched::KeyId => "key_id",
            Unmatched::Epoch => "epoch",
            Unmatched::Mapping => "mapping",
            Unmatched::ReceivedLength => "received_length",
            Unmatched::RequestTag => "request_tag",
            Unmatched::AckTag => "ack_tag",
        }
    }
}

/// A serialized request the adapter still owns evidence for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct EchoPending {
    pub(crate) request: EchoRequest,
    pub(crate) probe: ProbeRequest,
    pub(crate) target: TargetId,
}

impl EchoPending {
    pub(crate) fn purpose(&self) -> SecondaryPurpose {
        match self.probe.kind {
            RequestKind::SecondaryReadiness => SecondaryPurpose::Readiness,
            _ => SecondaryPurpose::Probe,
        }
    }
}

/// The receive facts the matcher compares (copied from the authenticated
/// receive; contract section 5.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct EchoReceive {
    /// The serial of the session that decrypted the reply.
    pub(crate) decrypt_session: Option<u64>,
    pub(crate) exact: bool,
    pub(crate) arrived_at: MonotonicMillis,
}

/// The section 7.3 structural match of a claimed, unfragmented reply `x`
/// (delimited; padding excluded) against the pending request it may answer.
/// Controller eligibility (deadlines, binding generation) is phase 2.
pub(crate) fn match_echo_reply(
    pending: &EchoPending,
    epoch: &EchoEpoch,
    x: &[u8],
    rx: EchoReceive,
) -> Result<VerifiedEchoReply, Unmatched> {
    let r = &pending.request;
    let (ip, reply_type) = match r.flow.family() {
        Family::Ipv4 => {
            if x.len() < V4_HEADER {
                return Err(Unmatched::Length);
            }
            let frag = u16::from_be_bytes([x[6], x[7]]);
            if frag & 0x3fff != 0 {
                return Err(Unmatched::Fragment);
            }
            if x[0] != 0x45 {
                return Err(Unmatched::Header);
            }
            if checksum(&[&x[..V4_HEADER]]) != 0 {
                return Err(Unmatched::IpChecksum);
            }
            (V4_HEADER, 0)
        }
        Family::Ipv6 => {
            if x.len() < V6_HEADER || x[6] != ICMPV6 {
                return Err(Unmatched::Fragment);
            }
            (V6_HEADER, 129)
        }
    };
    if x.len() != r.len {
        return Err(Unmatched::Length);
    }
    let src: IpAddr = match r.flow.family() {
        Family::Ipv4 => IpAddr::from([x[12], x[13], x[14], x[15]]),
        Family::Ipv6 => IpAddr::from(<[u8; 16]>::try_from(&x[8..24]).expect("40-byte header")),
    };
    if src != r.flow.target {
        return Err(Unmatched::Source);
    }
    let icmp = &x[ip..];
    if icmp[0] != reply_type || icmp[1] != 0 {
        return Err(Unmatched::Type);
    }
    let valid = match (r.flow.target, r.flow.source) {
        (IpAddr::V6(t), IpAddr::V6(s)) => {
            checksum(&[&v6_pseudo(&t.octets(), &s.octets(), icmp.len()), icmp]) == 0
        }
        _ => checksum(&[icmp]) == 0,
    };
    if !valid {
        return Err(Unmatched::IcmpChecksum);
    }
    let identifier = u16::from_be_bytes([icmp[4], icmp[5]]);
    if identifier != epoch.identifier || identifier != r.identifier {
        return Err(Unmatched::Identifier);
    }
    if u16::from_be_bytes([icmp[6], icmp[7]]) != r.sequence as u16 {
        return Err(Unmatched::Sequence);
    }
    let payload = &icmp[ICMP_HEADER..];
    if payload[..8] != MAGIC || payload[8..16] != r.sequence.to_le_bytes() {
        return Err(Unmatched::Payload);
    }
    if payload[16..32] != r.nonce {
        return Err(Unmatched::Nonce);
    }
    if !filler_matches(&epoch.hmac_key(), &r.nonce, &payload[MIN_PAYLOAD..]) {
        return Err(Unmatched::Filler);
    }
    if rx.decrypt_session != Some(pending.probe.binding.session) {
        return Err(Unmatched::StaleSession);
    }
    if !rx.exact {
        return Err(Unmatched::Inexact);
    }
    Ok(VerifiedEchoReply::new(
        Receipt {
            id: pending.probe.id,
            binding: pending.probe.binding,
            handle: pending.probe.handle,
            arrived_at: rx.arrived_at,
        },
        pending.probe.target,
        pending.purpose(),
        pending.target,
    ))
}

#[cfg(test)]
#[path = "echo_tests.rs"]
mod tests;
