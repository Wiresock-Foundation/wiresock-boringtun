// Copyright (c) 2026 Vadim Smirnov (doing business as WireSock). All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

//! Tier R: the client side of a configured BTPR1 responder (stage 7.R,
//! contract sections 4-6 and 8).
//!
//! Pure functions only -- no socket, clock or entropy source of its own:
//! - [`ResponderCredential`] holds the operator's key identifier and the two
//!   keys derived from its secret (section 8.2);
//! - [`write_request`] builds the one inner IPv4 or IPv6 UDP request of an
//!   exact length L (section 4.2 headers, section 8.3 payload);
//! - [`AckReservation`] is the section 6.1 discriminator of an ACK, applied
//!   by the shared claim predicate [`super::echo::pre_claim`];
//! - [`match_responder_reply`] is the section 8.6 matcher and the only
//!   runtime caller of [`VerifiedResponderReply::new`]. The Device calls it
//!   only after the ACK was authenticated by the tunnel, replay-checked and
//!   its source found inside the peer's AllowedIPs.
//!
//! There is no service here: the product never answers a request.
//!
//! `ring` keeps internal copies of the keys in its own objects and gives no
//! wiping guarantee for them. Those objects are therefore built for each
//! operation from the wiped arrays and dropped at its end; the wiping claim
//! covers this library's arrays only (section 8.9).

// The runtime caller is the Linux Device adapter; other builds keep the
// pure functions for their tests.
#![cfg_attr(not(all(feature = "device", target_os = "linux")), allow(dead_code))]

use super::echo::{checksum, family_of, Unmatched};
use super::secret::SecretKey;
use super::*;
use ring::{hkdf, hmac};
use std::convert::{TryFrom, TryInto};
use std::fmt;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use subtle::ConstantTimeEq;

/// The first eight payload bytes of every request and ACK.
pub(crate) const MAGIC: [u8; 8] = *b"BTPMTUR1";
const VERSION: u8 = 1;
const REQUEST: u8 = 1;
const ACK: u8 = 2;
const HEADER: usize = 80;
const TAG: usize = 32;
/// The smallest filler, so that an ACK is never larger than its request.
const MIN_FILLER: usize = 32;
/// The smallest request payload Q (header, filler, tag).
pub(crate) const MIN_PAYLOAD: usize = HEADER + MIN_FILLER + TAG;
/// The exact ACK payload.
pub(crate) const ACK_PAYLOAD: usize = HEADER + TAG + TAG;
/// An ACK's authenticated prefix.
const ACK_SIGNED: usize = HEADER + TAG;
const V4_HEADER: usize = 20;
const V6_HEADER: usize = 40;
const UDP_HEADER: usize = 8;
const UDP: u8 = 17;
/// The client port is drawn from the dynamic range 49152..=65535.
const FIRST_PORT: u16 = 49152;

const SALT: &[u8] = b"BTPMTUR1 v1";
const REQUEST_KEY: &[u8] = b"BTPMTUR1 request key";
const ACK_KEY: &[u8] = b"BTPMTUR1 ack key";
const REQUEST_LABEL: &[u8] = b"BTPMTUR1 request";
const ACK_LABEL: &[u8] = b"BTPMTUR1 ack";

/// Stand-in for nonce, epoch and tag bytes, which never reach formatted
/// output.
struct Redacted;
impl fmt::Debug for Redacted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

fn ip_header(family: Family) -> usize {
    match family {
        Family::Ipv4 => V4_HEADER,
        Family::Ipv6 => V6_HEADER,
    }
}

/// IP plus UDP header bytes of a request of `family`.
pub(crate) fn overhead(family: Family) -> usize {
    ip_header(family) + UDP_HEADER
}

/// The smallest inner request length L (172 for IPv4, 192 for IPv6).
pub(crate) fn min_inner(family: Family) -> usize {
    overhead(family) + MIN_PAYLOAD
}

/// One operator credential: a nonzero key identifier and the request and ACK
/// keys derived from its 32-byte secret (section 8.2). The secret itself is
/// wiped as soon as both keys exist. Never WireGuard key material.
pub(crate) struct ResponderCredential {
    key_id: u32,
    request: SecretKey,
    ack: SecretKey,
    /// The controller's identity of this credential: nonzero, unique in the
    /// process, and derived from nothing secret.
    token: u64,
}

impl ResponderCredential {
    /// `None` for a zero `key_id`.
    pub(crate) fn new(key_id: u32, secret: &SecretKey) -> Option<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        if key_id == 0 {
            return None;
        }
        let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, SALT).extract(secret.bytes());
        let id = key_id.to_le_bytes();
        let derive = |label: &[u8]| {
            SecretKey::draw(|k| {
                prk.expand(&[label, &id], hkdf::HKDF_SHA256)
                    .and_then(|okm| okm.fill(k))
            })
            .ok()
        };
        Some(Self {
            key_id,
            request: derive(REQUEST_KEY)?,
            ack: derive(ACK_KEY)?,
            token: NEXT.fetch_add(1, Ordering::Relaxed),
        })
    }

    pub(crate) fn key_id(&self) -> u32 {
        self.key_id
    }

    pub(crate) fn token(&self) -> u64 {
        self.token
    }

    #[cfg(test)]
    pub(crate) fn keys(&self) -> [&SecretKey; 2] {
        [&self.request, &self.ack]
    }
}

/// The same credential: key identifier and both derived keys (constant time
/// over the keys). The controller token is an identity, not a value.
impl PartialEq for ResponderCredential {
    fn eq(&self, other: &Self) -> bool {
        self.key_id == other.key_id && self.request == other.request && self.ack == other.ack
    }
}

impl Eq for ResponderCredential {}

impl fmt::Debug for ResponderCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResponderCredential")
            .field("key_id", &self.key_id)
            .field("keys", &Redacted)
            .finish()
    }
}

fn signer(key: &SecretKey, label: &[u8]) -> hmac::Context {
    let mut c = hmac::Context::with_key(&hmac::Key::new(hmac::HMAC_SHA256, key.bytes()));
    c.update(label);
    c
}

/// The configured inner endpoints: our TUN source and the responder's
/// address and port, one family. The client port belongs to the epoch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ResponderFlow {
    source: IpAddr,
    target: IpAddr,
    port: u16,
}

impl ResponderFlow {
    pub(crate) fn new(source: IpAddr, target: IpAddr, port: u16) -> Option<Self> {
        (family_of(source) == family_of(target) && source != target && port != 0).then_some(Self {
            source,
            target,
            port,
        })
    }

    pub(crate) fn family(self) -> Family {
        family_of(self.target)
    }
}

/// One adapter epoch: a client port in the dynamic range and a nonzero
/// client epoch. A new one is drawn with every evidence-generation change
/// (section 6.2).
pub(crate) struct ResponderEpoch {
    client_port: u16,
    client_epoch: [u8; 16],
}

impl ResponderEpoch {
    pub(crate) fn new(client_port: u16, client_epoch: [u8; 16]) -> Option<Self> {
        (client_port >= FIRST_PORT && client_epoch != [0; 16]).then_some(Self {
            client_port,
            client_epoch,
        })
    }

    /// Draw a fresh epoch from `fill`: the port, uniform over the 2^14
    /// dynamic ports, then the epoch. An all-zero epoch is refused, not
    /// redrawn. `None` on any failure.
    pub(crate) fn draw<E>(mut fill: impl FnMut(&mut [u8]) -> Result<(), E>) -> Option<Self> {
        let mut port = [0u8; 2];
        fill(&mut port).ok()?;
        let mut epoch = [0u8; 16];
        fill(&mut epoch).ok()?;
        Self::new(FIRST_PORT | u16::from_be_bytes(port), epoch)
    }

    pub(crate) fn client_port(&self) -> u16 {
        self.client_port
    }
}

impl fmt::Debug for ResponderEpoch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResponderEpoch")
            .field("client_port", &self.client_port)
            .field("client_epoch", &Redacted)
            .finish()
    }
}

/// The fields one serialized request fixed: what its ACK must repeat.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct ResponderRequest {
    pub(crate) flow: ResponderFlow,
    pub(crate) client_port: u16,
    pub(crate) key_id: u32,
    pub(crate) client_epoch: [u8; 16],
    pub(crate) nonce: [u8; 16],
    pub(crate) sequence: u64,
    /// The exact UDP payload U the request leaves as.
    pub(crate) request_u: u32,
    /// L and Q.
    pub(crate) inner_len: u32,
    pub(crate) payload_len: u32,
    pub(crate) tag: [u8; TAG],
}

impl fmt::Debug for ResponderRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResponderRequest")
            .field("flow", &self.flow)
            .field("client_port", &self.client_port)
            .field("key_id", &self.key_id)
            .field("client_epoch", &Redacted)
            .field("nonce", &Redacted)
            .field("sequence", &self.sequence)
            .field("request_u", &self.request_u)
            .field("inner_len", &self.inner_len)
            .field("payload_len", &self.payload_len)
            .field("tag", &Redacted)
            .finish()
    }
}

/// Why a request could not be written. Each refusal precedes any byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ResponderError {
    /// L below the family minimum or above what the headers can express, or
    /// U not above L.
    Size,
    /// A zero sequence or nonce.
    Identity,
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().expect("four bytes"))
}

fn pseudo(source: IpAddr, target: IpAddr, udp_len: usize) -> Vec<u8> {
    let mut p = Vec::with_capacity(40);
    match (source, target) {
        (IpAddr::V4(s), IpAddr::V4(t)) => {
            p.extend_from_slice(&s.octets());
            p.extend_from_slice(&t.octets());
            p.extend_from_slice(&[0, UDP]);
            p.extend_from_slice(&(udp_len as u16).to_be_bytes());
        }
        (IpAddr::V6(s), IpAddr::V6(t)) => {
            p.extend_from_slice(&s.octets());
            p.extend_from_slice(&t.octets());
            p.extend_from_slice(&(udp_len as u32).to_be_bytes());
            p.extend_from_slice(&[0, 0, 0, UDP]);
        }
        _ => unreachable!("a flow holds one family"),
    }
    p
}

/// Build the one request of length `dst.len()` = L that leaves as `request_u`.
pub(crate) fn write_request(
    credential: &ResponderCredential,
    epoch: &ResponderEpoch,
    flow: ResponderFlow,
    sequence: u64,
    nonce: [u8; 16],
    request_u: u32,
    dst: &mut [u8],
) -> Result<ResponderRequest, ResponderError> {
    let len = dst.len();
    let family = flow.family();
    if len < min_inner(family) || len > usize::from(u16::MAX) || request_u as usize <= len {
        return Err(ResponderError::Size);
    }
    if sequence == 0 || nonce == [0; 16] {
        return Err(ResponderError::Identity);
    }
    let (header, udp) = dst.split_at_mut(ip_header(family));
    let udp_len = udp.len();
    let (udp_header, payload) = udp.split_at_mut(UDP_HEADER);
    let q = payload.len();
    let mut request = ResponderRequest {
        flow,
        client_port: epoch.client_port,
        key_id: credential.key_id,
        client_epoch: epoch.client_epoch,
        nonce,
        sequence,
        request_u,
        inner_len: len as u32,
        payload_len: q as u32,
        tag: [0; TAG],
    };
    payload.fill(0);
    payload[..HEADER].copy_from_slice(&echoed_header(&request, REQUEST, 0));
    let mut c = signer(&credential.request, REQUEST_LABEL);
    c.update(&payload[..q - TAG]);
    request.tag.copy_from_slice(c.sign().as_ref());
    payload[q - TAG..].copy_from_slice(&request.tag);
    udp_header[..2].copy_from_slice(&epoch.client_port.to_be_bytes());
    udp_header[2..4].copy_from_slice(&flow.port.to_be_bytes());
    udp_header[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    udp_header[6..8].copy_from_slice(&[0, 0]);
    let sum = checksum(&[
        &pseudo(flow.source, flow.target, udp_len),
        udp_header,
        payload,
    ]);
    // Zero on the wire would mean "no checksum": send its other form.
    let sum = if sum == 0 { u16::MAX } else { sum };
    udp_header[6..8].copy_from_slice(&sum.to_be_bytes());
    match (flow.source, flow.target) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            header.fill(0);
            header[0] = 0x45;
            header[2..4].copy_from_slice(&(len as u16).to_be_bytes());
            header[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
            header[8] = 64;
            header[9] = UDP;
            header[12..16].copy_from_slice(&src.octets());
            header[16..20].copy_from_slice(&dst.octets());
            let c = checksum(&[header]);
            header[10..12].copy_from_slice(&c.to_be_bytes());
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            header[..4].copy_from_slice(&[0x60, 0, 0, 0]);
            header[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
            header[6] = UDP;
            header[7] = 64;
            header[8..24].copy_from_slice(&src.octets());
            header[24..40].copy_from_slice(&dst.octets());
        }
        _ => unreachable!("a flow holds one family"),
    }
    Ok(request)
}

/// The 80 header bytes of `r` as `kind`, with `received` at offset 72: zero
/// in a request, the received payload length in its ACK.
fn echoed_header(r: &ResponderRequest, kind: u8, received: u32) -> [u8; HEADER] {
    let mut h = [0u8; HEADER];
    h[..8].copy_from_slice(&MAGIC);
    h[8] = VERSION;
    h[9] = kind;
    h[10..12].copy_from_slice(&(HEADER as u16).to_le_bytes());
    h[12..16].copy_from_slice(&r.key_id.to_le_bytes());
    h[16..32].copy_from_slice(&r.client_epoch);
    h[32..48].copy_from_slice(&r.nonce);
    h[48..56].copy_from_slice(&r.sequence.to_le_bytes());
    h[56..60].copy_from_slice(&r.request_u.to_le_bytes());
    h[60..64].copy_from_slice(&r.inner_len.to_le_bytes());
    h[64..68].copy_from_slice(&r.payload_len.to_le_bytes());
    h[72..76].copy_from_slice(&received.to_le_bytes());
    h
}

/// One reserved ACK discriminator: UDP from the responder's address and port
/// to an epoch's client port, carrying an ACK header. The current epoch's
/// has no expiry; a retained previous epoch's is claim-only until its
/// absolute expiry (section 6.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AckReservation {
    pub(crate) flow: ResponderFlow,
    pub(crate) client_port: u16,
    pub(crate) expires: Option<u64>,
}

impl AckReservation {
    /// Whether the UDP datagram `udp` (or its first fragment) from `source`
    /// to `destination` is reserved at `now`. The discriminator must lie in
    /// the bytes present and in the length the UDP header declares: bytes of
    /// the IP packet past the datagram's end are none of its payload. A first
    /// fragment may declare more than it carries.
    pub(crate) fn reserves(
        &self,
        source: IpAddr,
        destination: IpAddr,
        udp: &[u8],
        now: u64,
    ) -> bool {
        const PREFIX: usize = UDP_HEADER + 10;
        self.expires.map_or(true, |e| now < e)
            && self.flow.target == source
            && self.flow.source == destination
            && udp.len() >= PREFIX
            && usize::from(u16::from_be_bytes([udp[4], udp[5]])) >= PREFIX
            && udp[..2] == self.flow.port.to_be_bytes()
            && udp[2..4] == self.client_port.to_be_bytes()
            && udp[UDP_HEADER..UDP_HEADER + 8] == MAGIC
            && udp[UDP_HEADER + 8..UDP_HEADER + 10] == [VERSION, ACK]
    }
}

/// The sequence an unfragmented claimed ACK `x` repeats, when it is long
/// enough to carry one.
pub(crate) fn ack_sequence(x: &[u8]) -> Option<u64> {
    let udp = match x.first()? >> 4 {
        4 => usize::from(x[0] & 0x0f) * 4,
        _ => V6_HEADER,
    };
    let at = udp + UDP_HEADER + 48;
    Some(u64::from_le_bytes(x.get(at..at + 8)?.try_into().ok()?))
}

/// A serialized request the adapter still owns evidence for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ResponderPending {
    pub(crate) request: ResponderRequest,
    pub(crate) probe: ProbeRequest,
    pub(crate) target: TargetId,
}

/// The section 8.6 match of a claimed, unfragmented ACK `x` (delimited;
/// padding excluded) against the pending request it may answer. Controller
/// eligibility (deadlines, binding generation) is phase 2.
pub(crate) fn match_responder_reply(
    pending: &ResponderPending,
    credential: &ResponderCredential,
    x: &[u8],
    rx: super::echo::EchoReceive,
) -> Result<VerifiedResponderReply, Unmatched> {
    let r = &pending.request;
    let family = r.flow.family();
    let ip = ip_header(family);
    if x.len() < ip {
        return Err(Unmatched::Length);
    }
    let (source, destination) = match family {
        Family::Ipv4 => {
            if u16::from_be_bytes([x[6], x[7]]) & 0x3fff != 0 {
                return Err(Unmatched::Fragment);
            }
            if x[0] != 0x45 || x[9] != UDP {
                return Err(Unmatched::Header);
            }
            if checksum(&[&x[..V4_HEADER]]) != 0 {
                return Err(Unmatched::IpChecksum);
            }
            let at = |i: usize| IpAddr::from([x[i], x[i + 1], x[i + 2], x[i + 3]]);
            (at(12), at(16))
        }
        Family::Ipv6 => {
            if x[0] >> 4 != 6 {
                return Err(Unmatched::Header);
            }
            if x[6] != UDP {
                return Err(Unmatched::Fragment);
            }
            let at = |i: usize| {
                IpAddr::from(<[u8; 16]>::try_from(&x[i..i + 16]).expect("40-byte header"))
            };
            (at(8), at(24))
        }
    };
    if x.len() != ip + UDP_HEADER + ACK_PAYLOAD {
        return Err(Unmatched::Length);
    }
    if source != r.flow.target || destination != r.flow.source {
        return Err(Unmatched::Source);
    }
    let udp = &x[ip..];
    if udp[..2] != r.flow.port.to_be_bytes() {
        return Err(Unmatched::Source);
    }
    if udp[2..4] != r.client_port.to_be_bytes() {
        return Err(Unmatched::Identifier);
    }
    let unchecked = udp[6..8] == [0, 0];
    if usize::from(u16::from_be_bytes([udp[4], udp[5]])) != udp.len()
        // IPv4 may omit the checksum; IPv6 may not.
        || (unchecked && family == Family::Ipv6)
        || (!unchecked && checksum(&[&pseudo(source, destination, udp.len()), udp]) != 0)
    {
        return Err(Unmatched::Udp);
    }
    let ack = &udp[UDP_HEADER..];
    let expected = echoed_header(r, ACK, r.payload_len);
    let same = |from: usize, to: usize| ack[from..to] == expected[from..to];
    if !same(0, 12) || !same(68, 72) || !same(76, HEADER) {
        return Err(Unmatched::Payload);
    }
    if !same(12, 16) || r.key_id != credential.key_id {
        return Err(Unmatched::KeyId);
    }
    if !same(16, 32) {
        return Err(Unmatched::Epoch);
    }
    if !same(32, 48) {
        return Err(Unmatched::Nonce);
    }
    if !same(48, 56) {
        return Err(Unmatched::Sequence);
    }
    if !same(56, 68) {
        return Err(Unmatched::Mapping);
    }
    if u32_at(ack, 72) != r.payload_len {
        return Err(Unmatched::ReceivedLength);
    }
    if !bool::from(ack[HEADER..ACK_SIGNED].ct_eq(&r.tag[..])) {
        return Err(Unmatched::RequestTag);
    }
    let mut c = signer(&credential.ack, ACK_LABEL);
    c.update(&ack[..ACK_SIGNED]);
    if !bool::from(ack[ACK_SIGNED..].ct_eq(c.sign().as_ref())) {
        return Err(Unmatched::AckTag);
    }
    if rx.decrypt_session != Some(pending.probe.binding.session) {
        return Err(Unmatched::StaleSession);
    }
    if !rx.exact {
        return Err(Unmatched::Inexact);
    }
    Ok(VerifiedResponderReply::new(
        Receipt {
            id: pending.probe.id,
            binding: pending.probe.binding,
            handle: pending.probe.handle,
            arrived_at: rx.arrived_at,
        },
        pending.probe.target,
        match pending.probe.kind {
            RequestKind::SecondaryReadiness => SecondaryPurpose::Readiness,
            _ => SecondaryPurpose::Probe,
        },
        pending.target,
    ))
}

#[cfg(test)]
#[path = "responder_tests.rs"]
pub(crate) mod tests;
