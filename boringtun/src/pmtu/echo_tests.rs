// Copyright (c) 2026 Vadim Smirnov (doing business as WireSock). All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

//! Pure tier-I tests: request bytes against the sealed I-V1..I-V3 vectors,
//! the section 4.7 boundary rows, the claim predicate and the matcher's
//! negative cases, and the D-ZERO-a secret handling.

use super::*;
use ring::digest;
use std::convert::TryInto;
use std::net::{Ipv4Addr, Ipv6Addr};

const SRC4: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 2);
const DST4: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 1);
const SRC6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x77, 0, 0, 0, 0, 0, 2);
const DST6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x77, 0, 0, 0, 0, 0, 1);
/// TEST-ONLY epoch key, nonce, identifier and sequence of the sealed vectors.
const KEY: [u8; 32] = {
    let mut k = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        k[i] = i as u8;
        i += 1;
    }
    k
};
const NONCE: [u8; 16] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
const IDENT: u16 = 0x1234;
const SEQ: u64 = 2;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

fn sha(b: &[u8]) -> String {
    hex(digest::digest(&digest::SHA256, b).as_ref())
}

fn epoch() -> EchoEpoch {
    EchoEpoch::new(IDENT, FillKey::from_bytes(KEY)).unwrap()
}

fn flow4() -> EchoFlow {
    EchoFlow::new(SRC4.into(), DST4.into()).unwrap()
}

fn flow6() -> EchoFlow {
    EchoFlow::new(SRC6.into(), DST6.into()).unwrap()
}

fn request(flow: EchoFlow, len: usize) -> (Vec<u8>, EchoRequest) {
    let mut pkt = vec![0u8; len];
    let r = write_request(&epoch(), flow, SEQ, NONCE, &mut pkt).unwrap();
    (pkt, r)
}

/// The reply a host returns: addresses swapped, type 0/129, checksums
/// recomputed, every payload byte unchanged (RFC 792, RFC 4443 section 4.2).
pub(crate) fn reply_for(request: &[u8]) -> Vec<u8> {
    let mut r = request.to_vec();
    match r[0] >> 4 {
        4 => {
            let (src, dst) = (r[12..16].to_vec(), r[16..20].to_vec());
            r[12..16].copy_from_slice(&dst);
            r[16..20].copy_from_slice(&src);
            r[10..12].copy_from_slice(&[0, 0]);
            let c = checksum(&[&r[..20]]);
            r[10..12].copy_from_slice(&c.to_be_bytes());
            r[20] = 0;
            r[22..24].copy_from_slice(&[0, 0]);
            let c = checksum(&[&r[20..]]);
            r[22..24].copy_from_slice(&c.to_be_bytes());
        }
        _ => {
            let (src, dst) = (r[8..24].to_vec(), r[24..40].to_vec());
            r[8..24].copy_from_slice(&dst);
            r[24..40].copy_from_slice(&src);
            r[40] = 129;
            r[42..44].copy_from_slice(&[0, 0]);
            let s: [u8; 16] = r[8..24].try_into().unwrap();
            let d: [u8; 16] = r[24..40].try_into().unwrap();
            let pseudo = v6_pseudo(&s, &d, r.len() - 40);
            let c = checksum(&[&pseudo, &r[40..]]);
            r[42..44].copy_from_slice(&c.to_be_bytes());
        }
    }
    r
}

/// Recompute the reply checksums after a test edit.
fn refresh(r: &mut [u8]) {
    match r[0] >> 4 {
        4 => {
            let ihl = usize::from(r[0] & 0x0f) * 4;
            r[10..12].copy_from_slice(&[0, 0]);
            let c = checksum(&[&r[..ihl]]);
            r[10..12].copy_from_slice(&c.to_be_bytes());
            r[ihl + 2..ihl + 4].copy_from_slice(&[0, 0]);
            let c = checksum(&[&r[ihl..]]);
            r[ihl + 2..ihl + 4].copy_from_slice(&c.to_be_bytes());
        }
        _ => {
            r[42..44].copy_from_slice(&[0, 0]);
            let s: [u8; 16] = r[8..24].try_into().unwrap();
            let d: [u8; 16] = r[24..40].try_into().unwrap();
            let pseudo = v6_pseudo(&s, &d, r.len() - 40);
            let c = checksum(&[&pseudo, &r[40..]]);
            r[42..44].copy_from_slice(&c.to_be_bytes());
        }
    }
}

fn pending(r: EchoRequest, kind: RequestKind, u: u32) -> EchoPending {
    EchoPending {
        request: r,
        probe: ProbeRequest {
            kind,
            id: ProbeId {
                epoch_nonce: [9; 16],
                sequence: SEQ,
            },
            binding: Binding {
                peer: 1,
                path: 1,
                session: 5,
                profile: 1,
                evidence: 3,
            },
            handle: SendHandle(4),
            target: UdpPayloadBytes::new(u).unwrap(),
            receiver_nonce: [0; 16],
            local_deadline: MonotonicMillis(16_000),
        },
        target: TargetId {
            id: 11,
            generation: 2,
        },
    }
}

fn rx() -> EchoReceive {
    EchoReceive {
        decrypt_session: Some(5),
        exact: true,
        arrived_at: MonotonicMillis(100),
    }
}

fn filter(flow: EchoFlow) -> ClaimFilter {
    ClaimFilter::current(flow, IDENT)
}

/// I-V1 (IPv4, U 1200, S4 0), I-V2 (IPv4, U 1200, S4 64) and I-V3 (IPv6,
/// U 1232, S4 0), byte for byte against the sealed stdlib values; the I-V1
/// reply is the host's echo of it and matches.
#[test]
fn echo_vectors_i_v1_i_v2_i_v3() {
    // I-V1.
    let (pkt, r) = request(flow4(), 1200 - 32);
    assert_eq!(pkt.len(), 1168);
    assert_eq!(hex(&pkt[..20]), "4500049000004000400121d10a4d00020a4d0001");
    assert_eq!(hex(&pkt[20..28]), "0800b71312340002");
    assert_eq!(
        hex(&pkt[28..60]),
        "4254504d5455493102000000000000000102030405060708090a0b0c0d0e0f10"
    );
    assert_eq!(
        hex(&pkt[60..92]),
        "6e26fc999b50b15db5679ad8774d59922344c625aa419169e3b9bab1268950eb"
    );
    assert_eq!(
        sha(&pkt),
        "b66725bd859bfb789036f650f4c3985735ad69096e659f982c5f06c325187b72"
    );
    let reply = reply_for(&pkt);
    assert_eq!(
        hex(&reply[..20]),
        "4500049000004000400121d10a4d00010a4d0002"
    );
    assert_eq!(hex(&reply[20..28]), "0000bf1312340002");
    assert_eq!(
        sha(&reply),
        "41fe86021583ddf327bd8d51844c7d4d2875e5791b5542be620cf86a0afd09a0"
    );
    let p = pending(r, RequestKind::SecondaryProbe, 1200);
    assert_eq!(pre_claim(&reply, &filter(flow4()), 0), Some(Claim::Reply));
    let v = match_echo_reply(&p, &epoch(), &reply, rx()).unwrap();
    let (receipt, mapped, purpose, target) = v.parts();
    assert_eq!(mapped.get(), 1200);
    assert_eq!(purpose, SecondaryPurpose::Probe);
    assert_eq!(target, p.target);
    assert_eq!(receipt.handle, SendHandle(4));
    assert_eq!(receipt.binding, p.probe.binding);
    // I-V2.
    let (pkt, _) = request(flow4(), 1200 - 32 - 64);
    assert_eq!(pkt.len(), 1104);
    assert_eq!(hex(&pkt[..20]), "4500045000004000400122110a4d00020a4d0001");
    assert_eq!(hex(&pkt[20..28]), "0800132812340002");
    assert_eq!(
        sha(&pkt),
        "bf3cafc215471374d51f74dad0237a73dc1cdb543e30b5bfec9beb5f5ad34a89"
    );
    // I-V3.
    let (pkt, r) = request(flow6(), 1232 - 32);
    assert_eq!(pkt.len(), 1200);
    assert_eq!(
        hex(&pkt[..40]),
        "6000000004883a40fd000077000000000000000000000002fd000077000000000000000000000001"
    );
    assert_eq!(hex(&pkt[40..48]), "80005d9e12340002");
    assert_eq!(
        sha(&pkt),
        "85635546e60cc2c21351e1b086e86d711ef76e4e3fdb76cca9754e3dfcaaae3b"
    );
    let reply = reply_for(&pkt);
    let p = pending(r, RequestKind::SecondaryReadiness, 1232);
    assert_eq!(pre_claim(&reply, &filter(flow6()), 0), Some(Claim::Reply));
    let v = match_echo_reply(&p, &epoch(), &reply, rx()).unwrap();
    assert_eq!(v.parts().2, SecondaryPurpose::Readiness);
}

/// Contract section 4.7, I rows: the raw minimum, readiness and the floor
/// and base sizes; S4 1064 readiness. `U = L + 32 + S4`.
#[test]
fn echo_boundary_cases() {
    let build = |u: u32, s4: u32, flow: EchoFlow| -> Result<usize, EchoError> {
        let l = (u as usize)
            .checked_sub(32 + s4 as usize)
            .ok_or(EchoError::Size)?;
        let mut pkt = vec![0u8; l];
        write_request(&epoch(), flow, SEQ, NONCE, &mut pkt).map(|r| r.len - overhead(flow.family()))
    };
    // (U, S4, payload P or refused)
    for (u, s4, expect) in [
        (91, 0, None),
        (92, 0, Some(32)),
        (96, 0, Some(36)),
        (88, 0, None),
        (548, 0, Some(488)),
        (1200, 0, Some(1140)),
        (1232, 0, Some(1172)),
        (1155, 1064, None),
        (1160, 1064, Some(36)),
        (548, 1064, None),
    ] {
        assert_eq!(build(u, s4, flow4()).ok(), expect, "I/v4 U {} S4 {}", u, s4);
    }
    // IPv6 inner: raw minimum 112 (L 80), below it refused.
    assert_eq!(build(112, 0, flow6()).ok(), Some(32));
    assert_eq!(build(111, 0, flow6()).ok(), None);
    // The controller's sizes: raw minimum and the readiness grid value.
    for (inner, s4, raw, ready) in [
        (Family::Ipv4, 0, 92, 96),
        (Family::Ipv6, 0, 112, 112),
        (Family::Ipv4, 64, 156, 160),
        (Family::Ipv6, 64, 176, 176),
        (Family::Ipv4, 1064, 1156, 1160),
        (Family::Ipv6, 1064, 1176, 1176),
    ] {
        let cfg = SecondaryConfig {
            tier: Tier::I,
            inner_family: inner,
            scope: SecondaryScope::BeyondPeer,
            target: 1,
            credential: None,
        };
        let (r, d) = cfg.sizes(s4).unwrap();
        assert_eq!((r.get(), d.get()), (raw, ready), "{:?} S4 {}", inner, s4);
    }
    // Zero sequence or nonce: refused before any byte.
    let mut pkt = vec![0u8; 64];
    assert_eq!(
        write_request(&epoch(), flow4(), 0, NONCE, &mut pkt),
        Err(EchoError::Identity)
    );
    assert_eq!(
        write_request(&epoch(), flow4(), SEQ, [0; 16], &mut pkt),
        Err(EchoError::Identity)
    );
    assert_eq!(pkt, vec![0u8; 64]);
    assert!(EchoEpoch::new(0, FillKey::from_bytes(KEY)).is_none());
}

/// S4 1064 over an IPv4 outer path: readiness U 1160 exceeds the IPv4 floor
/// U 548, so the configuration is refused (SZ-ACCEPT); over IPv6 it fits.
#[test]
fn echo_s4_1064_outer_v4_refused() {
    let u = |v| UdpPayloadBytes::new(v).unwrap();
    let secondary = SecondaryConfig {
        tier: Tier::I,
        inner_family: Family::Ipv4,
        scope: SecondaryScope::BeyondPeer,
        target: 1,
        credential: None,
    };
    let cap_req = u(160 + 1064);
    let v4 = Config {
        policy: Policy::Preferred,
        secondary: Some(secondary),
        capability_request: cap_req,
        mandatory_control: cap_req,
        ..Config::default()
    };
    assert_eq!(
        Controller::new(v4, [1; 16]).err(),
        Some(ConfigError::UnsupportedAdapter)
    );
    let v6 = Config {
        family: Family::Ipv6,
        actual_ip_headers: 40,
        floor: u(1232),
        initial: u(1232),
        bootstrap: u(1232),
        ..v4
    };
    assert!(Controller::new(v6, [1; 16]).is_ok());
    // The same profile with S4 452 (the largest accepted I/v4 over IPv4).
    let cap = u(160 + 452);
    let largest = Config {
        capability_request: cap,
        mandatory_control: cap,
        bootstrap: u(548),
        ..v4
    };
    assert!(secondary.sizes(452).unwrap().1.get() <= 548);
    assert!(secondary.sizes(453).unwrap().1.get() > 548);
    assert_eq!(
        Controller::new(largest, [1; 16])
            .err()
            .filter(|e| *e == ConfigError::UnsupportedAdapter),
        None
    );
}

fn wrong(edit: impl Fn(&mut Vec<u8>), want: Unmatched) {
    let (pkt, r) = request(flow4(), 516);
    let mut reply = reply_for(&pkt);
    edit(&mut reply);
    let p = pending(r, RequestKind::SecondaryProbe, 548);
    assert_eq!(
        match_echo_reply(&p, &epoch(), &reply, rx()).err(),
        Some(want)
    );
}

#[test]
fn echo_wrong_source() {
    let (pkt, r) = request(flow4(), 516);
    let mut reply = reply_for(&pkt);
    reply[12..16].copy_from_slice(&[10, 77, 0, 9]);
    refresh(&mut reply);
    // Not the target: never reserved, so never claimed.
    assert_eq!(pre_claim(&reply, &filter(flow4()), 0), None);
    let p = pending(r, RequestKind::SecondaryProbe, 548);
    assert_eq!(
        match_echo_reply(&p, &epoch(), &reply, rx()).err(),
        Some(Unmatched::Source)
    );
}

#[test]
fn echo_wrong_identifier() {
    let (pkt, r) = request(flow4(), 516);
    let mut reply = reply_for(&pkt);
    reply[24..26].copy_from_slice(&(IDENT + 1).to_be_bytes());
    refresh(&mut reply);
    assert_eq!(pre_claim(&reply, &filter(flow4()), 0), None);
    let p = pending(r, RequestKind::SecondaryProbe, 548);
    assert_eq!(
        match_echo_reply(&p, &epoch(), &reply, rx()).err(),
        Some(Unmatched::Identifier)
    );
}

#[test]
fn echo_wrong_sequence() {
    for delta in [1u16, u16::MAX] {
        wrong(
            |r| {
                let s = u16::from_be_bytes([r[26], r[27]]).wrapping_add(delta);
                r[26..28].copy_from_slice(&s.to_be_bytes());
                refresh(r);
            },
            Unmatched::Sequence,
        );
    }
    // The payload's own copy of the sequence.
    wrong(
        |r| {
            r[36] ^= 1;
            refresh(r);
        },
        Unmatched::Payload,
    );
}

#[test]
fn echo_wrong_nonce() {
    wrong(
        |r| {
            r[44] ^= 0x80;
            refresh(r);
        },
        Unmatched::Nonce,
    );
}

#[test]
fn echo_wrong_filler() {
    for at in [60, 91, 92, 515] {
        wrong(
            |r| {
                r[at] ^= 1;
                refresh(r);
            },
            Unmatched::Filler,
        );
    }
}

#[test]
fn echo_wrong_length() {
    // L - 1 and L + 1 with consistent headers: length, never evidence.
    for len in [515usize, 517] {
        let (pkt, _) = request(flow4(), len);
        let reply = reply_for(&pkt);
        let (_, r) = request(flow4(), 516);
        let p = pending(r, RequestKind::SecondaryProbe, 548);
        assert_eq!(
            match_echo_reply(&p, &epoch(), &reply, rx()).err(),
            Some(Unmatched::Length)
        );
    }
}

#[test]
fn echo_wrong_icmp_checksum() {
    wrong(|r| r[22] ^= 1, Unmatched::IcmpChecksum);
    // IPv6: the pseudo-header is part of the checksum.
    let (pkt, r) = request(flow6(), 1200);
    let mut reply = reply_for(&pkt);
    reply[43] ^= 1;
    let p = pending(r, RequestKind::SecondaryProbe, 1232);
    assert_eq!(
        match_echo_reply(&p, &epoch(), &reply, rx()).err(),
        Some(Unmatched::IcmpChecksum)
    );
}

#[test]
fn echo_wrong_ip_checksum() {
    wrong(|r| r[10] ^= 1, Unmatched::IpChecksum);
    // IHL 6 (an option) is a header mismatch even with valid checksums.
    let (pkt, r) = request(flow4(), 516);
    let reply = reply_for(&pkt);
    let mut opt = reply[..20].to_vec();
    opt[0] = 0x46;
    opt.extend_from_slice(&[1, 1, 1, 1]);
    opt.extend_from_slice(&reply[20..512]);
    refresh(&mut opt);
    let p = pending(r, RequestKind::SecondaryProbe, 548);
    assert_eq!(
        match_echo_reply(&p, &epoch(), &opt, rx()).err(),
        Some(Unmatched::Header)
    );
}

/// Session, exactness and purpose: the receive facts gate evidence too.
#[test]
fn echo_receive_facts_gate_evidence() {
    let (pkt, r) = request(flow4(), 516);
    let reply = reply_for(&pkt);
    let p = pending(r, RequestKind::SecondaryProbe, 548);
    for (facts, want) in [
        (
            EchoReceive {
                decrypt_session: Some(4),
                ..rx()
            },
            Unmatched::StaleSession,
        ),
        (
            EchoReceive {
                decrypt_session: None,
                ..rx()
            },
            Unmatched::StaleSession,
        ),
        (
            EchoReceive {
                exact: false,
                ..rx()
            },
            Unmatched::Inexact,
        ),
    ] {
        assert_eq!(
            match_echo_reply(&p, &epoch(), &reply, facts).err(),
            Some(want)
        );
    }
    // Another epoch's identifier is never evidence for this request.
    let other = EchoEpoch::new(IDENT + 7, FillKey::from_bytes(KEY)).unwrap();
    assert_eq!(
        match_echo_reply(&p, &other, &reply, rx()).err(),
        Some(Unmatched::Identifier)
    );
}

/// A user's ping from the target -- no magic, or another identifier -- is
/// never reserved.
#[test]
fn echo_user_ping_not_claimed() {
    let (pkt, _) = request(flow4(), 100);
    let mut user = reply_for(&pkt);
    user[28] = b'X';
    refresh(&mut user);
    assert_eq!(pre_claim(&user, &filter(flow4()), 0), None);
    let mut other_id = reply_for(&pkt);
    other_id[24..26].copy_from_slice(&0x4242u16.to_be_bytes());
    refresh(&mut other_id);
    assert_eq!(pre_claim(&other_id, &filter(flow4()), 0), None);
    // A nonzero code is not an echo reply either.
    let mut code = reply_for(&pkt);
    code[21] = 1;
    refresh(&mut code);
    assert_eq!(pre_claim(&code, &filter(flow4()), 0), None);
}

/// An echo request from the target (type 8/128), even carrying the magic
/// and identifier, is the target's own ping: ordinary data.
#[test]
fn echo_request_from_target_not_claimed() {
    let (pkt, _) = request(flow4(), 100);
    let mut from_target = reply_for(&pkt);
    from_target[20] = 8;
    refresh(&mut from_target);
    assert_eq!(pre_claim(&from_target, &filter(flow4()), 0), None);
    let (pkt6, _) = request(flow6(), 100);
    let mut from_target6 = reply_for(&pkt6);
    from_target6[40] = 128;
    refresh(&mut from_target6);
    assert_eq!(pre_claim(&from_target6, &filter(flow6()), 0), None);
    // Our own request shape toward the target is not inbound from it.
    assert_eq!(pre_claim(&pkt, &filter(flow4()), 0), None);
}

/// Section 6.5: a Fragment header with offset 0, M set and a complete
/// ICMPv6 echo reply with the magic is a claimed first fragment; a later
/// fragment matching the sink is claimed; any other extension header or a
/// non-matching fragment is ordinary.
#[test]
fn echo_ipv6_fragment_header_claim_rule() {
    let (pkt, _) = request(flow6(), 200);
    let reply = reply_for(&pkt);
    let with_frag = |offset: u16, more: bool, nh: u8, id: u32, body: &[u8]| {
        let mut p = reply[..40].to_vec();
        p[6] = 44;
        let len = 8 + body.len();
        p[4..6].copy_from_slice(&(len as u16).to_be_bytes());
        let off = (offset << 3) | u16::from(more);
        p.extend_from_slice(&[nh, 0]);
        p.extend_from_slice(&off.to_be_bytes());
        p.extend_from_slice(&id.to_be_bytes());
        p.extend_from_slice(body);
        p
    };
    let first = with_frag(0, true, 58, 77, &reply[40..120]);
    let f = filter(flow6());
    let claim = pre_claim(&first, &f, 0).unwrap();
    assert!(matches!(
        claim,
        Claim::FirstFragment {
            id: 77,
            protocol: 58,
            ..
        }
    ));
    // Offset 0 without M: not a first fragment and not an unfragmented reply.
    assert_eq!(
        pre_claim(&with_frag(0, false, 58, 77, &reply[40..120]), &f, 0),
        None
    );
    // A truncated ICMPv6 header (no magic) in the first fragment.
    assert_eq!(
        pre_claim(&with_frag(0, true, 58, 77, &reply[40..50]), &f, 0),
        None
    );
    // Fragment carrying another protocol.
    assert_eq!(
        pre_claim(&with_frag(0, true, 17, 77, &reply[40..120]), &f, 0),
        None
    );
    // A non-initial fragment: claimed only while the sink matches.
    let later = with_frag(10, false, 58, 77, &[0u8; 40]);
    assert_eq!(pre_claim(&later, &f, 0), None);
    let sunk = ClaimFilter {
        sink: Some(FragmentSink {
            source: SRC6.into(),
            destination: DST6.into(),
            protocol: 58,
            id: 77,
            expires: 1000,
        }),
        ..f
    };
    // The sink record's source is the reply's source: the target.
    let sunk = ClaimFilter {
        sink: sunk.sink.map(|s| FragmentSink {
            source: DST6.into(),
            destination: SRC6.into(),
            ..s
        }),
        ..sunk
    };
    assert_eq!(pre_claim(&later, &sunk, 999), Some(Claim::Fragment));
    assert_eq!(pre_claim(&later, &sunk, 1000), None, "expired");
    let other_id = with_frag(10, false, 58, 78, &[0u8; 40]);
    assert_eq!(pre_claim(&other_id, &sunk, 0), None);
    // Any other extension header (hop-by-hop, 0) is never claimed.
    let mut hbh = reply[..40].to_vec();
    hbh[6] = 0;
    hbh.extend_from_slice(&[58, 0, 0, 0, 0, 0, 0, 0]);
    hbh.extend_from_slice(&reply[40..]);
    assert_eq!(pre_claim(&hbh, &f, 0), None);
    // The matcher never takes a packet with an extension header as evidence.
    let (_, r) = request(flow6(), 200);
    let p = pending(r, RequestKind::SecondaryProbe, 232);
    assert_eq!(
        match_echo_reply(&p, &epoch(), &first, rx()).err(),
        Some(Unmatched::Fragment)
    );
}

/// IPv4 fragments: MF=1 offset 0 with the discriminator is a first
/// fragment; nonzero offsets are claimed only by a live sink.
#[test]
fn echo_ipv4_fragment_claim_rule() {
    let (pkt, r) = request(flow4(), 516);
    let reply = reply_for(&pkt);
    let mut first = reply[..100].to_vec();
    first[2..4].copy_from_slice(&100u16.to_be_bytes());
    first[4..6].copy_from_slice(&0x0101u16.to_be_bytes());
    first[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
    refresh(&mut first);
    let f = filter(flow4());
    assert!(matches!(
        pre_claim(&first, &f, 0),
        Some(Claim::FirstFragment {
            id: 0x0101,
            protocol: 1,
            ..
        })
    ));
    let p = pending(r, RequestKind::SecondaryProbe, 548);
    assert_eq!(
        match_echo_reply(&p, &epoch(), &first, rx()).err(),
        Some(Unmatched::Fragment)
    );
    let mut later = reply[..60].to_vec();
    later[2..4].copy_from_slice(&60u16.to_be_bytes());
    later[4..6].copy_from_slice(&0x0101u16.to_be_bytes());
    later[6..8].copy_from_slice(&10u16.to_be_bytes());
    assert_eq!(pre_claim(&later, &f, 0), None);
    let sunk = ClaimFilter {
        sink: Some(FragmentSink {
            source: DST4.into(),
            destination: SRC4.into(),
            protocol: 1,
            id: 0x0101,
            expires: 50,
        }),
        ..f
    };
    assert_eq!(pre_claim(&later, &sunk, 49), Some(Claim::Fragment));
    assert_eq!(pre_claim(&later, &sunk, 50), None);
}

/// One previous epoch's identifier stays reserved, claim-only, until its
/// expiry -- the earlier of the epoch's last network deadline and the epoch
/// change + T_start, as the controller computes it -- and is then forgotten.
#[test]
fn echo_previous_epoch_retention_bound() {
    let (pkt, _) = request(flow4(), 100);
    let old = reply_for(&pkt);
    let mut f = ClaimFilter::current(flow4(), 0x7777);
    f.reserved[1] = Some(Reservation {
        flow: flow4(),
        identifier: IDENT,
        expires: Some(20_000),
    });
    assert_eq!(pre_claim(&old, &f, 19_999), Some(Claim::Reply));
    assert_eq!(pre_claim(&old, &f, 20_000), None);
    // A previous epoch of another target is reserved with its own flow.
    let other = EchoFlow::new(SRC4.into(), Ipv4Addr::new(10, 77, 9, 9).into()).unwrap();
    let mut g = ClaimFilter::current(other, 0x7777);
    g.reserved[1] = f.reserved[1];
    assert_eq!(pre_claim(&old, &g, 0), Some(Claim::Reply));
    g.reserved[1] = None;
    assert_eq!(
        pre_claim(&old, &g, 0),
        None,
        "the new target's flow differs"
    );
    // The controller's retention bound: a request whose network deadline is
    // 117015, an update at 101030, retained until min(117015, 117030).
    let u = |v| UdpPayloadBytes::new(v).unwrap();
    let secondary = SecondaryConfig {
        tier: Tier::I,
        inner_family: Family::Ipv4,
        scope: SecondaryScope::BeyondPeer,
        target: 11,
        credential: None,
    };
    let cfg = Config {
        policy: Policy::Preferred,
        secondary: Some(secondary),
        ..Config::default()
    };
    let mut c = Controller::new(cfg, [1; 16]).unwrap();
    // Drive E to its terminal failure so I is selected, then issue and send
    // the readiness request.
    let mut now = 0u64;
    let mut readiness = None;
    let mut nonce = 2u8;
    c.on_event(
        MonotonicMillis(0),
        Event::SessionChanged {
            session: Some(1),
            epoch_nonce: [1; 16],
        },
    );
    while now < 400_000 {
        let a = c.on_event(MonotonicMillis(now), Event::Tick);
        if let Some(p) = a.probe {
            if p.kind == RequestKind::SecondaryReadiness {
                readiness = Some(p);
                break;
            }
            c.on_event(
                MonotonicMillis(now),
                Event::Serialized {
                    binding: p.binding,
                    handle: p.handle,
                    actual: p.target,
                },
            );
            c.on_event(
                MonotonicMillis(now),
                Event::Sent {
                    binding: p.binding,
                    handle: p.handle,
                    bytes: p.target.get(),
                    accepted_at: MonotonicMillis(now),
                },
            );
        }
        now += 500;
    }
    let p = readiness.expect("I readiness after E's terminal failure");
    assert_eq!(p.target, u(96));
    c.on_event(
        MonotonicMillis(now),
        Event::Serialized {
            binding: p.binding,
            handle: p.handle,
            actual: p.target,
        },
    );
    c.on_event(
        MonotonicMillis(now),
        Event::Sent {
            binding: p.binding,
            handle: p.handle,
            bytes: 96,
            accepted_at: MonotonicMillis(now),
        },
    );
    let deadline = now + 16_000;
    let changed_at = now + 30;
    nonce += 1;
    let moved = Config {
        secondary: Some(SecondaryConfig {
            target: 12,
            ..secondary
        }),
        ..cfg
    };
    let a = c.on_event(
        MonotonicMillis(changed_at),
        Event::SecondaryChanged {
            config: moved,
            epoch_nonce: [nonce; 16],
        },
    );
    assert_eq!(a.error, None);
    let retained = c
        .retained_secondary_epoch()
        .expect("previous epoch retained");
    assert_eq!(
        retained.expires.0,
        deadline.min(changed_at + 16_000),
        "the earlier of the network deadline and change + T_start"
    );
    assert_eq!(retained.binding, p.binding);
    // At the expiry it is gone.
    c.on_event(MonotonicMillis(retained.expires.0), Event::Tick);
    assert_eq!(c.retained_secondary_epoch(), None);
}

/// A target change retires the pending request: a verified reply bound to
/// the old target generation is ignored by the controller (wrong tier
/// counter unchanged; no confirmation), and the adapter draws a new epoch.
#[test]
fn echo_target_change_invalidates() {
    let secondary = SecondaryConfig {
        tier: Tier::I,
        inner_family: Family::Ipv4,
        scope: SecondaryScope::BeyondPeer,
        target: 11,
        credential: None,
    };
    let cfg = Config {
        policy: Policy::Preferred,
        secondary: Some(secondary),
        ..Config::default()
    };
    let mut c = Controller::new(cfg, [1; 16]).unwrap();
    let before = c.status().secondary_generation;
    let a = c.on_event(
        MonotonicMillis(1),
        Event::SecondaryChanged {
            config: Config {
                secondary: Some(SecondaryConfig {
                    target: 12,
                    ..secondary
                }),
                ..cfg
            },
            epoch_nonce: [2; 16],
        },
    );
    assert_eq!(a.error, None);
    let s = c.status();
    assert_eq!(s.secondary_generation, before + 1);
    assert_eq!(s.reason, Reason::TargetChanged);
    assert_eq!(s.tier, Tier::E, "never a selection event");
    // A reply verified for the old generation cannot be evidence.
    let (pkt, r) = request(flow4(), 64);
    let reply = reply_for(&pkt);
    let mut p = pending(r, RequestKind::SecondaryReadiness, 96);
    p.target = TargetId {
        id: 11,
        generation: before,
    };
    p.probe.binding = s.binding;
    let v = match_echo_reply(
        &p,
        &epoch(),
        &reply,
        EchoReceive {
            decrypt_session: Some(s.binding.session),
            ..rx()
        },
    )
    .unwrap();
    let a = c.on_event(MonotonicMillis(2), Event::EchoReply(v));
    assert_eq!(a.error, None);
    assert_eq!(c.status().confirmed, None);
    assert_eq!(c.status().secondary, SecondaryOutcome::None);
}

#[test]
fn echo_k_fill_wrapper_debug_redacted() {
    let e = EchoEpoch::new(IDENT, FillKey::from_bytes([0xab; 32])).unwrap();
    let shown = format!("{:?} {:?}", e, e.key());
    assert!(shown.contains("<redacted>"), "{}", shown);
    assert!(!shown.to_lowercase().contains("ab, ab"), "{}", shown);
    assert!(!shown.contains("171"), "{}", shown);
    // A request's nonce is redacted too.
    let (_, r) = request(flow4(), 64);
    let shown = format!("{:?}", r);
    assert!(
        shown.contains("<redacted>") && !shown.contains("[1, 2, 3"),
        "{}",
        shown
    );
}

#[test]
fn echo_k_fill_wrapper_is_zeroizing() {
    // Type-level: the retained key is a `Zeroizing` array, which zeroizes
    // on drop. No memory is inspected.
    fn zeroized_on_drop<T: zeroize::ZeroizeOnDrop>(_: &T) {}
    let key = FillKey::from_bytes([7; 32]);
    let held: &zeroize::Zeroizing<[u8; 32]> = key.inner();
    zeroized_on_drop(held);
    // Boxed: moving a key, or an epoch holding one, moves a pointer and
    // never the array.
    assert_eq!(
        std::mem::size_of::<FillKey>(),
        std::mem::size_of::<Box<zeroize::Zeroizing<[u8; 32]>>>()
    );
    // The generator writes into the wrapper's own storage.
    let mut written = None;
    let drawn = FillKey::draw(|k| {
        written = Some(k.as_ptr());
        k.fill(9);
        Ok::<(), ()>(())
    })
    .unwrap();
    assert_eq!(written, Some(drawn.bytes().as_ptr()));
    assert_eq!(drawn.bytes(), &[9; 32]);
    // A failed or partial draw yields no key.
    assert!(FillKey::draw(|k| {
        k[0] = 1;
        Err::<(), ()>(())
    })
    .is_err());
}

/// An epoch draws its identifier first: a zero identifier is refused before
/// any key byte exists; a key draw that fails after the identifier (a
/// partial draw) yields no epoch; a full draw keeps both.
#[test]
fn echo_epoch_draw_identifier_then_key() {
    let mut calls = Vec::new();
    assert!(EchoEpoch::draw(|d| {
        calls.push(d.len());
        d.fill(0);
        Ok::<(), ()>(())
    })
    .is_none());
    assert_eq!(calls, vec![2]);
    let mut calls = Vec::new();
    assert!(EchoEpoch::draw(|d| {
        calls.push(d.len());
        if d.len() == 2 {
            d.copy_from_slice(&[0x12, 0x34]);
            Ok(())
        } else {
            d[0] = 1;
            Err(())
        }
    })
    .is_none());
    assert_eq!(calls, vec![2, 32]);
    assert!(EchoEpoch::draw(|_| Err::<(), ()>(())).is_none());
    let e = EchoEpoch::draw(|d| {
        if d.len() == 2 {
            d.copy_from_slice(&[0x12, 0x34]);
        } else {
            d.fill(5);
        }
        Ok::<(), ()>(())
    })
    .unwrap();
    assert_eq!(e.identifier(), 0x1234);
    assert_eq!(e.key().bytes(), &[5; 32]);
}

/// D-ZERO-a source/manifest gate: the direct dependency line, its one lock
/// edge, and the wrapper's use of it.
#[test]
fn zeroize_direct_dependency_declared() {
    let manifest = include_str!("../../Cargo.toml");
    assert_eq!(
        manifest
            .lines()
            .filter(|l| l.trim_end() == r#"zeroize = { version = "1.8", default-features = false }"#)
            .count(),
        1
    );
    let lock = include_str!("../../../Cargo.lock").replace("\r\n", "\n");
    let start = lock
        .find("[[package]]\nname = \"boringtun\"\n")
        .expect("boringtun package");
    let end = start + lock[start..].find("\n]\n").expect("dependency list");
    let deps: Vec<&str> = lock[start..end].lines().collect();
    let x = deps
        .iter()
        .position(|l| *l == " \"x25519-dalek\",")
        .expect("x25519-dalek edge");
    assert_eq!(deps.get(x + 1), Some(&" \"zeroize\","));
    let secret = include_str!("secret.rs");
    assert!(secret.contains("use zeroize::Zeroizing;"));
    assert!(secret.contains("struct FillKey(Box<Zeroizing<[u8; 32]>>)"));
    // The key is drawn into the wrapper, never built from a plain array.
    assert!(secret.contains("let mut key = Box::new(Zeroizing::new([0u8; 32]));"));
    assert!(!secret.contains("pub(crate) fn new(bytes"));
}
