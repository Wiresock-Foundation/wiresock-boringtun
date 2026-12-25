// Copyright (c) 2026 Vadim Smirnov (doing business as WireSock). All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

//! Pure tier-R tests: keys, request bytes and ACK tags against the sealed
//! R-K, R-V1 and R-V2 vectors, the section 4.7 boundary rows, the claim
//! predicate, the section 8.6 negative cases, and the credential rules
//! (section 8.7, D-ZERO-a).
//!
//! [`Service`] is a test responder written from section 8 alone: it derives
//! its keys with its own RFC 5869 steps, verifies a request before it
//! answers and builds the ACK itself. It never calls the client's codec.

use super::super::echo::{delimit, pre_claim, Claim, ClaimFilter, EchoReceive, FragmentSink};
use super::*;
use ring::digest;
use std::net::{Ipv4Addr, Ipv6Addr};

const SRC4: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 2);
const DST4: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 1);
const SRC6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x77, 0, 0, 0, 0, 0, 2);
const DST6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x77, 0, 0, 0, 0, 0, 1);
const PORT: u16 = 4797;
const CLIENT_PORT: u16 = 50000;
/// TEST-ONLY credential, epoch, nonce and sequence of the sealed vectors.
const KEY_ID: u32 = 7;
const SECRET: [u8; 32] = run::<32>(0x20);
const EPOCH: [u8; 16] = run::<16>(0x41);
const NONCE: [u8; 16] = run::<16>(1);
const SEQ: u64 = 2;

const fn run<const N: usize>(from: u8) -> [u8; N] {
    let mut out = [0u8; N];
    let mut i = 0;
    while i < N {
        out[i] = from + i as u8;
        i += 1;
    }
    out
}

/// A test responder's keys for one key identifier.
pub(crate) struct Service {
    key_id: u32,
    request: hmac::Key,
    ack: hmac::Key,
    /// Requests that passed every check.
    pub(crate) accepted: std::cell::Cell<u64>,
}

fn mac(key: &hmac::Key, parts: &[&[u8]]) -> [u8; 32] {
    let mut c = hmac::Context::with_key(key);
    for p in parts {
        c.update(p);
    }
    c.sign().as_ref().try_into().unwrap()
}

fn key(bytes: &[u8]) -> hmac::Key {
    hmac::Key::new(hmac::HMAC_SHA256, bytes)
}

/// RFC 5869 extract and one 32-byte expand block, written out.
fn derive(key_id: u32, secret: &[u8; 32], label: &[u8]) -> [u8; 32] {
    let prk = mac(&key(b"BTPMTUR1 v1"), &[secret]);
    mac(&key(&prk), &[label, &key_id.to_le_bytes(), &[1]])
}

impl Service {
    pub(crate) fn new(key_id: u32, secret: &[u8; 32]) -> Self {
        Self {
            key_id,
            request: key(&derive(key_id, secret, b"BTPMTUR1 request key")),
            ack: key(&derive(key_id, secret, b"BTPMTUR1 ack key")),
            accepted: std::cell::Cell::new(0),
        }
    }

    /// The 144-byte ACK of a request payload, or `None` (a silent drop) at
    /// the first failed check of section 8.5 steps 1-7.
    pub(crate) fn answer(&self, q: &[u8], udp_ip: usize) -> Option<Vec<u8>> {
        let le = |at: usize| u32::from_le_bytes(q[at..at + 4].try_into().unwrap()) as usize;
        let n = q.len();
        let ok = n >= 144
            && q[..8] == *b"BTPMTUR1"
            && q[8..12] == [1, 1, 80, 0]
            && le(12) == self.key_id as usize
            && le(64) == n
            && le(60) == n + udp_ip
            && q[68..80].iter().all(|b| *b == 0)
            && q[80..n - 32].iter().all(|b| *b == 0)
            && q[16..32] != [0; 16]
            && q[32..48] != [0; 16]
            && q[48..56] != [0; 8]
            && mac(&self.request, &[b"BTPMTUR1 request", &q[..n - 32]]) == q[n - 32..];
        if !ok {
            return None;
        }
        self.accepted.set(self.accepted.get() + 1);
        let mut a = q[..80].to_vec();
        a[9] = 2;
        a[72..76].copy_from_slice(&(n as u32).to_le_bytes());
        a.extend_from_slice(&q[n - 32..]);
        self.sign(&mut a);
        Some(a)
    }

    /// (Re)compute the ACK tag over the first 112 bytes of `a`.
    pub(crate) fn sign(&self, a: &mut Vec<u8>) {
        let t = mac(&self.ack, &[b"BTPMTUR1 ack", &a[..112]]);
        a.truncate(112);
        a.extend_from_slice(&t);
    }

    /// The inner packet that answers the inner request `x`: addresses and
    /// ports swapped, the ACK as payload.
    pub(crate) fn reply(&self, x: &[u8]) -> Option<Vec<u8>> {
        let ip = if x[0] >> 4 == 4 { 20 } else { 40 };
        let ack = self.answer(&x[ip + 8..], ip + 8)?;
        Some(udp_packet(
            &x[..ip],
            true,
            u16::from_be_bytes([x[ip + 2], x[ip + 3]]),
            u16::from_be_bytes([x[ip], x[ip + 1]]),
            &ack,
        ))
    }
}

/// One IPv4 or IPv6 UDP packet with the addresses of `like` (swapped if
/// asked) and valid checksums.
pub(crate) fn udp_packet(like: &[u8], swap: bool, from: u16, to: u16, payload: &[u8]) -> Vec<u8> {
    let udp_len = (8 + payload.len()) as u16;
    let mut u = Vec::new();
    u.extend_from_slice(&from.to_be_bytes());
    u.extend_from_slice(&to.to_be_bytes());
    u.extend_from_slice(&udp_len.to_be_bytes());
    u.extend_from_slice(&[0, 0]);
    u.extend_from_slice(payload);
    let mut h;
    let pseudo;
    if like[0] >> 4 == 4 {
        let (a, b) = match swap {
            true => (&like[16..20], &like[12..16]),
            false => (&like[12..16], &like[16..20]),
        };
        h = vec![0x45, 0];
        h.extend_from_slice(&(20 + udp_len).to_be_bytes());
        h.extend_from_slice(&[0, 0, 0x40, 0, 64, 17, 0, 0]);
        h.extend_from_slice(a);
        h.extend_from_slice(b);
        let c = checksum(&[&h]);
        h[10..12].copy_from_slice(&c.to_be_bytes());
        pseudo = [a, b, &[0, 17], &udp_len.to_be_bytes()[..]].concat();
    } else {
        let (a, b) = match swap {
            true => (&like[24..40], &like[8..24]),
            false => (&like[8..24], &like[24..40]),
        };
        h = vec![0x60, 0, 0, 0];
        h.extend_from_slice(&udp_len.to_be_bytes());
        h.extend_from_slice(&[17, 64]);
        h.extend_from_slice(a);
        h.extend_from_slice(b);
        pseudo = [a, b, &u32::from(udp_len).to_be_bytes()[..], &[0, 0, 0, 17]].concat();
    }
    let c = match checksum(&[&pseudo, &u]) {
        0 => u16::MAX,
        c => c,
    };
    u[6..8].copy_from_slice(&c.to_be_bytes());
    h.extend_from_slice(&u);
    h
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn sha(b: &[u8]) -> String {
    hex(digest::digest(&digest::SHA256, b).as_ref())
}

fn credential() -> ResponderCredential {
    ResponderCredential::new(KEY_ID, &SecretKey::from_bytes(SECRET)).unwrap()
}

fn service() -> Service {
    Service::new(KEY_ID, &SECRET)
}

fn epoch() -> ResponderEpoch {
    ResponderEpoch::new(CLIENT_PORT, EPOCH).unwrap()
}

fn flow4() -> ResponderFlow {
    ResponderFlow::new(SRC4.into(), DST4.into(), PORT).unwrap()
}

fn flow6() -> ResponderFlow {
    ResponderFlow::new(SRC6.into(), DST6.into(), PORT).unwrap()
}

/// The request that leaves as `u` over S4 `s4`.
fn request(flow: ResponderFlow, u: u32, s4: u32) -> (Vec<u8>, ResponderRequest) {
    let mut pkt = vec![0xeeu8; (u - 32 - s4) as usize];
    let r = write_request(&credential(), &epoch(), flow, SEQ, NONCE, u, &mut pkt).unwrap();
    (pkt, r)
}

fn pending(r: ResponderRequest, kind: RequestKind) -> ResponderPending {
    ResponderPending {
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
            target: UdpPayloadBytes::new(r.request_u).unwrap(),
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

fn filter(flow: ResponderFlow) -> ClaimFilter {
    ClaimFilter {
        acks: [
            Some(AckReservation {
                flow,
                client_port: CLIENT_PORT,
                expires: None,
            }),
            None,
        ],
        ..ClaimFilter::default()
    }
}

fn verdict(p: &ResponderPending, x: &[u8]) -> Result<VerifiedResponderReply, Unmatched> {
    match_responder_reply(p, &credential(), x, rx())
}

/// The valid Base exchange over IPv4: pending request and its ACK packet.
fn base() -> (ResponderPending, Vec<u8>) {
    let (pkt, r) = request(flow4(), 1200, 0);
    let ack = service().reply(&pkt).expect("accepted");
    (pending(r, RequestKind::SecondaryProbe), ack)
}

/// The Base ACK with its payload edited, re-tagged under the right key and
/// re-checksummed, so that only the edited field is wrong.
fn edited(edit: impl Fn(&mut Vec<u8>)) -> (ResponderPending, Vec<u8>) {
    let (p, x) = base();
    let mut ack = x[28..].to_vec();
    edit(&mut ack);
    let mut signed = ack.clone();
    service().sign(&mut signed);
    (p, udp_packet(&x, false, PORT, CLIENT_PORT, &signed))
}

/// Claimed (a reservation is not evidence), then refused for `want`.
fn refused(p: &ResponderPending, x: &[u8], want: Unmatched) {
    assert_eq!(
        pre_claim(x, &filter(flow4()), 0),
        Some(Claim::Reply),
        "{:?}: reserved",
        want
    );
    assert_eq!(verdict(p, x).err(), Some(want));
}

// ------------------------------------------------------------------ vectors

/// R-K, R-V1 and R-V2 against the sealed values: both derived keys, the
/// exact request header, tag, payload and inner packet, and the ACK this
/// client accepts.
#[test]
fn responder_vectors_r_k_r_v1_r_v2() {
    let c = credential();
    assert_eq!(
        hex(c.keys()[0].bytes()),
        "e63783367181e8abf99112fa9e417d331cdaa1fa3dd3b7e68cef90d9cbebe569"
    );
    assert_eq!(
        hex(c.keys()[1].bytes()),
        "d8873484ad643ef0699de85a2e8b2a57b7940feb74674a99eb9e40637009afaa"
    );
    // The test service's own derivation gives the same sealed keys.
    assert_eq!(
        hex(&derive(KEY_ID, &SECRET, b"BTPMTUR1 request key")),
        hex(c.keys()[0].bytes())
    );
    assert_eq!(
        hex(&derive(KEY_ID, &SECRET, b"BTPMTUR1 ack key")),
        hex(c.keys()[1].bytes())
    );

    let (pkt, r) = request(flow4(), 1200, 0);
    assert_eq!(
        (r.inner_len, r.payload_len, pkt.len()),
        (1168, 1140, 1168),
        "L, Q"
    );
    let q = &pkt[28..];
    assert_eq!(
        hex(&q[..80]),
        "4254504d5455523101015000070000004142434445464748494a4b4c4d4e4f50\
         0102030405060708090a0b0c0d0e0f100200000000000000b004000090040000\
         74040000000000000000000000000000"
    );
    assert!(q[80..80 + 1028].iter().all(|b| *b == 0), "F = 1028 zeros");
    assert_eq!(
        hex(&q[1108..]),
        "6af57f711ec818f7c7c66a409c7024c7e0cdade3c5c0dc6e4b255dfc27071db2"
    );
    assert_eq!(hex(&r.tag), hex(&q[1108..]));
    assert_eq!(
        sha(q),
        "5025c15c6437245e49692a3cdf331b2ebacd8a42abc1f32639a82946d96e040b"
    );
    assert_eq!(
        hex(&pkt[..28]),
        "4500049000004000401121c10a4d00020a4d0001c35012bd047c0e61"
    );
    assert_eq!(
        sha(&pkt),
        "7ecb54ce94c312d99e6af24fd22b664ede4f5ccebdd0430e5ddfd1b744af4ba1"
    );
    let ack = service().answer(q, 28).expect("accepted");
    assert_eq!(ack.len(), 144);
    assert_eq!(
        hex(&ack[..80]),
        "4254504d5455523101025000070000004142434445464748494a4b4c4d4e4f50\
         0102030405060708090a0b0c0d0e0f100200000000000000b004000090040000\
         74040000000000007404000000000000"
    );
    assert_eq!(
        hex(&ack[112..]),
        "6f4e8d2831e6f17fa45f3c63c3302819d1918adbb917539ca306bbd0079eb1fe"
    );
    assert_eq!(
        sha(&ack),
        "0eea1cd97b66c9b84302bae7096d51acfdacdb0986693183b21e26c824f6db40"
    );
    let p = pending(r, RequestKind::SecondaryProbe);
    let v = verdict(&p, &service().reply(&pkt).unwrap()).unwrap();
    let (receipt, mapped, purpose, target) = v.parts_for_test();
    assert_eq!(receipt.handle, SendHandle(4));
    assert_eq!(receipt.arrived_at, MonotonicMillis(100));
    assert_eq!(mapped.get(), 1200, "the request U, not the ACK's");
    assert_eq!(purpose, SecondaryPurpose::Probe);
    assert_eq!(target, p.target);

    let (pkt, r) = request(flow4(), 204, 0);
    assert_eq!((r.inner_len, r.payload_len), (172, 144));
    assert_eq!(
        hex(&r.tag),
        "9c719ec1802ac4a6b383eb287de71da8d3bcd58dd0a87301b46d728b5846de4c"
    );
    let ack = service().answer(&pkt[28..], 28).unwrap();
    assert_eq!(
        hex(&ack[112..]),
        "3b8575ab62cf107bb65d3338e187e74885555d8e47d3b145abc76dec90c8145d"
    );
}

/// The section 4.7 rows of `boundary_cases` for tier R, IPv4 and IPv6: the
/// codec writes exactly the encodable sizes, with Q and F as listed.
#[test]
fn responder_boundary_cases() {
    // (family 4/6, S4, U, L, Q, F, encodable), as sealed.
    let rows: [(u8, u32, u32, i64, i64, i64, bool); 21] = [
        (4, 0, 203, 171, 143, 31, false),
        (4, 0, 204, 172, 144, 32, true),
        (4, 0, 208, 176, 148, 36, true),
        (4, 0, 200, 168, 140, 28, false),
        (4, 0, 548, 516, 488, 376, true),
        (4, 0, 1200, 1168, 1140, 1028, true),
        (4, 0, 1232, 1200, 1172, 1060, true),
        (6, 0, 223, 191, 143, 31, false),
        (6, 0, 224, 192, 144, 32, true),
        (6, 0, 216, 184, 136, 24, false),
        (6, 0, 548, 516, 468, 356, true),
        (6, 0, 1200, 1168, 1120, 1008, true),
        (4, 64, 267, 171, 143, 31, false),
        (4, 64, 268, 172, 144, 32, true),
        (4, 64, 272, 176, 148, 36, true),
        (4, 1064, 1267, 171, 143, 31, false),
        (4, 1064, 1268, 172, 144, 32, true),
        (4, 1064, 1272, 176, 148, 36, true),
        (4, 1064, 548, -548, -576, -688, false),
        (4, 1064, 1200, 104, 76, -36, false),
        (4, 1064, 1232, 136, 108, -4, false),
    ];
    for (family, s4, u, l, q, f, encodable) in rows {
        let flow = if family == 4 { flow4() } else { flow6() };
        assert_eq!(i64::from(u) - 32 - i64::from(s4), l);
        let mut pkt = vec![0u8; l.max(0) as usize];
        let got = write_request(&credential(), &epoch(), flow, SEQ, NONCE, u, &mut pkt);
        assert_eq!(got.is_ok(), encodable, "v{} S4 {} U {}", family, s4, u);
        match got {
            Ok(r) => {
                assert_eq!(i64::from(r.payload_len), q);
                assert_eq!(q - 112, f);
                assert_eq!(delimit(&pkt), Some(pkt.len()));
                assert!(service().reply(&pkt).is_some(), "the service accepts it");
            }
            Err(e) => assert_eq!(e, ResponderError::Size),
        }
    }
    // No identity, no request.
    let mut pkt = vec![0u8; 200];
    for (seq, nonce) in [(0, NONCE), (SEQ, [0; 16])] {
        assert_eq!(
            write_request(&credential(), &epoch(), flow4(), seq, nonce, 232, &mut pkt),
            Err(ResponderError::Identity)
        );
    }
}

fn profile(s4: u32, family: Family) -> Config {
    let (headers, base, floor) = match family {
        Family::Ipv4 => (20, 1200, 548),
        Family::Ipv6 => (40, 1232, 1232),
    };
    let u = |v| UdpPayloadBytes::new(v).unwrap();
    // A CAP_REQ carries S4 too; the bootstrap must fit it.
    Config {
        policy: Policy::Preferred,
        family,
        actual_ip_headers: headers,
        initial: u(base),
        floor: u(floor),
        bootstrap: u(base),
        capability_request: u(160 + s4),
        mandatory_control: u(160 + s4),
        configured_max: u(1500 - headers - 8),
        local_max: u(1500 - headers - 8),
        secondary: Some(SecondaryConfig {
            tier: Tier::R,
            inner_family: Family::Ipv4,
            scope: SecondaryScope::BeyondPeer,
            target: 11,
            credential: Some(7),
        }),
        ..Config::default()
    }
}

/// SZ-ACCEPT for R over inner IPv4: S4 1064 is refused on both outer
/// families; 340 and 1028 are the largest accepted, one more is refused.
#[test]
fn responder_s4_1064_refused() {
    for (s4, family, accepted) in [
        (0, Family::Ipv4, true),
        (64, Family::Ipv4, true),
        (340, Family::Ipv4, true),
        (341, Family::Ipv4, false),
        (1064, Family::Ipv4, false),
        (1028, Family::Ipv6, true),
        (1029, Family::Ipv6, false),
        (1064, Family::Ipv6, false),
    ] {
        let c = profile(s4, family);
        assert_eq!(c.secondary_accepted(), accepted, "S4 {} {:?}", s4, family);
        assert_eq!(
            Controller::new(c, [1; 16]).err(),
            (!accepted).then_some(ConfigError::UnsupportedAdapter),
            "S4 {} {:?}",
            s4,
            family
        );
        let sizes = c.secondary.unwrap().sizes(s4).unwrap();
        assert_eq!(sizes.0.get(), 204 + s4);
        assert_eq!(sizes.1.get(), (204 + s4 + 7) & !7);
    }
}

// ------------------------------------------------------- controller fixture

struct Run {
    c: Controller,
    now: u64,
    nonce: u8,
}

impl Run {
    fn event(&mut self, at: u64, e: Event) -> Actions {
        self.now = at;
        let a = self.c.on_event(MonotonicMillis(at), e);
        assert_eq!(a.error, None);
        a
    }

    fn send(&mut self, p: ProbeRequest, at: u64) {
        self.event(
            at,
            Event::Serialized {
                binding: p.binding,
                handle: p.handle,
                actual: p.target,
            },
        );
        self.event(
            at,
            Event::Sent {
                binding: p.binding,
                handle: p.handle,
                bytes: p.target.get(),
                accepted_at: MonotonicMillis(at),
            },
        );
    }

    /// A preferred controller with R configured, driven through E's terminal
    /// failure to the R readiness request (not yet sent).
    fn to_readiness() -> (Self, ProbeRequest) {
        let mut r = Run {
            c: Controller::new(profile(0, Family::Ipv4), [1; 16]).unwrap(),
            now: 1000,
            nonce: 1,
        };
        let mut next = r
            .event(
                1000,
                Event::SessionChanged {
                    session: Some(1),
                    epoch_nonce: [1; 16],
                },
            )
            .probe;
        loop {
            if let Some(p) = next.take() {
                if p.kind == RequestKind::SecondaryReadiness {
                    return (r, p);
                }
                assert_eq!(p.kind, RequestKind::Capability, "E first");
                let at = r.now;
                r.send(p, at);
            }
            let at = r.now + 500;
            assert!(at < 200_000);
            next = r.event(at, Event::Tick).probe;
        }
    }

    fn update(&mut self, at: u64, secondary: SecondaryConfig) -> Actions {
        self.nonce += 1;
        self.now = at;
        let config = Config {
            secondary: Some(secondary),
            ..profile(0, Family::Ipv4)
        };
        self.c.on_event(
            MonotonicMillis(at),
            Event::SecondaryChanged {
                config,
                epoch_nonce: [self.nonce; 16],
            },
        )
    }

    /// A reply this module's matcher verified for `p`.
    fn verified(&self, p: ProbeRequest, target: TargetId, at: u64) -> Event {
        let mut pkt = vec![0u8; p.target.get() as usize - 32];
        let r = write_request(
            &credential(),
            &epoch(),
            flow4(),
            p.id.sequence,
            NONCE,
            p.target.get(),
            &mut pkt,
        )
        .unwrap();
        let ack = service().reply(&pkt).unwrap();
        let pending = ResponderPending {
            request: r,
            probe: p,
            target,
        };
        Event::ResponderReply(
            match_responder_reply(
                &pending,
                &credential(),
                &ack,
                EchoReceive {
                    decrypt_session: Some(p.binding.session),
                    exact: true,
                    arrived_at: MonotonicMillis(at),
                },
            )
            .unwrap(),
        )
    }

    fn target(&self) -> TargetId {
        TargetId {
            id: 11,
            generation: self.c.status().secondary_generation,
        }
    }
}

/// A hard cap of 207, one below the U 208 readiness, leaves R unavailable
/// (`secondary_unsupported_profile`): no request follows, and nothing is
/// confirmed. At exactly 208 the request stands.
#[test]
fn responder_hard_cap_207_unavailable() {
    let cfg = |b: u32| {
        let u = |v| UdpPayloadBytes::new(v).unwrap();
        Config {
            bootstrap: u(b),
            ..profile(0, Family::Ipv4)
        }
    };
    // As the bootstrap cap (SZ-ACCEPT): 208 fits, 207 is refused.
    assert!(cfg(208).secondary_accepted());
    assert!(!cfg(207).secondary_accepted());
    assert_eq!(
        Controller::new(cfg(207), [1; 16]).err(),
        Some(ConfigError::UnsupportedAdapter)
    );
    // As a hard limit met during readiness.
    let (mut r, p) = Run::to_readiness();
    assert_eq!(p.target.get(), 208);
    let at = r.now;
    r.send(p, at);
    let a = r.event(
        at + 5,
        Event::LocalBound {
            binding: p.binding,
            maximum: UdpPayloadBytes::new(207).unwrap(),
        },
    );
    assert_eq!(a.probe, None);
    let s = r.c.status();
    assert!(
        matches!(
            s.reason,
            Reason::SecondaryUnsupportedProfile | Reason::BootstrapProfileTooLarge
        ),
        "{:?}",
        s.reason
    );
    assert_eq!((s.confirmed, s.operational), (None, None));
    for t in 1..40 {
        assert_eq!(r.event(at + 5 + 1000 * t, Event::Tick).probe, None);
    }
}

// -------------------------------------------------------- credential rules

/// A credential change retires the request in flight: its verified ACK is no
/// evidence, the reason is `credential_changed`, and E runs again.
#[test]
fn responder_credential_change_invalidates() {
    let (mut r, p) = Run::to_readiness();
    let at = r.now;
    r.send(p, at);
    let old = r.target();
    let before = r.c.status();
    let changed = SecondaryConfig {
        credential: Some(8),
        ..profile(0, Family::Ipv4).secondary.unwrap()
    };
    let a = r.update(at + 10, changed);
    assert_eq!(a.error, None);
    let s = r.c.status();
    assert_eq!(s.reason, Reason::CredentialChanged);
    assert_eq!((s.tier, s.state), (Tier::E, State::Capability));
    assert_eq!(s.secondary, SecondaryOutcome::None, "never a selection");
    assert_eq!(s.secondary_generation, before.secondary_generation + 1);
    assert_eq!(s.binding.evidence, before.binding.evidence + 1);
    assert!(s.operational <= before.operational, "the cap is kept");
    let e = r.verified(p, old, at + 20);
    r.event(at + 20, e);
    let s = r.c.status();
    assert_eq!(s.confirmed, None);
    assert_eq!(s.secondary, SecondaryOutcome::None);
}

/// A target may not move under the credential in use, whichever event
/// carries the change; nothing is applied. With a new credential it may.
#[test]
fn responder_target_change_requires_credential() {
    let (mut r, _) = Run::to_readiness();
    let before = r.c.status();
    let base = profile(0, Family::Ipv4);
    let moved = SecondaryConfig {
        target: 12,
        ..base.secondary.unwrap()
    };
    let at = r.now + 1;
    let refusal = Some(EventError::InvalidConfig(ConfigError::InvalidIdentity));
    let a = r.update(at, moved);
    assert_eq!(a.error, refusal);
    let config = Config {
        secondary: Some(moved),
        ..base
    };
    let a = r.c.on_event(
        MonotonicMillis(at),
        Event::ProfileChanged {
            profile: before.binding.profile + 1,
            config,
            epoch_nonce: [0x71; 16],
        },
    );
    assert_eq!(a.error, refusal, "with a profile change");
    let a = r.c.on_event(
        MonotonicMillis(at),
        Event::PathChanged {
            path: before.binding.path + 1,
            config,
            epoch_nonce: [0x72; 16],
        },
    );
    assert_eq!(a.error, refusal, "with a path change");
    assert_eq!(r.c.status(), before, "nothing applied");
    let a = r.update(
        at,
        SecondaryConfig {
            credential: Some(8),
            ..moved
        },
    );
    assert_eq!(a.error, None);
}

/// ABI-UPDATE: a target and its credential change together in one
/// transition, with reason 23 `target_changed` and not 24.
#[test]
fn responder_target_and_credential_one_transition_reason_23() {
    let (mut r, p) = Run::to_readiness();
    let at = r.now;
    r.send(p, at);
    let before = r.c.status();
    let a = r.update(
        at + 10,
        SecondaryConfig {
            target: 12,
            credential: Some(8),
            ..profile(0, Family::Ipv4).secondary.unwrap()
        },
    );
    assert_eq!(a.error, None);
    let s = r.c.status();
    assert_eq!(s.reason, Reason::TargetChanged);
    assert_eq!(s.secondary_generation, before.secondary_generation + 1);
    assert_eq!(s.binding.evidence, before.binding.evidence + 1);
    assert_eq!(
        a.cancellation.map(|c| c.reason),
        Some(Reason::TargetChanged)
    );
}

/// No formatted value of any type that holds or saw the credential contains
/// secret, key, nonce, epoch or tag bytes.
#[test]
fn responder_secret_never_formatted() {
    let secret = SecretKey::from_bytes([0xab; 32]);
    let c = ResponderCredential::new(9, &secret).unwrap();
    let e = ResponderEpoch::new(CLIENT_PORT, [0xcd; 16]).unwrap();
    let mut pkt = vec![0u8; 176];
    let r = write_request(&c, &e, flow4(), 1, [0xef; 16], 208, &mut pkt).unwrap();
    let p = pending(r, RequestKind::SecondaryReadiness);
    let shown = format!("{:?} {:?} {:?} {:?} {:?} {:#?}", secret, c, e, r, p, c);
    assert!(shown.contains("<redacted>"), "{}", shown);
    let low = shown.to_lowercase();
    let mut hidden: Vec<Vec<u8>> = vec![
        vec![0xab; 32],
        vec![0xcd; 16],
        vec![0xef; 16],
        r.tag.to_vec(),
    ];
    hidden.extend(c.keys().iter().map(|k| k.bytes().to_vec()));
    for bytes in hidden {
        let decimal = format!("{:?}", &bytes[..4]);
        assert!(
            !low.contains(decimal.trim_matches(&['[', ']'][..])),
            "{}",
            low
        );
        assert!(!low.contains(&hex(&bytes[..4])), "{}", low);
    }
    assert!(shown.contains("key_id: 9"), "the identifier is public");
}

/// D-ZERO-a: the secret and both derived keys live in the shared
/// `Zeroizing` wrapper, and nothing of the secret is kept after derivation.
#[test]
fn responder_credential_wrapper_is_zeroizing() {
    fn zeroized_on_drop<T: zeroize::ZeroizeOnDrop>(_: &T) {}
    let secret = SecretKey::from_bytes(SECRET);
    zeroized_on_drop(secret.inner());
    let c = ResponderCredential::new(KEY_ID, &secret).unwrap();
    for k in c.keys() {
        let held: &zeroize::Zeroizing<[u8; 32]> = k.inner();
        zeroized_on_drop(held);
        assert_ne!(k.bytes(), &SECRET);
    }
    let source = include_str!("responder.rs").replace("\r\n", "\n");
    let fields = source
        .split("pub(crate) struct ResponderCredential {")
        .nth(1)
        .and_then(|s| s.split("\n}").next())
        .unwrap();
    assert!(fields.contains("request: SecretKey,") && fields.contains("ack: SecretKey,"));
    assert_eq!(fields.matches("SecretKey").count(), 2);
    assert!(!fields.contains("[u8"), "no plain array: {}", fields);
}

/// Credential values: a zero key identifier or secret is never one; hex is
/// exactly 64 digits. Equality is by value; the controller token by object.
#[test]
fn responder_credential_values() {
    let secret = SecretKey::from_bytes(SECRET);
    assert!(ResponderCredential::new(0, &secret).is_none());
    let text = hex(&SECRET);
    assert_eq!(SecretKey::from_hex(&text).unwrap().bytes(), &SECRET);
    assert_eq!(
        SecretKey::from_hex(&text.to_uppercase()).unwrap().bytes(),
        &SECRET
    );
    for bad in [
        String::new(),
        "0".repeat(64),
        text[..63].to_string(),
        format!("{}0", text),
        format!("{}g", &text[..63]),
        format!(" {}", &text[..63]),
        format!("+{}", &text[..63]),
        "\u{ff11}".repeat(64),
    ] {
        assert!(SecretKey::from_hex(&bad).is_none(), "{:?}", bad.len());
    }
    let (a, b) = (credential(), credential());
    assert_eq!(a, b);
    assert!(a.token() != 0 && a.token() != b.token());
    assert_ne!(a, ResponderCredential::new(8, &secret).unwrap());
    assert_ne!(
        a,
        ResponderCredential::new(KEY_ID, &SecretKey::from_bytes([1; 32])).unwrap()
    );
}

// -------------------------------------------------------------------- epoch

/// An epoch's port is in 49152..=65535 for every draw and uniform over it;
/// a zero client epoch or a failed draw gives none.
#[test]
fn responder_epoch_port_range_and_failures() {
    for (drawn, port) in [
        (0x0000u16, 49152u16),
        (0x3fff, 65535),
        (0xffff, 65535),
        (0xc350, 50000),
        (0x0350, 50000),
    ] {
        let e = ResponderEpoch::draw(|b| {
            match b.len() {
                2 => b.copy_from_slice(&drawn.to_be_bytes()),
                _ => b.fill(1),
            }
            Ok::<(), ()>(())
        })
        .unwrap();
        assert_eq!(e.client_port(), port);
    }
    assert!(ResponderEpoch::draw(|b| {
        b.fill(0);
        Ok::<(), ()>(())
    })
    .is_none());
    let mut calls = 0;
    assert!(ResponderEpoch::draw(|b| {
        calls += 1;
        b.fill(1);
        if calls == 2 {
            Err(())
        } else {
            Ok(())
        }
    })
    .is_none());
    assert!(ResponderEpoch::new(49151, EPOCH).is_none());
    assert!(ResponderFlow::new(SRC4.into(), DST4.into(), 0).is_none());
    assert!(ResponderFlow::new(SRC4.into(), SRC4.into(), 1).is_none());
    assert!(ResponderFlow::new(SRC4.into(), DST6.into(), 1).is_none());
}

// -------------------------------------------------------- matching, negative

#[test]
fn responder_wrong_key_id() {
    let (p, x) = edited(|a| a[12] = 8);
    refused(&p, &x, Unmatched::KeyId);
    // The credential now in use is another one than the request's.
    let (p, x) = base();
    let other = ResponderCredential::new(8, &SecretKey::from_bytes(SECRET)).unwrap();
    assert_eq!(
        match_responder_reply(&p, &other, &x, rx()).err(),
        Some(Unmatched::KeyId)
    );
}

#[test]
fn responder_wrong_epoch() {
    let (p, x) = edited(|a| a[31] ^= 1);
    refused(&p, &x, Unmatched::Epoch);
}

#[test]
fn responder_wrong_nonce() {
    let (p, x) = edited(|a| a[32] ^= 0x80);
    refused(&p, &x, Unmatched::Nonce);
}

#[test]
fn responder_wrong_sequence() {
    for at in [48, 55] {
        let (p, x) = edited(|a| a[at] ^= 1);
        refused(&p, &x, Unmatched::Sequence);
    }
}

#[test]
fn responder_wrong_mapping() {
    // request_u, inner_len, payload_len.
    for at in [56, 60, 64] {
        let (p, x) = edited(|a| a[at] ^= 1);
        refused(&p, &x, Unmatched::Mapping);
    }
}

#[test]
fn responder_wrong_received_len() {
    for q in [0u32, 1139, 1141, 144] {
        let (p, x) = edited(|a| a[72..76].copy_from_slice(&q.to_le_bytes()));
        refused(&p, &x, Unmatched::ReceivedLength);
    }
}

#[test]
fn responder_wrong_request_tag() {
    for at in [80, 111] {
        let (p, x) = edited(|a| a[at] ^= 1);
        refused(&p, &x, Unmatched::RequestTag);
    }
}

#[test]
fn responder_wrong_ack_tag() {
    let (p, x) = base();
    for at in [112, 143] {
        let mut ack = x[28..].to_vec();
        ack[at] ^= 1;
        let x = udp_packet(&x, false, PORT, CLIENT_PORT, &ack);
        refused(&p, &x, Unmatched::AckTag);
    }
    // A service holding another secret: every field right, the tag not.
    let other = ResponderCredential::new(KEY_ID, &SecretKey::from_bytes([1; 32])).unwrap();
    assert_eq!(
        match_responder_reply(&p, &other, &x, rx()).err(),
        Some(Unmatched::AckTag)
    );
}

#[test]
fn responder_wrong_header_fields() {
    // header_len, flags, the reserved word.
    for at in [10, 11, 68, 71, 76, 79] {
        let (p, x) = edited(|a| a[at] ^= 1);
        refused(&p, &x, Unmatched::Payload);
    }
}

#[test]
fn responder_ack_length_143() {
    let (p, x) = base();
    let short = udp_packet(&x, false, PORT, CLIENT_PORT, &x[28..171]);
    refused(&p, &short, Unmatched::Length);
}

#[test]
fn responder_ack_length_145() {
    let (p, x) = base();
    let mut ack = x[28..].to_vec();
    ack.push(0);
    let long = udp_packet(&x, false, PORT, CLIENT_PORT, &ack);
    refused(&p, &long, Unmatched::Length);
}

/// A nonzero wrong checksum is refused; over IPv4 a zero one is allowed,
/// over IPv6 it is not. A wrong UDP length is refused.
#[test]
fn responder_bad_udp_checksum() {
    let (p, x) = base();
    let mut bad = x.clone();
    bad[26] ^= 1;
    refused(&p, &bad, Unmatched::Udp);
    let mut absent = x.clone();
    absent[26..28].copy_from_slice(&[0, 0]);
    assert!(verdict(&p, &absent).is_ok(), "RFC 768: no checksum");
    let mut len = absent.clone();
    len[25] ^= 1;
    refused(&p, &len, Unmatched::Udp);
    let mut ip = x;
    ip[10] ^= 1;
    refused(&p, &ip, Unmatched::IpChecksum);

    let (pkt, r) = request(flow6(), 1200, 0);
    let p = pending(r, RequestKind::SecondaryProbe);
    let x = service().reply(&pkt).unwrap();
    assert!(verdict(&p, &x).is_ok());
    let mut absent = x.clone();
    absent[46..48].copy_from_slice(&[0, 0]);
    assert_eq!(verdict(&p, &absent).err(), Some(Unmatched::Udp));
    let mut bad = x;
    bad[47] ^= 1;
    assert_eq!(verdict(&p, &bad).err(), Some(Unmatched::Udp));
}

/// The discriminator is the exact 4-tuple, magic, version and kind: any
/// other UDP datagram, a request echoed back included, is ordinary traffic.
#[test]
fn responder_wrong_port_not_claimed() {
    let (_, x) = base();
    let f = filter(flow4());
    assert_eq!(pre_claim(&x, &f, 0), Some(Claim::Reply));
    let ack = &x[28..];
    for (from, to) in [
        (PORT + 1, CLIENT_PORT),
        (PORT, CLIENT_PORT + 1),
        (CLIENT_PORT, PORT),
    ] {
        let y = udp_packet(&x, false, from, to, ack);
        assert_eq!(pre_claim(&y, &f, 0), None, "{} -> {}", from, to);
    }
    // From us to the responder: addresses swapped.
    let y = udp_packet(&x, true, PORT, CLIENT_PORT, ack);
    assert_eq!(pre_claim(&y, &f, 0), None);
    for at in [0, 7, 8, 9] {
        let mut other = ack.to_vec();
        other[at] ^= 1;
        let y = udp_packet(&x, false, PORT, CLIENT_PORT, &other);
        assert_eq!(pre_claim(&y, &f, 0), None, "payload byte {}", at);
    }
    // Too short to carry the discriminator.
    let y = udp_packet(&x, false, PORT, CLIENT_PORT, &ack[..9]);
    assert_eq!(pre_claim(&y, &f, 0), None);
    // No reservation, no claim; TCP to the same ports is never one.
    assert_eq!(pre_claim(&x, &ClaimFilter::default(), 0), None);
    let mut tcp = x.clone();
    tcp[9] = 6;
    assert_eq!(pre_claim(&tcp, &f, 0), None);
    // A retained previous port is claimed until its expiry only.
    let mut g = filter(flow4());
    g.acks[1] = g.acks[0].map(|r| AckReservation {
        expires: Some(20_000),
        ..r
    });
    g.acks[0] = g.acks[0].map(|r| AckReservation {
        client_port: CLIENT_PORT + 5,
        ..r
    });
    assert_eq!(pre_claim(&x, &g, 19_999), Some(Claim::Reply));
    assert_eq!(pre_claim(&x, &g, 20_000), None);
}

/// `x` with its UDP length field, at `at`, saying `len`; the IP packet and
/// every payload byte stay as they are.
fn declaring(x: &[u8], at: usize, len: u16) -> Vec<u8> {
    let mut y = x.to_vec();
    y[at..at + 2].copy_from_slice(&len.to_be_bytes());
    y
}

/// The discriminator must lie inside the UDP datagram: IP bytes past its
/// declared length never complete it, whatever they hold, for the current
/// and a retained previous port. With all ten bytes declared and present the
/// packet is reserved however wrong the rest is, and only the exact ACK is
/// evidence.
#[test]
fn responder_short_udp_length_not_claimed() {
    let v4 = {
        let (p, mut x) = base();
        x[26..28].copy_from_slice(&[0, 0]); // IPv4 may omit the UDP checksum
        (flow4(), 20, p, x)
    };
    let v6 = {
        let (pkt, r) = request(flow6(), 1200, 0);
        let ack = service().reply(&pkt).unwrap();
        (flow6(), 40, pending(r, RequestKind::SecondaryProbe), ack)
    };
    for (flow, ip, p, x) in [v4, v6] {
        let current = filter(flow);
        let mut retained = filter(flow);
        retained.acks[1] = retained.acks[0].map(|r| AckReservation {
            expires: Some(20_000),
            ..r
        });
        retained.acks[0] = retained.acks[0].map(|r| AckReservation {
            client_port: CLIENT_PORT + 5,
            ..r
        });
        assert!(verdict(&p, &x).is_ok());
        for len in [0u16, 7, 8, 16, 17, 18, 19, 151, 152, 153, u16::MAX] {
            let y = declaring(&x, ip + 4, len);
            let want = (len >= 18).then_some(Claim::Reply);
            assert_eq!(pre_claim(&y, &current, 0), want, "declared {}", len);
            assert_eq!(pre_claim(&y, &retained, 19_999), want, "retained {}", len);
            // Expired, or disabled: nothing is reserved.
            assert_eq!(pre_claim(&y, &retained, 20_000), None);
            assert_eq!(pre_claim(&y, &ClaimFilter::default(), 0), None);
            // The match judges alone, too.
            assert_eq!(verdict(&p, &y).is_ok(), len == 152, "declared {}", len);
        }
        // The bytes must be there as well: a declared length supplies none.
        for (present, want) in [(17, None), (18, Some(Claim::Reply))] {
            let y = &x[..ip + present];
            assert_eq!(pre_claim(y, &current, 0), want, "present {}", present);
            assert_eq!(verdict(&p, y).err(), Some(Unmatched::Length));
        }
        // A short datagram, complete and valid by itself, whose IP packet
        // goes on with the bytes the discriminator would need.
        let mut y = udp_packet(&x[..ip], false, PORT, CLIENT_PORT, &x[ip + 8..ip + 17]);
        y.extend_from_slice(&x[ip + 17..]);
        assert_eq!(y.len(), x.len());
        assert_eq!(pre_claim(&y, &current, 0), None, "trailing IP bytes");
    }
}

/// A first fragment is judged by the same two bounds: a short declared
/// length or a cut discriminator reserves nothing, so no sink follows; a
/// complete one is reserved although its datagram is longer than this part.
#[test]
fn responder_short_udp_first_fragment_not_claimed() {
    let (_, x4) = base();
    let (pkt, _) = request(flow6(), 1200, 0);
    let x6 = service().reply(&pkt).unwrap();
    let mut h4 = x4[..20].to_vec();
    h4[4..8].copy_from_slice(&[1, 1, 0x20, 0]);
    let mut h6 = x6[..40].to_vec();
    h6[6] = 44;
    h6.extend_from_slice(&[17, 0, 0, 1, 0, 0, 1, 1]);
    for (flow, head, udp) in [(flow4(), h4, &x4[20..]), (flow6(), h6, &x6[40..])] {
        let first = |present: usize, declared: u16| {
            let mut y = head.clone();
            y.extend_from_slice(&declaring(&udp[..present], 4, declared));
            match flow.family() {
                Family::Ipv4 => y[2..4].copy_from_slice(&(20 + present as u16).to_be_bytes()),
                Family::Ipv6 => y[4..6].copy_from_slice(&(8 + present as u16).to_be_bytes()),
            }
            pre_claim(&y, &filter(flow), 0)
        };
        let claim = Some(Claim::FirstFragment {
            source: flow.target,
            destination: flow.source,
            protocol: 17,
            id: 0x0101,
        });
        for (present, declared) in [(24, 0), (24, 8), (24, 16), (24, 17), (16, 152), (17, 152)] {
            assert_eq!(first(present, declared), None, "{}/{}", present, declared);
        }
        for (present, declared) in [(18, 18), (18, 152), (24, 18), (24, 152), (24, u16::MAX)] {
            assert_eq!(first(present, declared), claim, "{}/{}", present, declared);
        }
    }
}

/// A first fragment carrying the discriminator is reserved and never
/// evidence, IPv4 or IPv6; a later one is reserved only by a live sink.
#[test]
fn responder_fragmented_ack_rejected() {
    let (p, x) = base();
    let mut first = x[..100].to_vec();
    first[2..4].copy_from_slice(&100u16.to_be_bytes());
    first[4..6].copy_from_slice(&0x0101u16.to_be_bytes());
    first[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
    first[10..12].copy_from_slice(&[0, 0]);
    let c = checksum(&[&first[..20]]);
    first[10..12].copy_from_slice(&c.to_be_bytes());
    let mut f = filter(flow4());
    let claim = pre_claim(&first, &f, 0);
    assert_eq!(
        claim,
        Some(Claim::FirstFragment {
            source: DST4.into(),
            destination: SRC4.into(),
            protocol: 17,
            id: 0x0101,
        })
    );
    assert_eq!(verdict(&p, &first).err(), Some(Unmatched::Fragment));
    let mut later = x[..60].to_vec();
    later[2..4].copy_from_slice(&60u16.to_be_bytes());
    later[4..6].copy_from_slice(&0x0101u16.to_be_bytes());
    later[6..8].copy_from_slice(&10u16.to_be_bytes());
    assert_eq!(pre_claim(&later, &f, 0), None);
    f.sink = Some(FragmentSink {
        source: DST4.into(),
        destination: SRC4.into(),
        protocol: 17,
        id: 0x0101,
        expires: 50,
    });
    assert_eq!(pre_claim(&later, &f, 49), Some(Claim::Fragment));
    assert_eq!(pre_claim(&later, &f, 50), None);
    later[9] = 1;
    assert_eq!(pre_claim(&later, &f, 49), None, "another protocol");

    // IPv6: one Fragment header directly followed by UDP.
    let (pkt, r) = request(flow6(), 1200, 0);
    let x = service().reply(&pkt).unwrap();
    let mut first = x[..40].to_vec();
    first[6] = 44;
    first.extend_from_slice(&[17, 0, 0, 1, 0, 0, 0, 77]);
    first.extend_from_slice(&x[40..100]);
    let f = filter(flow6());
    assert!(matches!(
        pre_claim(&first, &f, 0),
        Some(Claim::FirstFragment {
            protocol: 17,
            id: 77,
            ..
        })
    ));
    let p = pending(r, RequestKind::SecondaryProbe);
    assert_eq!(verdict(&p, &first).err(), Some(Unmatched::Fragment));
    // An atomic fragment (offset 0, M clear) is not a claim.
    first[43] = 0;
    assert_eq!(pre_claim(&first, &f, 0), None);
}

/// The receive facts gate evidence: another decrypting session, none, or an
/// inexact receive.
#[test]
fn responder_old_session_stale() {
    let (p, x) = base();
    for session in [Some(4), Some(6), None] {
        let facts = EchoReceive {
            decrypt_session: session,
            ..rx()
        };
        assert_eq!(
            match_responder_reply(&p, &credential(), &x, facts).err(),
            Some(Unmatched::StaleSession)
        );
    }
    let facts = EchoReceive {
        exact: false,
        ..rx()
    };
    assert_eq!(
        match_responder_reply(&p, &credential(), &x, facts).err(),
        Some(Unmatched::Inexact)
    );
}

/// The addresses are matched too, not only claimed.
#[test]
fn responder_wrong_addresses() {
    let (p, x) = base();
    for at in [12, 16] {
        let mut like = x[..20].to_vec();
        like[at + 3] ^= 4;
        let y = udp_packet(&like, false, PORT, CLIENT_PORT, &x[28..]);
        assert_eq!(pre_claim(&y, &filter(flow4()), 0), None);
        assert_eq!(verdict(&p, &y).err(), Some(Unmatched::Source));
    }
}

// ----------------------------------------------------------- padded_receive

/// The sealed `padded_receive` R rows: the exact carriers, the ACK of R-V1.
const PAD_R4: &str = "450000ac00004000401125a50a4d00010a4d000212bdc350009834a4\
4254504d5455523101025000070000004142434445464748494a4b4c4d4e4f500102030405060708\
090a0b0c0d0e0f100200000000000000b00400009004000074040000000000007404000000000000\
6af57f711ec818f7c7c66a409c7024c7e0cdade3c5c0dc6e4b255dfc27071db2\
6f4e8d2831e6f17fa45f3c63c3302819d1918adbb917539ca306bbd0079eb1fe00000000";
const PAD_R6: &str = "6000000000981140fd000077000000000000000000000001\
fd00007700000000000000000000000212bdc35000984e4e\
4254504d5455523101025000070000004142434445464748494a4b4c4d4e4f500102030405060708\
090a0b0c0d0e0f100200000000000000b00400009004000074040000000000007404000000000000\
6af57f711ec818f7c7c66a409c7024c7e0cdade3c5c0dc6e4b255dfc27071db2\
6f4e8d2831e6f17fa45f3c63c3302819d1918adbb917539ca306bbd0079eb1fe";

/// PAD-R4, PAD-R6-content and PAD-R4-truncated, delimited as the receive
/// path does: padding of any content is outside the match, and a truncated
/// carrier is not a claim.
#[test]
fn responder_padded_receive_rows() {
    let (_, r) = request(flow4(), 1200, 0);
    let p4 = pending(r, RequestKind::SecondaryProbe);
    let p6 = ResponderPending {
        request: ResponderRequest { flow: flow6(), ..r },
        ..p4
    };
    let mut v6 = unhex(PAD_R6);
    assert_eq!(v6.len(), 192);
    v6.resize(256, 0);
    let v4 = unhex(PAD_R4);
    assert_eq!(v4.len(), 176);
    for (mut carrier, flow, p, len) in [(v4.clone(), flow4(), p4, 172), (v6, flow6(), p6, 192)] {
        for fill in [None, Some(0xa5)] {
            if let Some(b) = fill {
                carrier[len..].iter_mut().for_each(|x| *x = b);
            }
            let n = delimit(&carrier).unwrap();
            assert_eq!(n, len);
            assert_eq!(
                pre_claim(&carrier[..n], &filter(flow), 0),
                Some(Claim::Reply)
            );
            assert!(verdict(&p, &carrier[..n]).is_ok());
        }
        // The carrier itself, padding included, is no ACK.
        assert_eq!(verdict(&p, &carrier).err(), Some(Unmatched::Length));
    }
    assert_eq!(delimit(&v4[..170]), None, "declared 172 > carrier 170");
}
