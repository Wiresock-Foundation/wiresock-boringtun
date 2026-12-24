// Copyright (c) 2026 Vadim Smirnov (doing business as WireSock). All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

//! DPLPMTUD Device owner regressions. Everything here drives the production
//! owner entry points (`service`, `commit_shared`, `ingress_connected`,
//! `tun_write`, `writable`, `disable`, `write_status`) with two real
//! handshaking tunnels, real loopback UDP sockets built by the production
//! qualified-socket factory, the device's own anonymous peer lookup and
//! authentication, and the existing `udp_diagnostics` single-attempt seam
//! (its fault plan and journal). Owner time is explicit, so every deadline
//! is exact. No test mints verified evidence: confirmation only ever comes
//! from an authenticated datagram the other tunnel answered.

use super::inner_mtu::FeedbackSink;
use super::peer::Peer;
use super::pmtu::*;
use super::pmtu_socket;
use super::udp_diagnostics::{
    self, diag_lock, DeviceUdpDiagnostics, DiagGuard, FaultRule, JournalEvent, ListenerId, Op,
    PmtuSocket, SendOutcome, Site, Step,
};
use crate::noise::amnezia::AmneziaConfig;
use crate::noise::handshake::ObfuscationRanges;
use crate::noise::pmtu_control::mandatory_sizes;
use crate::noise::{Tunn, TunnResult};
use crate::pmtu::{CapabilityOutcome, MonotonicMillis, Policy, Status};
use crate::x25519;
use parking_lot::Mutex;
use rand_core::OsRng;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap};
use std::mem::MaybeUninit;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

// ---------------------------------------------------------------- fixture

/// A recording TUN stand-in: every inner packet written, and a scripted
/// write count for feedback injection failures.
#[derive(Default)]
struct Sink {
    v4: RefCell<Vec<Vec<u8>>>,
    v6: RefCell<Vec<Vec<u8>>>,
    /// When set, every write reports this many bytes.
    count: Cell<Option<usize>>,
}

impl FeedbackSink for Sink {
    fn reported_prefix(&self) -> usize {
        0
    }
    fn write4(&self, packet: &[u8]) -> usize {
        self.v4.borrow_mut().push(packet.to_vec());
        self.count.get().unwrap_or(packet.len())
    }
    fn write6(&self, packet: &[u8]) -> usize {
        self.v6.borrow_mut().push(packet.to_vec());
        self.count.get().unwrap_or(packet.len())
    }
}

struct End {
    secret: x25519::StaticSecret,
    public: x25519::PublicKey,
    index: u32,
    peer: Arc<Mutex<Peer>>,
    shared: SharedSocket,
    addr: SocketAddr,
    sink: Sink,
}

struct Net {
    /// The diagnostics test lock; `None` for a sibling sharing another
    /// fixture's lock (a second Device of the same process).
    _guard: Option<DiagGuard>,
    diag: DeviceUdpDiagnostics,
    process: Arc<ProcessPmtu>,
    tun: TunFacts,
    amnezia: AmneziaConfig,
    a: End,
    b: End,
    clock: Cell<u64>,
    fwmark: Cell<Option<u32>>,
    /// Whether the anonymous ingress gives `authenticate` the reading's
    /// arrival (as production does); off, only the commit previews a move.
    arrival: Cell<bool>,
    /// An inner source the peer's AllowedIPs no longer route to it.
    disowned: Cell<Option<IpAddr>>,
}

fn shared_socket(ipv6: bool) -> SharedSocket {
    let sock = pmtu_socket::new_shared(ipv6, 0, None).expect("qualified socket");
    let readback = pmtu_socket::readback(&sock, ipv6).unwrap();
    SharedSocket {
        sock,
        sem: pmtu_socket::semantic_id().expect("semantic identity"),
        id: ListenerId {
            family: if ipv6 {
                udp_diagnostics::Family::V6
            } else {
                udp_diagnostics::Family::V4
            },
            gen: udp_diagnostics::allocate_generation(),
        },
        readback,
    }
}

fn local_addr(s: &SharedSocket, ipv6: bool) -> SocketAddr {
    let port = s.sock.local_addr().unwrap().as_socket().unwrap().port();
    if ipv6 {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), port)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
    }
}

fn settings(policy: Policy) -> PmtuSettings {
    PmtuSettings {
        policy,
        fallback_u: Some(1200),
        ..PmtuSettings::default()
    }
}

fn truthful_tun() -> TunFacts {
    TunFacts {
        ipv4: Some(Ipv4Addr::new(10, 9, 0, 1)),
        ipv6: Some("fd00:9::1".parse().unwrap()),
        known: true,
        ..TunFacts::default()
    }
}

fn ipv6_available() -> bool {
    socket2::Socket::new(
        socket2::Domain::IPV6,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )
    .and_then(|s| s.bind(&std::net::SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0).into()))
    .is_ok()
}

impl Net {
    fn new(a: Option<Policy>, b: Option<Policy>) -> Self {
        Self::with(a, b, AmneziaConfig::default(), false)
    }

    fn with(a: Option<Policy>, b: Option<Policy>, amnezia: AmneziaConfig, ipv6: bool) -> Self {
        Self::with_process(a, b, amnezia, ipv6, Arc::new(ProcessPmtu::new()))
    }

    fn with_process(
        a: Option<Policy>,
        b: Option<Policy>,
        amnezia: AmneziaConfig,
        ipv6: bool,
        process: Arc<ProcessPmtu>,
    ) -> Self {
        let guard = diag_lock();
        let diag = DeviceUdpDiagnostics::for_tests(&guard);
        Self::build(a, b, amnezia, ipv6, process, Some(guard), diag)
    }

    /// A second Device of the same process: its own sockets, tunnels and
    /// diagnostics, the same process-wide PMTU resources.
    fn sibling(&self, a: Option<Policy>, b: Option<Policy>) -> Self {
        let diag = DeviceUdpDiagnostics::for_tests(self._guard.as_ref().expect("primary"));
        Self::build(
            a,
            b,
            self.amnezia.clone(),
            false,
            Arc::clone(&self.process),
            None,
            diag,
        )
    }

    fn build(
        a: Option<Policy>,
        b: Option<Policy>,
        amnezia: AmneziaConfig,
        ipv6: bool,
        process: Arc<ProcessPmtu>,
        guard: Option<DiagGuard>,
        diag: DeviceUdpDiagnostics,
    ) -> Self {
        let keys = || {
            let secret = x25519::StaticSecret::random_from_rng(OsRng);
            let public = x25519::PublicKey::from(&secret);
            (secret, public)
        };
        let (sa, pa) = keys();
        let (sb, pb) = keys();
        let (sha, shb) = (shared_socket(ipv6), shared_socket(ipv6));
        let (aa, ab) = (local_addr(&sha, ipv6), local_addr(&shb, ipv6));
        let peer = |secret: &x25519::StaticSecret,
                    remote: x25519::PublicKey,
                    index: u32,
                    endpoint: SocketAddr,
                    policy: Option<Policy>| {
            let tunn = Tunn::new_with_obfuscation(
                secret.clone(),
                remote,
                None,
                None,
                index,
                None,
                ObfuscationRanges::default(),
                amnezia.clone(),
            )
            .unwrap();
            let mut p = Peer::new(tunn, index, Some(endpoint), None);
            if let Some(policy) = policy {
                p.pmtu = Some(Box::new(
                    PeerPmtu::new(&process, settings(policy), &amnezia, Some(endpoint)).unwrap(),
                ));
            }
            Arc::new(Mutex::new(p))
        };
        let peer_a = peer(&sa, pb, 1, ab, a);
        let peer_b = peer(&sb, pa, 2, aa, b);
        Net {
            _guard: guard,
            diag,
            process,
            tun: truthful_tun(),
            amnezia,
            a: End {
                secret: sa,
                public: pa,
                index: 1,
                peer: peer_a,
                shared: sha,
                addr: aa,
                sink: Sink::default(),
            },
            b: End {
                secret: sb,
                public: pb,
                index: 2,
                peer: peer_b,
                shared: shb,
                addr: ab,
                sink: Sink::default(),
            },
            clock: Cell::new(0),
            fwmark: Cell::new(None),
            arrival: Cell::new(true),
            disowned: Cell::new(None),
        }
    }

    fn end(&self, a: bool) -> &End {
        if a {
            &self.a
        } else {
            &self.b
        }
    }

    fn remote_key(&self, to_a: bool) -> x25519::PublicKey {
        self.end(!to_a).public
    }

    fn env<'a>(&'a self, end: &'a End, clock: &'a dyn Fn() -> MonotonicMillis) -> Env<'a> {
        let v6 = end.addr.is_ipv6();
        Env {
            process: &self.process,
            diag: &self.diag,
            shared4: (!v6).then_some(&end.shared),
            shared6: v6.then_some(&end.shared),
            fwmark: self.fwmark.get(),
            sink: &end.sink,
            tun: &self.tun,
            clock,
        }
    }

    fn at(&self, now: u64) -> MonotonicMillis {
        self.clock.set(now);
        MonotonicMillis(now)
    }

    /// The scheduled service of one end, as the device's timer round runs it.
    fn service(&self, a: bool, now: u64) -> Followup {
        let end = self.end(a);
        let now = self.at(now);
        let clock = || MonotonicMillis(self.clock.get());
        let env = self.env(end, &clock);
        let mut p = end.peer.lock();
        if p.pmtu.is_some() {
            service(&mut p, &env, now)
        } else {
            let mut dst = vec![0u8; super::MAX_UDP_SIZE];
            let to = p.endpoint().addr.unwrap();
            if let TunnResult::WriteToNetwork(packet) = p.update_timers(&mut dst) {
                end.shared.sock.send_to(packet, &to.into()).unwrap();
            }
            Followup::default()
        }
    }

    /// One TUN packet at one end, as the device's TUN handler hands it over.
    fn write(&self, a: bool, packet: &[u8], now: u64) -> Followup {
        let end = self.end(a);
        let now = self.at(now);
        let clock = || MonotonicMillis(self.clock.get());
        let env = self.env(end, &clock);
        let mut p = end.peer.lock();
        if p.pmtu.is_some() {
            tun_write(&mut p, &env, packet, now)
        } else {
            let mut dst = vec![0u8; super::MAX_UDP_SIZE];
            let to = p.endpoint().addr.unwrap();
            if let TunnResult::WriteToNetwork(wire) = p.tunnel.encapsulate(packet, &mut dst) {
                end.shared.sock.send_to(wire, &to.into()).unwrap();
            }
            Followup::default()
        }
    }

    /// The real writable event of one end's pinned socket.
    fn writable(&self, a: bool, now: u64) -> Followup {
        let end = self.end(a);
        let now = self.at(now);
        let clock = || MonotonicMillis(self.clock.get());
        let env = self.env(end, &clock);
        let mut p = end.peer.lock();
        let Some(socket) = p.pmtu.as_ref().and_then(|o| o.pinned_socket()) else {
            return Followup::default();
        };
        writable(&mut p, &env, socket, now)
    }

    /// Take every datagram queued for one end, from its connected socket if
    /// it has one, then its shared socket.
    fn take(&self, to_a: bool) -> Vec<(Vec<u8>, SocketAddr, bool)> {
        let end = self.end(to_a);
        let mut out = Vec::new();
        loop {
            let mut buf = vec![MaybeUninit::<u8>::uninit(); super::MAX_UDP_SIZE];
            let conn = end
                .peer
                .lock()
                .endpoint()
                .conn
                .as_ref()
                .map(|c| c.try_clone().unwrap());
            let got = conn
                .as_ref()
                .and_then(|c| c.recv_from(&mut buf).ok().map(|r| (r, true)))
                .or_else(|| end.shared.sock.recv_from(&mut buf).ok().map(|r| (r, false)));
            let Some(((len, from), connected)) = got else {
                break;
            };
            // Safety: recv_from initialized the first `len` bytes.
            let data: Vec<u8> = buf[..len]
                .iter()
                .map(|b| unsafe { b.assume_init() })
                .collect();
            out.push((data, from.as_socket().unwrap(), connected));
        }
        out
    }

    fn deliver(&self, to_a: bool, now: u64) -> usize {
        let taken = self.take(to_a);
        for (data, from, connected) in &taken {
            self.ingress(to_a, data, *from, *connected, now);
        }
        taken.len()
    }

    /// The production ingress of one datagram at one end: the connected
    /// read, or the anonymous ingress -- the device's own peer lookup and
    /// authentication (`authenticate_anonymous`) -- and its commit.
    fn ingress(
        &self,
        to_a: bool,
        data: &[u8],
        from: SocketAddr,
        connected: bool,
        now: u64,
    ) -> Followup {
        let end = self.end(to_a);
        let now = self.at(now);
        let clock = || MonotonicMillis(self.clock.get());
        let env = self.env(end, &clock);
        let disowned = self.disowned.get();
        let owns = |a: IpAddr| Some(a) != disowned;
        let mut dst = vec![0u8; super::MAX_UDP_SIZE];
        if connected {
            let mut p = end.peer.lock();
            if p.pmtu.is_some() {
                return ingress_connected(&mut p, &env, data, from, &owns, now, &mut dst);
            }
        }
        let mut peers = HashMap::new();
        peers.insert(self.remote_key(to_a), Arc::clone(&end.peer));
        let mut by_idx = HashMap::new();
        by_idx.insert(end.index, Arc::clone(&end.peer));
        let limiter = crate::noise::rate_limiter::RateLimiter::new(&end.public, 100);
        let obf = ObfuscationRanges::default();
        let candidates = self.amnezia.inbound_candidates(obf, data);
        let outcome = crate::noise::inbound::receive(
            &self.amnezia,
            obf,
            &limiter,
            Some(from.into()),
            &candidates,
            data,
            |packet| {
                super::authenticate_anonymous(
                    &peers,
                    &by_idx,
                    &end.secret,
                    &end.public,
                    packet,
                    &mut dst[..],
                    self.arrival.get().then(|| (from, env.path())),
                )
            },
        );
        let crate::noise::inbound::Inbound::Accepted((_, mut p, packet)) = outcome else {
            return Followup::default();
        };
        if p.pmtu.is_some() {
            return commit_shared(&mut p, &env, packet, from, data, None, &owns, now, &mut dst);
        }
        match super::commit_anonymous(&mut p, packet, from, data, None, &mut dst) {
            TunnResult::WriteToNetwork(reply) => {
                end.shared.sock.send_to(reply, &from.into()).unwrap();
                let mut more = vec![0u8; super::MAX_UDP_SIZE];
                while let TunnResult::WriteToNetwork(q) = p.tunnel.decapsulate(None, &[], &mut more)
                {
                    end.shared.sock.send_to(q, &from.into()).unwrap();
                }
            }
            TunnResult::WriteToTunnelV4(packet, _) => {
                end.sink.write4(packet);
            }
            TunnResult::WriteToTunnelV6(packet, _) => {
                end.sink.write6(packet);
            }
            _ => {}
        }
        Followup::default()
    }

    /// Service both ends at `now` and exchange until the wire is quiet.
    fn tick(&self, now: u64) {
        self.service(true, now);
        self.service(false, now);
        for _ in 0..8 {
            if self.deliver(false, now) + self.deliver(true, now) == 0 {
                break;
            }
        }
    }

    fn run(&self, from: u64, to: u64, step: u64) {
        let mut t = from;
        while t <= to {
            self.tick(t);
            t += step;
        }
    }

    fn status(&self, a: bool) -> Status {
        self.end(a)
            .peer
            .lock()
            .pmtu
            .as_ref()
            .unwrap()
            .controller_status()
    }

    fn owner<R>(&self, a: bool, f: impl FnOnce(&mut PeerPmtu) -> R) -> R {
        f(self.end(a).peer.lock().pmtu.as_mut().unwrap())
    }

    fn counters(&self, a: bool) -> Counters {
        self.owner(a, |o| o.counters())
    }

    /// A's first packet brings the session up; then both ends run until E
    /// settles. Returns the time reached.
    fn establish(&self, packet: &[u8]) -> u64 {
        self.write(true, packet, 0);
        self.run(0, 6_000, 250);
        6_000
    }

    fn attempts(&self, site: Site) -> usize {
        self.diag.attempts(site)
    }
}

fn checksum(header: &[u8]) -> u16 {
    let mut sum = 0u32;
    for chunk in header.chunks(2) {
        sum += u32::from(u16::from_be_bytes([chunk[0], *chunk.get(1).unwrap_or(&0)]));
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// A valid IPv4/UDP packet of `len` bytes from 10.9.0.2 to 10.8.0.1.
fn ipv4(len: usize, df: bool) -> Vec<u8> {
    let mut p = vec![0u8; len];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(len as u16).to_be_bytes());
    p[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
    p[6] = if df { 0x40 } else { 0 };
    p[8] = 64;
    p[9] = 17;
    p[12..16].copy_from_slice(&[10, 9, 0, 2]);
    p[16..20].copy_from_slice(&[10, 8, 0, 1]);
    let c = checksum(&p[..20]);
    p[10..12].copy_from_slice(&c.to_be_bytes());
    for (i, b) in p[20..].iter_mut().enumerate() {
        *b = (i % 251) as u8;
    }
    p
}

/// A valid IPv6/UDP packet of `len` bytes.
fn ipv6(len: usize) -> Vec<u8> {
    let mut p = vec![0u8; len];
    p[0] = 0x60;
    p[4..6].copy_from_slice(&((len - 40) as u16).to_be_bytes());
    p[6] = 17;
    p[7] = 64;
    p[8..24].copy_from_slice(&"fd00:9::2".parse::<Ipv6Addr>().unwrap().octets());
    p[24..40].copy_from_slice(&"fd00:8::1".parse::<Ipv6Addr>().unwrap().octets());
    p
}

fn fail_sends(net: &Net, site: Site, script: Vec<Step>) {
    net.diag.plan(vec![FaultRule {
        op: Op::Send,
        site: Some(site),
        socket: None,
        dest: None,
        script,
    }]);
}

/// Fail only one end's sends: those addressed to `dest`.
fn fail_sends_to(net: &Net, dest: SocketAddr, script: Vec<Step>) {
    net.diag.plan(vec![FaultRule {
        op: Op::Send,
        site: None,
        socket: None,
        dest: Some(dest),
        script,
    }]);
}

// ================================================================ step 1

#[test]
fn pmtu_default_disabled_is_legacy() {
    // A peer section without PMTU keys, and one that says `disabled`,
    // resolve to no owner, no socket and no change.
    let process = Arc::new(ProcessPmtu::new());
    let amnezia = AmneziaConfig::default();
    let empty = PmtuUpdate::default();
    assert!(matches!(
        prepare(
            &process,
            None,
            &empty,
            &amnezia,
            None,
            false,
            &mut || Ok(())
        ),
        Ok(Plan::Keep)
    ));
    let mut disabled = PmtuUpdate::default();
    assert_eq!(disabled.parse("pmtu_policy", "disabled"), Some(Ok(())));
    assert!(matches!(
        prepare(
            &process,
            None,
            &disabled,
            &amnezia,
            None,
            false,
            &mut || Ok(())
        ),
        Ok(Plan::Keep)
    ));
    assert!(!DevicePmtu::new(Arc::clone(&process)).has_sockets());
    // Two default peers exchange data with no owner on either side and no
    // PMTU send site used: every legacy path, nothing else.
    let net = Net::new(None, None);
    net.write(true, &ipv4(300, true), 0);
    net.run(0, 2000, 250);
    net.write(true, &ipv4(300, true), 2000);
    net.run(2000, 3000, 250);
    assert!(net.a.peer.lock().pmtu.is_none() && net.b.peer.lock().pmtu.is_none());
    assert_eq!(net.b.sink.v4.borrow().len(), 2, "both packets delivered");
    assert_eq!(
        net.attempts(Site::PmtuShared) + net.attempts(Site::PmtuConnected),
        0
    );
    assert_eq!(process.pool_used(), 0);
    // No E magic ever reached B's TUN.
    for p in net.b.sink.v4.borrow().iter() {
        assert!(!p.starts_with(&crate::noise::pmtu_control::MAGIC));
    }
}

#[test]
fn pmtu_peer_config_validation_is_atomic() {
    let mut u = PmtuUpdate::default();
    // Every invalid spelling is refused, and refusing changes nothing staged.
    for (k, v) in [
        ("pmtu_policy", "on"),
        ("pmtu_policy", ""),
        ("pmtu_max_outer", "0"),
        ("pmtu_max_outer", "1501"),
        ("pmtu_max_outer", "-1"),
        ("pmtu_max_outer", "99999999999"),
        ("pmtu_max_outer", "+1400"),
        ("pmtu_fallback_u", "0"),
        ("pmtu_fallback_u", "65508"),
        ("pmtu_bootstrap_u", "0"),
        ("pmtu_receive_max_u", "0"),
        ("pmtu_receive_max_u", "none"),
        ("pmtu_local_ipv4", "192.0.2.77"),
        ("pmtu_local_ipv4", "127.0.0.1"),
        ("pmtu_local_ipv4", "fd00::1"),
        ("pmtu_local_ipv6", "::1"),
        ("pmtu_activate", "false"),
        ("pmtu_activate", "1"),
    ] {
        let before = u.clone();
        assert_eq!(u.parse(k, v), Some(Err(())), "{}={}", k, v);
        assert_eq!(u, before, "{}={} changed the staged section", k, v);
    }
    // An unknown `pmtu_` key is not staged; the UAPI parser refuses it.
    assert_eq!(u.parse("pmtu_unknown", "1"), None);
    assert_eq!(u.parse("endpoint", "1.2.3.4:5"), None, "not a PMTU key");
    // Valid values stage; omission keeps an existing setting.
    assert_eq!(u.parse("pmtu_policy", "endpoint_preferred"), Some(Ok(())));
    assert_eq!(u.parse("pmtu_max_outer", "1400"), Some(Ok(())));
    assert_eq!(u.parse("pmtu_fallback_u", "none"), Some(Ok(())));
    let base = PmtuSettings {
        receive_max_u: 9000,
        ..PmtuSettings::default()
    };
    let next = u.apply(base).unwrap();
    assert_eq!(next.policy, Policy::Preferred);
    assert_eq!(next.max_outer, 1400);
    assert_eq!(next.fallback_u, None);
    assert_eq!(next.receive_max_u, 9000, "omitted keys keep the old value");
    // An owner whose update is refused keeps its settings exactly.
    let process = Arc::new(ProcessPmtu::new());
    let amnezia = AmneziaConfig::default();
    let owner = PeerPmtu::new(&process, settings(Policy::Preferred), &amnezia, None).unwrap();
    let before = owner.settings();
    // A bootstrap cap below the mandatory handshake initiation.
    let bad = PmtuUpdate {
        bootstrap_u: Some(Some(100)),
        ..PmtuUpdate::default()
    };
    assert!(matches!(
        prepare(
            &process,
            Some(&owner),
            &bad,
            &amnezia,
            None,
            false,
            &mut || Ok(())
        ),
        Err(ConfigRefusal::BootstrapProfileTooLarge)
    ));
    assert_eq!(owner.settings(), before);
    // A refused opt-in builds nothing: no owner identity is spent on it.
    let too_small = PmtuUpdate {
        policy: Some(Policy::Required),
        bootstrap_u: Some(Some(100)),
        ..PmtuUpdate::default()
    };
    let next_id_before = process.peek_owner_id();
    assert!(prepare(
        &process,
        None,
        &too_small,
        &amnezia,
        None,
        false,
        &mut || Ok(())
    )
    .is_err());
    assert_eq!(process.peek_owner_id(), next_id_before);
}

#[test]
fn pmtu_bootstrap_preflight_consumes_nothing() {
    // The mandatory sizes come from the profile's own serializer constants:
    // with S1 = 200 the initiation is 148 + 200 = 348 bytes.
    let amnezia = AmneziaConfig::new(200, 0, 0, 0);
    let m = mandatory_sizes(&amnezia).unwrap();
    assert_eq!(m.initiation, 348);
    assert_eq!(m.cap_req, 160);
    assert_eq!(m.ack, 136);
    // cap-1 / cap / cap+1 against the bootstrap cap.
    for (bootstrap, ok) in [(m.max() - 1, false), (m.max(), true), (m.max() + 1, true)] {
        let s = PmtuSettings {
            policy: Policy::Required,
            bootstrap_u: Some(bootstrap),
            ..PmtuSettings::default()
        };
        assert_eq!(
            preflight(&s, &amnezia).is_ok(),
            ok,
            "bootstrap {}",
            bootstrap
        );
    }
    // A preflight refusal is made before any tunnel is touched: building the
    // owner against a live tunnel's profile leaves its nonce counter alone.
    let net = Net::new(None, None);
    let before = net.a.peer.lock().tunnel.stats();
    let refused = PeerPmtu::new(
        &net.process,
        PmtuSettings {
            policy: Policy::Required,
            bootstrap_u: Some(100),
            ..PmtuSettings::default()
        },
        &net.amnezia,
        Some(net.b.addr),
    );
    assert!(matches!(
        refused,
        Err(ConfigRefusal::BootstrapProfileTooLarge)
    ));
    assert_eq!(net.a.peer.lock().tunnel.stats().1, before.1);
    assert_eq!(net.attempts(Site::PmtuShared), 0, "nothing was sent");
    // Header protection without a nonce-sized S4 cannot frame E at all.
    let hp = AmneziaConfig::new(0, 0, 0, 0).with_header_protection([7u8; 32]);
    assert!(matches!(
        preflight(&settings(Policy::Preferred), &hp),
        Err(ConfigRefusal::UnrepresentableProfile)
    ));
}

#[test]
fn pmtu_same_path_updates_do_not_raise_cap() {
    let net = Net::new(Some(Policy::Preferred), Some(Policy::Preferred));
    net.establish(&ipv4(200, true));
    let before = net.status(true).operational.unwrap();
    // A larger outer cap on the same path is configuration, not discovery:
    // the operational cap does not rise.
    let larger = PmtuSettings {
        max_outer: 1500,
        ..settings(Policy::Preferred)
    };
    net.owner(true, |o| {
        o.profile_changed(
            larger.clone(),
            &AmneziaConfig::default(),
            MonotonicMillis(7_000),
            true,
        )
        .unwrap()
    });
    let after = net.status(true).operational.unwrap();
    assert!(after <= before, "{:?} -> {:?}", before, after);
    // A smaller one lowers it at once, and a later increase cannot undo that.
    let smaller = PmtuSettings {
        max_outer: 1000,
        ..settings(Policy::Preferred)
    };
    net.owner(true, |o| {
        o.profile_changed(
            smaller,
            &AmneziaConfig::default(),
            MonotonicMillis(7_001),
            true,
        )
        .unwrap()
    });
    let low = net.status(true).operational.unwrap();
    assert!(low.get() <= 1000 - 28, "{:?}", low);
    net.owner(true, |o| {
        o.profile_changed(
            larger,
            &AmneziaConfig::default(),
            MonotonicMillis(7_002),
            true,
        )
        .unwrap()
    });
    assert!(net.status(true).operational.unwrap() <= low);
    // A rekey is not a path change: the path generation stays.
    let path = net.owner(true, |o| o.path_generation());
    net.owner(true, |o| assert!(o.profile_generation() >= 4));
    assert_eq!(net.owner(true, |o| o.path_generation()), path);
}

#[test]
fn pmtu_peer_removal_releases_every_owned_resource() {
    let net = Net::new(Some(Policy::Required), Some(Policy::Required));
    // No session yet: the first packet is retained in the shared pool.
    net.write(true, &ipv4(1000, true), 0);
    assert_eq!(net.process.pool_used(), 1000);
    assert_eq!(net.owner(true, |o| o.retained_bytes()), 1000);
    let outputs_before = net.owner(true, |o| o.outstanding());
    assert!(outputs_before <= 3);
    // Removal (the device's remove_peer calls this) cancels and releases.
    disable(&mut net.a.peer.lock(), MonotonicMillis(10));
    assert!(net.a.peer.lock().pmtu.is_none());
    assert_eq!(net.process.pool_used(), 0, "pool released exactly once");
    // An old completion after removal finds nothing to act on.
    let clock = || MonotonicMillis(20);
    let env = net.env(&net.a, &clock);
    let f = writable(
        &mut net.a.peer.lock(),
        &env,
        PmtuSocket::Shared {
            sem: net.a.shared.sem,
            id: net.a.shared.id,
        },
        MonotonicMillis(20),
    );
    assert_eq!(f, Followup::default());
    // Re-adding gives a fresh owner identity; old ids are never reused.
    let o1 = PeerPmtu::new(&net.process, settings(Policy::Required), &net.amnezia, None).unwrap();
    let o2 = PeerPmtu::new(&net.process, settings(Policy::Required), &net.amnezia, None).unwrap();
    assert!(o2.id() > o1.id());
    // Dropping an owner that still retains input releases it too.
    {
        let mut p = net.b.peer.lock();
        let clock = || MonotonicMillis(0);
        let env = net.env(&net.b, &clock);
        tun_write(&mut p, &env, &ipv4(700, true), MonotonicMillis(0));
        assert_eq!(net.process.pool_used(), 700);
        p.pmtu = None;
    }
    assert_eq!(net.process.pool_used(), 0);
}

// ================================================================ step 3 (end to end)

#[test]
fn pmtu_required_one_way_directional_gates() {
    // Required on both ends: A's data waits for A's own outbound
    // confirmation; the first packet is owned once and delivered once.
    let net = Net::new(Some(Policy::Required), Some(Policy::Required));
    let first = ipv4(1000, true);
    net.write(true, &first, 0);
    net.run(0, 500, 250);
    assert!(
        net.b.sink.v4.borrow().is_empty(),
        "blocked before confirmation"
    );
    assert_eq!(net.process.pool_used(), 1000, "owned by the host, once");
    assert_eq!(
        net.a.peer.lock().tunnel.pmtu_queued_packets(),
        0,
        "no legacy queue"
    );
    net.run(500, 6_000, 250);
    let a = net.status(true);
    assert_eq!(a.capability, CapabilityOutcome::Confirmed, "{:?}", a);
    assert!(a.confirmed.is_some(), "{:?}", a);
    // B's inbound gate opened from A's probe alone: no reverse application
    // traffic was ever needed.
    assert!(net.owner(false, |o| o.inbound_ready()));
    let delivered = net.b.sink.v4.borrow().clone();
    assert_eq!(delivered.iter().filter(|p| **p == first).count(), 1);
    assert_eq!(net.process.pool_used(), 0);
    drop(net);

    // Preferred sender, required receiver: A sends at once, but B delivers
    // nothing until A's validated base PROBE opens B's inbound gate.
    let net = Net::new(Some(Policy::Preferred), Some(Policy::Required));
    net.write(true, &ipv4(500, true), 0);
    net.run(0, 250, 250);
    assert!(
        net.counters(false).inbound_gated >= 1,
        "{:?}",
        net.counters(false)
    );
    assert!(net.b.sink.v4.borrow().is_empty());
    net.run(250, 40_000, 250);
    assert!(net.owner(false, |o| o.inbound_ready()));
    net.write(true, &ipv4(500, true), 40_001);
    net.run(40_001, 40_500, 250);
    assert_eq!(
        net.b.sink.v4.borrow().len(),
        1,
        "delivered once the gate opened"
    );
}

// ================================================================ helpers for paths

/// Commit a qualified connected socket for one end, as the device's upgrade
/// does after an authenticated datagram.
fn connect(net: &Net, a: bool) {
    let end = net.end(a);
    let mut p = end.peer.lock();
    let sock = p
        .connect_endpoint_with(end.addr.port(), None, true)
        .expect("qualified connected socket");
    drop(sock);
    udp_diagnostics::commit_connected_socket(&net.diag, &mut p);
    p.set_connected_qualified(true);
    p.commit_connection_lifetime();
}

/// Every send attempt the seam journaled, as (site, socket, destination).
fn attempts_to(net: &Net, dest: SocketAddr) -> Vec<(Site, udp_diagnostics::SocketRef)> {
    net.diag
        .journal()
        .into_iter()
        .filter_map(|e| match e {
            JournalEvent::Attempt {
                op: Op::Send, meta, ..
            } if meta.dest == Some(dest) => Some((meta.site, meta.socket)),
            _ => None,
        })
        .collect()
}

/// Step both ends once at `now`, passing every datagram through `filter`
/// (which may rewrite it, or redirect its apparent source) before ingress.
fn step_with(
    net: &Net,
    now: u64,
    filter: &mut dyn FnMut(bool, &mut Vec<u8>, &mut SocketAddr) -> bool,
) {
    net.service(true, now);
    net.service(false, now);
    for _ in 0..8 {
        let mut moved = 0;
        for to_a in [false, true] {
            for (mut data, mut from, connected) in net.take(to_a) {
                moved += 1;
                if filter(to_a, &mut data, &mut from) {
                    net.ingress(to_a, &data, from, connected, now);
                }
            }
        }
        if moved == 0 {
            break;
        }
    }
}

const CAP_REQ_U: usize = 160;
const ACK_U: usize = 136;

// ================================================================ step 2

#[test]
fn pmtu_socket_setup_failure_is_atomic() {
    // A port held by a socket that does not share it refuses the qualified
    // socket outright: nothing is published.
    let holder = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    let port = holder.local_addr().unwrap().port();
    assert!(pmtu_socket::new_shared(false, port, None).is_err());
    // A refused qualified connected upgrade commits no socket and leaves the
    // peer on its shared qualified socket.
    let net = Net::new(Some(Policy::Preferred), None);
    {
        let p = net.a.peer.lock();
        p.endpoint_mut().addr = Some("255.255.255.255:9".parse().unwrap());
        assert!(p.connect_endpoint_with(0, None, true).is_err());
        assert!(p.endpoint().conn.is_none());
        assert!(!p.connected_qualified());
    }
    // Repeated attempts change nothing either (no partial state survives).
    for _ in 0..3 {
        assert!(net
            .a
            .peer
            .lock()
            .connect_endpoint_with(0, None, true)
            .is_err());
    }
    assert!(net.a.peer.lock().endpoint().conn.is_none());
}

#[test]
fn pmtu_mixed_peers_keep_socket_policy() {
    // A legacy listener and a qualified socket share one port; the legacy
    // socket's policy never changes, however the qualified one is used.
    let legacy = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None).unwrap();
    super::configure_udp_sharing(&legacy).unwrap();
    legacy
        .bind(&std::net::SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0).into())
        .unwrap();
    let port = legacy.local_addr().unwrap().as_socket().unwrap().port();
    let qualified = pmtu_socket::new_shared(false, port, None).unwrap();
    assert!(!pmtu_socket::readback(&legacy, false).unwrap().probe);
    assert!(pmtu_socket::readback(&qualified, false)
        .unwrap()
        .qualified());
    // An enabled and a disabled peer: the enabled peer's connected socket is
    // qualified, the disabled peer's keeps the legacy default.
    let net = Net::new(Some(Policy::Preferred), None);
    connect(&net, true);
    let a_conn = net
        .a
        .peer
        .lock()
        .endpoint()
        .conn
        .as_ref()
        .unwrap()
        .try_clone()
        .unwrap();
    assert!(pmtu_socket::readback(&a_conn, false).unwrap().qualified());
    let b_conn = net
        .b
        .peer
        .lock()
        .connect_endpoint_with(net.b.addr.port(), None, false)
        .unwrap();
    assert!(!pmtu_socket::readback(&b_conn, false).unwrap().probe);
    // Traffic on the mixed pair leaves every policy as it was.
    net.write(true, &ipv4(300, true), 0);
    net.run(0, 3000, 250);
    assert!(!pmtu_socket::readback(&legacy, false).unwrap().probe);
    assert!(!pmtu_socket::readback(&b_conn, false).unwrap().probe);
    assert!(pmtu_socket::readback(&a_conn, false).unwrap().qualified());
}

#[test]
fn pmtu_all_producers_use_selected_egress() {
    let net = Net::new(Some(Policy::Preferred), Some(Policy::Preferred));
    net.establish(&ipv4(200, true));
    // Handshake, keepalive, CAP_REQ, PROBE, data: every one of A's sends went
    // out on A's one qualified shared socket, through the PMTU site.
    let to_b = attempts_to(&net, net.b.addr);
    assert!(to_b.len() >= 4, "{:?}", to_b);
    for (site, socket) in &to_b {
        assert_eq!(*site, Site::PmtuShared);
        assert_eq!(
            *socket,
            udp_diagnostics::SocketRef::Listener(net.a.shared.id)
        );
    }
    // After the upgrade every producer moves to the connected socket.
    let before = to_b.len();
    connect(&net, true);
    net.write(true, &ipv4(200, true), 6_100);
    net.run(6_100, 9_000, 250);
    let after = &attempts_to(&net, net.b.addr)[before..];
    assert!(!after.is_empty());
    for (site, _) in after {
        assert_eq!(*site, Site::PmtuConnected, "{:?}", after);
    }
}

#[test]
fn pmtu_shared_to_connected_invalidates() {
    let net = Net::new(Some(Policy::Preferred), Some(Policy::Preferred));
    let t = net.establish(&ipv4(200, true));
    let path = net.owner(true, |o| o.path_generation());
    assert!(net.status(true).confirmed.is_some());
    connect(&net, true);
    net.service(true, t + 1);
    let now_path = net.owner(true, |o| o.path_generation());
    assert!(now_path > path, "{} -> {}", path, now_path);
    let s = net.status(true);
    assert_eq!(s.binding.path, now_path);
    assert_eq!(s.confirmed, None, "evidence does not cross a path change");
    // Further entries on the same connected socket do not churn the path.
    net.service(true, t + 2);
    net.service(true, t + 3);
    assert_eq!(net.owner(true, |o| o.path_generation()), now_path);
}

#[test]
fn pmtu_socket_replacement_same_address_invalidates() {
    let net = Net::new(Some(Policy::Preferred), Some(Policy::Preferred));
    let t = net.establish(&ipv4(200, true));
    connect(&net, true);
    net.service(true, t + 1);
    let first = net.owner(true, |o| o.path_generation());
    // The same endpoint address, a new socket: a new generation.
    net.a.peer.lock().shutdown_endpoint();
    connect(&net, true);
    net.service(true, t + 2);
    let second = net.owner(true, |o| o.path_generation());
    assert!(second > first);
    // And repeated replacement keeps moving forward, never back.
    net.a.peer.lock().shutdown_endpoint();
    connect(&net, true);
    net.service(true, t + 3);
    assert!(net.owner(true, |o| o.path_generation()) > second);
}

#[test]
fn pmtu_known_route_fwmark_source_change_invalidates() {
    let net = Net::new(Some(Policy::Preferred), Some(Policy::Preferred));
    let t = net.establish(&ipv4(200, true));
    let p0 = net.owner(true, |o| o.path_generation());
    // A routing-mark change is a known route change.
    net.fwmark.set(Some(7));
    net.service(true, t + 1);
    let p1 = net.owner(true, |o| o.path_generation());
    assert!(p1 > p0);
    // An endpoint (destination/source tuple) change is one too.
    net.a
        .peer
        .lock()
        .set_endpoint(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9));
    net.service(true, t + 2);
    let p2 = net.owner(true, |o| o.path_generation());
    assert!(p2 > p1);
    // Nothing changed: no new generation.
    net.service(true, t + 3);
    assert_eq!(net.owner(true, |o| o.path_generation()), p2);
}

/// The local ceiling is the route's egress link, looked up for the pinned
/// flow (destination, fwmark, the socket's source port and uid, and a
/// connected socket's concrete source address), and an unknown
/// route never lifts it: a failed lookup caps every send at the family
/// floor rather than leaving only the profile's outer cap.
#[test]
fn pmtu_local_cap_follows_route_egress_and_unknown_is_floor() {
    use super::pmtu::test_routes;
    let net = Net::new(Some(Policy::Preferred), Some(Policy::Preferred));
    let to = net.b.addr;
    let egress = pmtu_socket::RouteFacts {
        local: IpAddr::V4(Ipv4Addr::LOCALHOST),
        ifindex: 99,
        if_mtu: 1280,
    };
    test_routes::script(to, Some(egress));
    let t = net.establish(&ipv4(200, true));
    // 1280 - 20 - 8: the egress link, not the outer cap or the loopback MTU.
    assert_eq!(net.owner(true, |o| o.host_cap()), (1252, Some(egress)));
    assert_eq!(net.status(true).hard_max.get(), 1252);
    let port = net.a.addr.port();
    // Safety: getuid has no preconditions.
    let uid = Some(unsafe { libc::getuid() });
    let looked = |mark: Option<u32>, addr: Option<IpAddr>, port: Option<u16>| {
        let want = pmtu_socket::FlowSource { addr, port, uid };
        test_routes::seen().contains(&(to, mark, want))
    };
    // The shared socket is wildcard-bound: no source address.
    assert!(looked(None, None, Some(port)), "{:?}", test_routes::seen());
    // The route inputs carry the fwmark: a mark change re-pins and looks up
    // again with it.
    net.fwmark.set(Some(7));
    net.service(true, t + 1);
    assert!(
        looked(Some(7), None, Some(port)),
        "{:?}",
        test_routes::seen()
    );
    // The lookup fails: the IPv4 floor, never the outer cap.
    test_routes::script(to, None);
    net.fwmark.set(None);
    net.service(true, t + 2);
    assert_eq!(net.owner(true, |o| o.host_cap()), (548, None));
    assert_eq!(net.status(true).hard_max.get(), 548);
    // The connected socket's concrete source address and port are the ones
    // looked up.
    test_routes::script(to, Some(egress));
    connect(&net, true);
    net.service(true, t + 3);
    assert_eq!(net.owner(true, |o| o.host_cap()), (1252, Some(egress)));
    let conn = net
        .a
        .peer
        .lock()
        .endpoint()
        .conn
        .as_ref()
        .map(|c| c.local_addr().unwrap().as_socket().unwrap())
        .unwrap();
    assert!(!conn.ip().is_unspecified(), "{}", conn);
    assert!(
        looked(None, Some(conn.ip()), Some(conn.port())),
        "{:?}",
        test_routes::seen()
    );
}

/// A connected socket's route depends on its concrete source, and a
/// source-address rule can send it through another link than the
/// destination's own route. In a private network namespace with a 1500 link
/// (s0, holding the sources) and a 1280 link (s1), and a rule sending the
/// sources' traffic to table 80, each case has a destination whose main
/// route and table-80 route leave different links (both orientations). The
/// production owner pins the wildcard shared socket first (its unconnected
/// sends take the main route), then the production connected socket,
/// wildcard-bound and connected as the Device does. Expected, and checked
/// against the kernel's own route MTU of that connected socket (`IP_MTU` /
/// `IPV6_MTU`): IPv4 connects route by the selected source, so the cap is
/// exactly the source route's link; IPv6 connects keep the destination's
/// route, and the owner takes the smaller of the two links, never above the
/// kernel's. A whole datagram at the cap is sent and one byte more refused.
/// Privileged; only with `BORINGTUN_PMTU_EGRESS_NETNS=1` in the disposable
/// lab.
#[test]
#[ignore]
fn pmtu_connected_route_follows_socket_source_namespace() {
    if std::env::var_os("BORINGTUN_PMTU_EGRESS_NETNS").is_none() {
        println!("pmtu_connected_route_follows_socket_source_namespace: skipped, marker unset");
        return;
    }
    // Safety: unshare affects only this thread's network namespace.
    assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0, "unshare");
    let ip = |args: &str| {
        let s = std::process::Command::new("ip")
            .args(args.split_whitespace())
            .status()
            .unwrap();
        assert!(s.success(), "ip {}", args);
    };
    ip("link set lo up");
    ip("link add s0 type dummy");
    ip("link set s0 mtu 1500 up");
    ip("link add s1 type dummy");
    ip("link set s1 mtu 1280 up");
    ip("addr add 192.0.2.1/24 dev s0");
    ip("addr add 203.0.113.1/24 dev s1");
    ip("-6 addr add 2001:db8:a::1/64 dev s0 nodad");
    ip("-6 addr add 2001:db8:b::1/64 dev s1 nodad");
    ip("rule add from 192.0.2.1 lookup 80");
    ip("-6 rule add from 2001:db8:a::1 lookup 80");
    // A: main route out of s0 (1500), the source's table out of s1 (1280).
    ip("route add 198.51.100.0/24 dev s0");
    ip("route add 198.51.100.0/24 dev s1 table 80");
    ip("-6 route add 2001:db8:9::/64 dev s0");
    ip("-6 route add 2001:db8:9::/64 dev s1 table 80");
    // B: main route out of s1 (1280) with the s0 source, the source's table
    // out of s0 (1500).
    ip("route add 198.51.99.0/24 dev s1 src 192.0.2.1");
    ip("route add 198.51.99.0/24 dev s0 table 80");
    ip("-6 route add 2001:db8:8::/64 dev s1 src 2001:db8:a::1");
    ip("-6 route add 2001:db8:8::/64 dev s0 table 80");
    // (v6, destination, shared cap, kernel route MTU of the connected
    // socket, connected cap)
    for (v6, to, shared_u, kernel_mtu, connected_u) in [
        (false, "198.51.100.1:51820", 1472u32, 1280u32, 1252u32),
        (false, "198.51.99.1:51820", 1252, 1500, 1472),
        (true, "[2001:db8:9::1]:51820", 1452, 1500, 1232),
        (true, "[2001:db8:8::1]:51820", 1232, 1280, 1232),
    ] {
        let to: SocketAddr = to.parse().unwrap();
        let headers = if v6 { 48 } else { 28 };
        let net = Net::with(
            Some(Policy::Preferred),
            Some(Policy::Preferred),
            AmneziaConfig::default(),
            v6,
        );
        net.a.peer.lock().set_endpoint(to);
        net.service(true, 1);
        let (cap, route) = net.owner(true, |o| o.host_cap());
        assert_eq!(cap, shared_u, "{}: wildcard shared: {:?}", to, route);
        connect(&net, true);
        net.service(true, 2);
        let (cap, route) = net.owner(true, |o| o.host_cap());
        let p = net.a.peer.lock();
        let conn = p.endpoint().conn.as_ref().unwrap().try_clone().unwrap();
        drop(p);
        let local = conn.local_addr().unwrap().as_socket().unwrap();
        // The kernel's own view of the connected socket's route.
        let (level, opt) = if v6 {
            (libc::IPPROTO_IPV6, libc::IPV6_MTU)
        } else {
            (libc::IPPROTO_IP, libc::IP_MTU)
        };
        let mut mtu: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // Safety: an int option into an int buffer of the given length.
        let rc = unsafe {
            libc::getsockopt(
                std::os::unix::io::AsRawFd::as_raw_fd(&conn),
                level,
                opt,
                &mut mtu as *mut libc::c_int as *mut libc::c_void,
                &mut len,
            )
        };
        assert_eq!(rc, 0, "route MTU of the connected socket");
        assert_eq!(
            mtu as u32, kernel_mtu,
            "{}: the kernel's route from {}",
            to, local
        );
        assert_eq!(
            cap, connected_u,
            "{}: connected from {}: {:?}",
            to, local, route
        );
        assert!(
            cap + headers <= kernel_mtu,
            "{}: never above the kernel's link",
            to
        );
        let at_cap = conn.send(&vec![0u8; connected_u as usize]).unwrap();
        assert_eq!(at_cap, connected_u as usize);
        if cap + headers == kernel_mtu {
            let over = conn.send(&vec![0u8; connected_u as usize + 1]).unwrap_err();
            assert_eq!(over.raw_os_error(), Some(libc::EMSGSIZE), "{}", over);
        }
        println!(
            "pmtu_connected_route_follows_socket_source_namespace: {} from {}: shared {} \
             kernel {} connected {} ({:?})",
            to, local, shared_u, mtu, cap, route
        );
    }
}

#[test]
fn pmtu_exact_receive_rejects_truncation_and_retired_input() {
    // The first full-size PROBE A sends arrives with one byte appended. On
    // this profile (no random trailers) that byte is inside the AEAD's view,
    // so the datagram never authenticates; on a trailer profile the codec's
    // exact-U equation refuses it (`noise::pmtu_control_tests`). Either way
    // it opens no inbound base and gets no answer.
    let net = Net::new(Some(Policy::Preferred), Some(Policy::Preferred));
    net.write(true, &ipv4(200, true), 0);
    let mut tampered = 0;
    let mut t = 0;
    while t <= 2_000 {
        step_with(&net, t, &mut |to_a, data, _| {
            if !to_a && data.len() == 1200 && tampered == 0 {
                data.push(0);
                tampered += 1;
            }
            true
        });
        if tampered > 0 {
            break;
        }
        t += 250;
    }
    assert_eq!(tampered, 1);
    assert!(
        !net.owner(false, |o| o.inbound_ready()),
        "no evidence from a trailer"
    );
    assert!(!net.owner(false, |o| o.codec().response_pending()));
    assert_eq!(net.status(true).confirmed, None);
    // A later exact attempt does confirm: the refusal was the trailer alone.
    net.run(t + 250, 20_000, 250);
    assert!(net.owner(false, |o| o.inbound_ready()));
    // A retired connected socket's late datagram is refused before any
    // ingress: the device checks the socket's lifetime under the peer lock.
    connect(&net, false);
    let lifetime = net.b.peer.lock().commit_connection_lifetime();
    net.b.peer.lock().shutdown_endpoint();
    assert!(!net
        .b
        .peer
        .lock()
        .is_current_connection(&lifetime, net.a.addr));
}

// ================================================================ step 3

#[test]
fn pmtu_shared_ingress_authenticates_once() {
    let net = Net::new(Some(Policy::Preferred), Some(Policy::Preferred));
    let t = net.establish(&ipv4(200, true));
    let delivered = net.b.sink.v4.borrow().len();
    net.write(true, &ipv4(400, true), t);
    let datagrams = net.take(false);
    let data = datagrams
        .iter()
        .find(|(d, _, _)| d.len() >= 400)
        .expect("the data datagram")
        .clone();
    // Delivered twice: authenticated and replay-checked once; the copy is a
    // replay and reaches nothing.
    net.ingress(false, &data.0, data.1, false, t);
    net.ingress(false, &data.0, data.1, false, t);
    let now = net.b.sink.v4.borrow().len();
    assert_eq!(now, delivered + 1);
    assert_eq!(net.counters(false).inbound_gated, 0);
}

#[test]
fn pmtu_connected_ingress_uses_same_hook() {
    let net = Net::new(Some(Policy::Required), Some(Policy::Required));
    connect(&net, false);
    net.write(true, &ipv4(600, true), 0);
    net.run(0, 6_000, 250);
    // B answered A's CAP_REQ and PROBE through its connected socket's
    // E-aware read, and A confirmed from those answers.
    assert!(net.attempts(Site::PmtuConnected) >= 2);
    let a = net.status(true);
    assert_eq!(a.capability, CapabilityOutcome::Confirmed);
    assert!(a.confirmed.is_some());
    assert!(net.owner(false, |o| o.inbound_ready()));
    assert_eq!(net.b.sink.v4.borrow().len(), 1, "the retained packet, once");
    // An empty datagram on the connected socket is a receive no-op.
    let clock = || MonotonicMillis(6_001);
    let env = net.env(&net.b, &clock);
    let mut dst = vec![0u8; 2048];
    let before = net.attempts(Site::PmtuConnected);
    let f = ingress_connected(
        &mut net.b.peer.lock(),
        &env,
        &[],
        net.a.addr,
        &|_| true,
        MonotonicMillis(6_001),
        &mut dst,
    );
    assert_eq!(f, Followup::default());
    assert_eq!(net.attempts(Site::PmtuConnected), before);
}

#[test]
fn pmtu_roam_before_ack_dispatch() {
    let net = Net::new(Some(Policy::Preferred), Some(Policy::Preferred));
    net.write(true, &ipv4(200, true), 0);
    let roamed: SocketAddr = "127.0.0.2:40404".parse().unwrap();
    let mut redirected = false;
    let mut path_before = 0;
    let mut t = 0;
    while t <= 1_000 && !redirected {
        step_with(&net, t, &mut |to_a, data, from| {
            if to_a && data.len() == ACK_U && !redirected {
                // B's CAP_ACK, now from a new source.
                path_before = net.owner(true, |o| o.path_generation());
                *from = roamed;
                redirected = true;
            }
            true
        });
        t += 250;
    }
    assert!(redirected);
    // Adopted before dispatch: the old CAP_REQ died with the old path, so
    // the ACK that caused the adoption confirmed nothing.
    assert_eq!(net.a.peer.lock().endpoint().addr, Some(roamed));
    assert!(net.owner(true, |o| o.path_generation()) > path_before);
    let s = net.status(true);
    assert_ne!(s.capability, CapabilityOutcome::Confirmed, "{:?}", s);
    assert_eq!(s.confirmed, None);
}

#[test]
fn pmtu_roaming_cap_req_and_malformed_authenticated_input() {
    let net = Net::new(Some(Policy::Preferred), Some(Policy::Preferred));
    net.write(true, &ipv4(200, true), 0);
    let roamed: SocketAddr = "127.0.0.3:40405".parse().unwrap();
    let mut seen = None;
    let mut answered = false;
    let mut t = 0;
    while t <= 1_000 && seen.is_none() {
        step_with(&net, t, &mut |to_a, data, _| {
            if !to_a && data.len() == CAP_REQ_U && seen.is_none() {
                // Observe the roaming CAP_REQ's own effect, before A's next
                // datagram from its real source legitimately moves B back.
                let path = net.owner(false, |o| o.path_generation());
                net.ingress(false, data, roamed, false, t);
                // One lock at a time: a guard in a tuple lives to the end of
                // the statement.
                let endpoint = net.b.peer.lock().endpoint().addr;
                let moved = net.owner(false, |o| o.path_generation()) > path;
                let inbound = net.owner(false, |o| o.codec().has_inbound_negotiation());
                answered = !attempts_to(&net, roamed).is_empty()
                    || net.owner(false, |o| {
                        o.codec().response_pending() || o.output_ids()[1].is_some()
                    });
                seen = Some((endpoint, moved, inbound));
                return false;
            }
            true
        });
        t += 250;
    }
    // A roaming CAP_REQ: adopted, a fresh inbound record on the new path,
    // and the CAP_ACK goes to the new source.
    assert_eq!(seen, Some((Some(roamed), true, true)));
    assert!(answered, "the CAP_ACK belongs to the adopted path");
    // Malformed authenticated input from another new source: authenticated,
    // adopted, but no evidence and nothing to the TUN.
    let other: SocketAddr = "127.0.0.4:40406".parse().unwrap();
    let mut dst = vec![0u8; 2048];
    let wire = match net.a.peer.lock().tunnel.encapsulate(&[0x20; 48], &mut dst) {
        TunnResult::WriteToNetwork(w) => w.to_vec(),
        other => panic!("{:?}", other),
    };
    let sink_before = net.b.sink.v4.borrow().len();
    let path_before = net.owner(false, |o| o.path_generation());
    net.ingress(false, &wire, other, false, t);
    assert_eq!(net.b.peer.lock().endpoint().addr, Some(other));
    assert!(net.owner(false, |o| o.path_generation()) > path_before);
    assert_eq!(net.b.sink.v4.borrow().len(), sink_before);
}

#[test]
fn pmtu_forged_cookie_retired_input_cannot_adopt() {
    let net = Net::new(Some(Policy::Preferred), Some(Policy::Preferred));
    let t = net.establish(&ipv4(200, true));
    let endpoint = net.b.peer.lock().endpoint().addr;
    let path = net.owner(false, |o| o.path_generation());
    let forger: SocketAddr = "127.0.0.9:9999".parse().unwrap();
    // A forged transport frame (B's receiver index, random body), a forged
    // cookie reply and pure noise: none authenticates, none adopts.
    let mut transport = vec![0u8; 80];
    transport[0] = 4;
    transport[4..8].copy_from_slice(&(2u32 << 8).to_le_bytes());
    let mut cookie = vec![0x5au8; 64];
    cookie[0] = 3;
    cookie[1..4].copy_from_slice(&[0, 0, 0]);
    cookie[4..8].copy_from_slice(&(2u32 << 8).to_le_bytes());
    for forged in [transport, cookie, vec![0xee; 300]] {
        net.ingress(false, &forged, forger, false, t);
    }
    assert_eq!(net.b.peer.lock().endpoint().addr, endpoint);
    assert_eq!(net.owner(false, |o| o.path_generation()), path);
    assert!(attempts_to(&net, forger).is_empty(), "nothing answered");
}

#[test]
#[cfg(feature = "mock-instant")]
fn pmtu_rekey_renegotiates_through_controller_and_codec() {
    use mock_instant::thread_local::MockClock;
    let net = Net::new(Some(Policy::Preferred), Some(Policy::Preferred));
    let t = net.establish(&ipv4(200, true));
    let first = net.status(true);
    assert!(first.confirmed.is_some());
    let session = first.binding.session;
    // Past REKEY_AFTER_TIME the owner's own budgeted timer path starts the
    // rekey; the new session cancels pending identities and the controller
    // renegotiates capability through the codec on it.
    MockClock::advance(std::time::Duration::from_secs(125));
    net.write(true, &ipv4(200, true), t + 1);
    net.run(t + 1, t + 10_000, 250);
    let s = net.status(true);
    assert!(s.binding.session > session, "{:?}", s);
    assert_eq!(s.capability, CapabilityOutcome::Confirmed, "{:?}", s);
    assert!(s.confirmed.is_some(), "{:?}", s);
}

#[test]
#[cfg(feature = "mock-instant")]
fn pmtu_noise_clock_expires_keys_while_slots_busy() {
    use mock_instant::thread_local::MockClock;
    let net = Net::new(Some(Policy::Preferred), Some(Policy::Preferred));
    let t = net.establish(&ipv4(200, true));
    // The next data send would block: the ordinary class stays occupied.
    fail_sends(&net, Site::PmtuShared, vec![Step::Fail(libc::EAGAIN)]);
    net.write(true, &ipv4(300, true), t);
    assert!(net.owner(true, |o| o.output_blocked(Class::Ordinary)));
    let held = net.owner(true, |o| o.output_ids()[2]);
    let held_bytes = net.owner(true, |o| o.output_bytes(Class::Ordinary).unwrap().to_vec());
    net.take(false);
    // Noise's clock passes reject-after-time while the owner's clock stays
    // inside the blocked output's local deadline.
    MockClock::advance(std::time::Duration::from_secs(181));
    net.service(true, t + 1_000);
    assert!(
        !net.a.peer.lock().tunnel.pmtu_has_usable_session(),
        "keys aged out"
    );
    // The refresh ran with the ordinary class occupied and produced nothing
    // unowned; the blocked frame was sealed by the retired session, so it is
    // canceled, never kept as if still sendable.
    assert_ne!(
        net.owner(true, |o| o.output_ids()[2]),
        held,
        "the stale frame is gone"
    );
    let cancel = net
        .owner(true, |o| o.last_cancel())
        .expect("a cancellation record");
    assert_eq!(
        (cancel.id, cancel.reason),
        (held.unwrap().0, Cause::SessionChanged)
    );
    assert!(net.owner(true, |o| o.output_ids()[2]
        .map_or(true, |(_, k)| k != Kind::Data)));
    // Neither the next timer round nor a writable event ever sends it.
    net.writable(true, t + 1_001);
    net.service(true, t + 1_002);
    assert!(
        net.take(false).iter().all(|(d, _, _)| *d != held_bytes),
        "retired-session ciphertext never reaches the wire"
    );
}

/// With all three transmit classes owned by blocked outputs, receive still
/// progresses: data from the peer is authenticated and delivered while no
/// owned slot, identity or byte changes. A peer initiation, whose mandatory
/// response could not be owned, is refused before its commit; once the
/// classes complete, the identical initiation is answered exactly once.
#[test]
fn pmtu_receive_progresses_with_all_tx_classes_busy() {
    let net = Net::new(Some(Policy::Preferred), Some(Policy::Preferred));
    net.write(true, &ipv4(200, true), 0);
    let mut t = 0;
    while t <= 3_000 && !net.a.peer.lock().tunnel.pmtu_has_usable_session() {
        net.tick(t);
        t += 250;
    }
    assert!(net.a.peer.lock().tunnel.pmtu_has_usable_session());
    // A's every send blocks from now on; B's are untouched.
    fail_sends_to(&net, net.b.addr, vec![Step::Fail(libc::EAGAIN); 64]);
    let all_blocked = |net: &Net| {
        net.owner(true, |o| {
            [Class::Initiated, Class::Response, Class::Ordinary]
                .iter()
                .all(|&c| o.output_blocked(c))
        })
    };
    while t <= 8_000 && !all_blocked(&net) {
        t += 250;
        net.tick(t);
        net.write(true, &ipv4(300, true), t);
    }
    assert!(
        all_blocked(&net),
        "{:?}",
        net.owner(true, |o| o.output_ids())
    );
    let ids = net.owner(true, |o| o.output_ids());
    let kinds = ids.map(|id| id.map(|(_, k)| k));
    assert!(
        matches!(kinds[0], Some(Kind::CapReq | Kind::Probe)),
        "{:?}",
        kinds
    );
    assert_eq!(kinds[1], Some(Kind::ControlAck));
    assert!(
        matches!(kinds[2], Some(Kind::Data | Kind::Timer)),
        "{:?}",
        kinds
    );
    let bytes = |net: &Net| {
        net.owner(true, |o| {
            [Class::Initiated, Class::Response, Class::Ordinary]
                .map(|c| o.output_bytes(c).map(<[u8]>::to_vec))
        })
    };
    let held = bytes(&net);
    let unchanged = |net: &Net, what: &str| {
        assert_eq!(net.owner(true, |o| o.output_ids()), ids, "{}: slots", what);
        assert!(all_blocked(net), "{}: still blocked", what);
        assert_eq!(bytes(net), held, "{}: blocked bytes", what);
    };
    // B -> A data is still authenticated and delivered.
    let delivered = net.a.sink.v4.borrow().len();
    net.write(false, &ipv4(500, true), t + 1);
    for (data, from, connected) in net.take(true) {
        net.ingress(true, &data, from, connected, t + 1);
    }
    assert_eq!(net.a.sink.v4.borrow().len(), delivered + 1);
    unchanged(&net, "data");
    // A mandatory WG response cannot take the occupied response class: the
    // initiation is refused before its commit, and nothing is overwritten.
    let init = initiation_from(&net, false);
    let before = net.counters(true);
    let responses = wg_responses(&net, true);
    net.ingress(true, &init, net.b.addr, false, t + 2);
    let after = net.counters(true);
    assert_eq!(after.response_refused, before.response_refused + 1);
    assert_eq!(after.response_dropped, before.response_dropped);
    assert_eq!(wg_responses(&net, true), responses);
    unchanged(&net, "refused initiation");
    // Once the classes complete, the identical initiation is answered once.
    net.diag.plan(Vec::new());
    net.writable(true, t + 3);
    assert!(!net.owner(true, |o| o.output_blocked(Class::Response)));
    net.ingress(true, &init, net.b.addr, false, t + 4);
    assert_eq!(wg_responses(&net, true), responses + 1);
    net.ingress(true, &init, net.b.addr, false, t + 5);
    assert_eq!(wg_responses(&net, true), responses + 1, "a replay");
    assert!(net.take(false).iter().any(|(d, _, _)| d[0] == 2));
    assert_eq!(net.counters(true).response_dropped, before.response_dropped);
}

// ================================================================ step 4

fn emitted(net: &Net, a: bool) -> Vec<(Kind, usize)> {
    net.owner(a, |o| o.emitted.clone())
}

fn with_outer(policy: Policy, max_outer: u32) -> PmtuSettings {
    PmtuSettings {
        max_outer,
        ..settings(policy)
    }
}

#[test]
fn pmtu_every_output_producer_is_bounded() {
    let net = Net::new(Some(Policy::Preferred), Some(Policy::Preferred));
    // A's outer cap is 1000 bytes from the start: U 972 for every output,
    // probes included.
    net.owner(true, |o| {
        o.profile_changed(
            with_outer(Policy::Preferred, 1000),
            &net.amnezia,
            MonotonicMillis(0),
            true,
        )
        .unwrap()
    });
    net.write(true, &ipv4(900, true), 0); // no session: owned once, handshake
    net.run(0, 6_000, 250);
    net.write(true, &ipv4(2000, false), 6_001); // DF=0: fragments
    net.run(6_001, 9_000, 250);
    #[cfg(feature = "mock-instant")]
    {
        // Past REKEY_AFTER_TIME the timer path produces the rekey.
        mock_instant::thread_local::MockClock::advance(std::time::Duration::from_secs(125));
        net.write(true, &ipv4(300, true), 9_001);
        net.run(9_001, 14_000, 250);
    }
    let out = emitted(&net, true);
    let kinds: Vec<Kind> = out.iter().map(|(k, _)| *k).collect();
    let mut want = vec![
        Kind::Handshake,
        Kind::CapReq,
        Kind::Probe,
        Kind::ControlAck,
        Kind::WgResponse,
        Kind::Data,
        Kind::Fragment,
    ];
    if cfg!(feature = "mock-instant") {
        want.push(Kind::Timer);
    }
    for k in want {
        assert!(kinds.contains(&k), "no {:?} witnessed in {:?}", k, kinds);
    }
    for (k, len) in &out {
        assert!(*len <= 972, "{:?} of {} bytes exceeds U 972", k, len);
    }
    // And every one of them went out through the single-attempt seam.
    assert!(net.attempts(Site::PmtuShared) >= out.len());
}

#[test]
fn pmtu_probe_budget_never_leaks_to_ordinary_output() {
    let net = Net::new(Some(Policy::Preferred), Some(Policy::Preferred));
    let mut t = net.establish(&ipv4(200, true));
    // A real write ends the readiness handoff, so the search starts; B never
    // sees a datagram above 1200 bytes, so the base stays the cap.
    net.write(true, &ipv4(200, true), t);
    while t <= 30_000 {
        t += 250;
        step_with(&net, t, &mut |to_a, data, _| to_a || data.len() <= 1200);
        if emitted(&net, true)
            .iter()
            .any(|(k, len)| *k == Kind::Probe && *len > 1200)
        {
            break;
        }
    }
    let s = net.status(true);
    let operational = s.operational.unwrap().get() as usize;
    assert!(emitted(&net, true)
        .iter()
        .any(|(k, len)| *k == Kind::Probe && *len > operational));
    // Ordinary data right after that probe stays within the ordinary cap.
    let mark = emitted(&net, true).len();
    net.write(true, &ipv4(operational - 32, true), t + 1);
    // An inner packet larger than the ordinary MPS is never sent on the
    // strength of the candidate cap: it is answered with feedback instead.
    net.write(true, &ipv4(operational, true), t + 2);
    for (k, len) in &emitted(&net, true)[mark..] {
        if *k != Kind::Probe {
            assert!(*len <= operational, "{:?} {} > {}", k, len, operational);
        }
    }
    assert!(net.counters(true).oversize_drops >= 1);
}

#[test]
fn pmtu_output_handle_namespaces_do_not_collide() {
    let net = Net::new(Some(Policy::Preferred), Some(Policy::Preferred));
    net.write(true, &ipv4(200, true), 0);
    // Let the handshake complete, then block A's sends: its CAP_REQ and its
    // CAP_ACK to B's CAP_REQ are then both owned at once.
    let mut t = 0;
    let mut planned = false;
    while t <= 3_000 {
        step_with(&net, t, &mut |to_a, data, _| {
            if !to_a && data.len() == 148 && !planned {
                planned = true;
            }
            true
        });
        if net.a.peer.lock().tunnel.pmtu_has_usable_session() {
            break;
        }
        t += 250;
    }
    let net = net;
    fail_sends_to(&net, net.b.addr, vec![Step::Fail(libc::EAGAIN); 32]);
    let mut both = false;
    while t <= 8_000 && !both {
        t += 250;
        net.tick(t);
        both = net.owner(true, |o| {
            o.output_blocked(Class::Initiated) && o.output_blocked(Class::Response)
        });
    }
    assert!(both, "initiated and response owned together");
    let ids = net.owner(true, |o| o.output_ids());
    let (initiated, response) = (ids[0].unwrap().0, ids[1].unwrap().0);
    assert_ne!(initiated, response, "device identities never collide");
    let handles = net.owner(true, |o| {
        (
            o.output_internal(Class::Initiated),
            o.output_internal(Class::Response),
        )
    });
    // The controller's and the codec's counters are separate namespaces and
    // may hold the same value; the device identity is what dispatches.
    assert!(handles.0.is_some() && handles.1.is_some(), "{:?}", handles);
    // Writable resends both; each completion reaches only its own class.
    net.diag.plan(Vec::new());
    net.writable(true, t + 1);
    net.owner(true, |o| {
        assert!(o.output_accepted(Class::Initiated) || o.output_ids()[0].is_none());
        assert!(
            o.output_ids()[1].is_none(),
            "the response completed and released"
        );
    });
    let s = net.status(true);
    assert_eq!(s.accepted_attempts, 1, "{:?}", s);
}

#[test]
fn pmtu_owner_identity_exhaustion_fails_closed() {
    // Owner identities: the last one is handed out, then none, never a reuse.
    let process = Arc::new(ProcessPmtu::with_counters(u64::MAX, 1));
    let amnezia = AmneziaConfig::default();
    let last = PeerPmtu::new(&process, settings(Policy::Preferred), &amnezia, None).unwrap();
    assert_eq!(last.id(), u64::MAX);
    assert!(matches!(
        PeerPmtu::new(&process, settings(Policy::Preferred), &amnezia, None),
        Err(ConfigRefusal::Exhausted)
    ));
    // Output identities: once spent, nothing more is allocated or sent.
    let process = Arc::new(ProcessPmtu::with_counters(1, u64::MAX - 1));
    let net = Net::with_process(
        Some(Policy::Preferred),
        None,
        AmneziaConfig::default(),
        false,
        process,
    );
    net.write(true, &ipv4(200, true), 0);
    net.run(0, 3_000, 250);
    let c = net.counters(true);
    assert!(c.identity_exhausted >= 1, "{:?}", c);
    assert!(
        net.attempts(Site::PmtuShared) <= 2,
        "at most the two last ids were used"
    );
}

#[test]
fn pmtu_would_block_retries_identical_ciphertext_after_writable() {
    let net = Net::new(Some(Policy::Preferred), Some(Policy::Preferred));
    let t = net.establish(&ipv4(200, true));
    net.take(false);
    fail_sends_to(&net, net.b.addr, vec![Step::Fail(libc::EAGAIN)]);
    let before = net.attempts(Site::PmtuShared);
    net.write(true, &ipv4(500, true), t);
    assert!(net.owner(true, |o| o.output_blocked(Class::Ordinary)));
    let held = net.owner(true, |o| o.output_bytes(Class::Ordinary).unwrap().to_vec());
    let encrypted = net.a.peer.lock().tunnel.stats().1;
    assert!(
        net.attempts(Site::PmtuShared) > before,
        "the blocked attempt was made"
    );
    // No timer poll resends it.
    net.service(true, t + 10);
    net.service(true, t + 20);
    assert!(net.take(false).iter().all(|(d, _, _)| *d != held));
    assert!(net.owner(true, |o| o.output_blocked(Class::Ordinary)));
    // The real writable event resends the very same bytes, once.
    net.writable(true, t + 30);
    let wire = net.take(false);
    assert_eq!(wire.iter().filter(|(d, _, _)| *d == held).count(), 1);
    assert_eq!(
        net.a.peer.lock().tunnel.stats().1,
        encrypted,
        "no fresh encryption"
    );
    assert!(!net.owner(true, |o| o.output_blocked(Class::Ordinary)));
}

#[test]
fn pmtu_short_unknown_refused_outcomes_are_terminal() {
    let net = Net::new(Some(Policy::Preferred), Some(Policy::Preferred));
    let t = net.establish(&ipv4(200, true));
    // A short positive count: terminal unknown, never retried.
    fail_sends_to(&net, net.b.addr, vec![Step::Fail(libc::EAGAIN)]);
    net.write(true, &ipv4(500, true), t);
    let len = net.owner(true, |o| o.output_bytes(Class::Ordinary).unwrap().len());
    net.owner(true, |o| {
        o.complete_for_test(Class::Ordinary, SendOutcome::Accepted(len - 1), t + 1);
        assert_eq!(o.output_ids()[2], None);
        assert_eq!(o.counters().unknown, 1);
    });
    let attempts = net.attempts(Site::PmtuShared);
    net.writable(true, t + 2);
    assert_eq!(
        net.attempts(Site::PmtuShared),
        attempts,
        "an unknown is never resent"
    );
    // Real refusals: EMSGSIZE, ENOBUFS and EPERM are local and terminal.
    for (errno, step) in [(libc::EMSGSIZE, 1), (libc::ENOBUFS, 2), (libc::EPERM, 3)] {
        fail_sends_to(&net, net.b.addr, vec![Step::Fail(errno)]);
        net.write(true, &ipv4(400, true), t + 10 + step);
        assert_eq!(
            net.owner(true, |o| o.output_ids()[2]),
            None,
            "errno {}",
            errno
        );
    }
    let c = net.counters(true);
    assert_eq!(
        (c.emsgsize, c.queue_pressure, c.refused),
        (1, 1, 1),
        "{:?}",
        c
    );
}

#[test]
fn pmtu_missing_completion_expires_locally() {
    let net = Net::new(Some(Policy::Preferred), Some(Policy::Preferred));
    let t = net.establish(&ipv4(200, true));
    fail_sends_to(&net, net.b.addr, vec![Step::Fail(libc::EAGAIN)]);
    net.write(true, &ipv4(500, true), t);
    assert!(net.owner(true, |o| o.output_blocked(Class::Ordinary)));
    // T is captured per output: 16 s on this profile. One millisecond
    // before, it is still owned; at the deadline (`now >= deadline`) it ends.
    let held = net.owner(true, |o| o.output_bytes(Class::Ordinary).unwrap().to_vec());
    net.take(false);
    net.service(true, t + 15_999);
    assert!(net.owner(true, |o| o.output_blocked(Class::Ordinary)));
    net.service(true, t + 16_000);
    assert_ne!(
        net.owner(true, |o| o.output_ids()[2]).map(|(_, k)| k),
        Some(Kind::Data),
        "the blocked data output ended at its deadline"
    );
    assert_eq!(net.counters(true).expired, 1);
    net.writable(true, t + 16_001);
    assert!(
        net.take(false).iter().all(|(d, _, _)| *d != held),
        "expired bytes never sent"
    );
}

#[test]
fn pmtu_errno_does_not_invent_mtu_or_loss() {
    let net = Net::new(Some(Policy::Preferred), Some(Policy::Preferred));
    net.write(true, &ipv4(200, true), 0);
    // Block A's sends just before B's handshake response reaches it: the
    // CAP_REQ A then emits is held in the initiated class.
    let mut armed = false;
    let mut t = 0;
    while t <= 2_000 && !armed {
        step_with(&net, t, &mut |to_a, _, _| {
            if to_a && !armed {
                fail_sends_to(&net, net.b.addr, vec![Step::Fail(libc::EAGAIN); 8]);
                armed = true;
            }
            true
        });
        t += 250;
    }
    assert!(net.owner(true, |o| o.output_blocked(Class::Initiated)));
    let before = net.status(true);
    net.owner(true, |o| {
        o.complete_for_test(
            Class::Initiated,
            SendOutcome::Failed {
                kind: std::io::ErrorKind::Other,
                errno: Some(libc::EMSGSIZE),
            },
            t + 1,
        )
    });
    let after = net.status(true);
    assert_eq!(after.hinted, None, "a bare EMSGSIZE is not a numeric MTU");
    assert_eq!(
        after.network_timeouts, before.network_timeouts,
        "not a loss"
    );
    assert_eq!(after.candidate_failures, before.candidate_failures);
    assert_eq!(after.confirmed, before.confirmed);
    assert!(after.hard_max >= before.hard_max);
    assert_eq!(net.counters(true).emsgsize, 1);
}

#[test]
fn pmtu_early_ack_and_completion_deadline_ordering() {
    // Hold B's CAP_ACK; deliver it at `accepted + T - 1` and at
    // `accepted + T`: the first confirms, the second (expired: now >=
    // deadline) revives nothing.
    for (offset, confirms) in [(15_999u64, true), (16_000, false)] {
        let net = Net::new(Some(Policy::Preferred), Some(Policy::Preferred));
        net.write(true, &ipv4(200, true), 0);
        let mut held: Option<(Vec<u8>, u64)> = None;
        let mut t = 0;
        while t <= 2_000 && held.is_none() {
            step_with(&net, t, &mut |to_a, data, _| {
                if to_a && data.len() == ACK_U && held.is_none() {
                    held = Some((data.clone(), t));
                    return false;
                }
                true
            });
            t += 250;
        }
        let (ack, sent_at) = held.expect("B answered");
        net.ingress(true, &ack, net.b.addr, false, sent_at + offset);
        let s = net.status(true);
        assert_eq!(
            s.capability == CapabilityOutcome::Confirmed,
            confirms,
            "offset {}: {:?}",
            offset,
            s
        );
        drop(net);
    }
}

#[test]
fn pmtu_cancellation_precedes_late_writable() {
    let net = Net::new(Some(Policy::Preferred), Some(Policy::Preferred));
    let t = net.establish(&ipv4(200, true));
    net.take(false);
    fail_sends_to(&net, net.b.addr, vec![Step::Fail(libc::EAGAIN)]);
    net.write(true, &ipv4(500, true), t);
    assert!(net.owner(true, |o| o.output_blocked(Class::Ordinary)));
    let held = net.owner(true, |o| o.output_bytes(Class::Ordinary).unwrap().to_vec());
    // The path changes before the writable event arrives.
    net.a
        .peer
        .lock()
        .set_endpoint(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9));
    let attempts = net.attempts(Site::PmtuShared);
    net.writable(true, t + 1);
    assert_eq!(net.owner(true, |o| o.output_ids()[2]), None);
    let cancel = net.owner(true, |o| o.last_cancel()).unwrap();
    assert!(
        matches!(
            cancel.reason,
            Cause::PathChanged | Cause::Controller(crate::pmtu::Reason::PathChanged)
        ),
        "{:?}",
        cancel
    );
    assert!(net.counters(true).canceled >= 1);
    // The canceled bytes were never sent, on the old path or the new one.
    assert!(net.attempts(Site::PmtuShared) >= attempts);
    assert!(
        net.take(false).iter().all(|(d, _, _)| *d != held),
        "no late send of canceled bytes"
    );
}

#[test]
#[cfg(feature = "mock-instant")]
fn pmtu_queue_drain_rechecks_current_cap() {
    use mock_instant::thread_local::MockClock;
    // A legacy peer queues two packets before it has a session.
    let net = Net::new(None, None);
    {
        let mut p = net.a.peer.lock();
        let mut dst = vec![0u8; 2048];
        let _ = p.tunnel.encapsulate(&ipv4(1400, true), &mut dst);
        let _ = p.tunnel.encapsulate(&ipv4(300, true), &mut dst);
        assert_eq!(p.tunnel.pmtu_queued_packets(), 2);
        // Then it opts in with a 1000-byte outer cap.
        p.pmtu = Some(Box::new(
            PeerPmtu::new(
                &net.process,
                with_outer(Policy::Preferred, 1000),
                &net.amnezia,
                Some(net.b.addr),
            )
            .unwrap(),
        ));
    }
    // The handshake retry comes from the owner's budgeted timers; the drain
    // then rechecks the current cap for each queued packet.
    MockClock::advance(std::time::Duration::from_secs(6));
    net.run(0, 3_000, 250);
    assert_eq!(net.a.peer.lock().tunnel.pmtu_queued_packets(), 0);
    assert_eq!(
        net.counters(true).queue_drain_dropped,
        1,
        "the 1400-byte packet"
    );
    assert!(net.b.sink.v4.borrow().iter().any(|p| p.len() == 300));
    assert!(!net.b.sink.v4.borrow().iter().any(|p| p.len() == 1400));
}

// ================================================================ step 5

#[test]
fn pmtu_first_required_tun_packet_is_owned_once() {
    let net = Net::new(Some(Policy::Required), Some(Policy::Required));
    let first = ipv4(1000, true);
    net.write(true, &first, 0);
    assert_eq!(net.process.pool_used(), 1000);
    assert_eq!(
        net.a.peer.lock().tunnel.pmtu_queued_packets(),
        0,
        "never the legacy queue"
    );
    // Before the base PROBE's one-second pacing interval has passed.
    net.run(0, 500, 250);
    // A second blocked write is dropped and counted; it refreshes nothing.
    let deadline = net.status(true).activation_deadline;
    net.write(true, &ipv4(600, true), 501);
    assert_eq!(net.status(true).activation_deadline, deadline);
    assert_eq!(net.process.pool_used(), 1000, "still one retained original");
    let c = net.counters(true);
    assert_eq!(c.gated_drops + c.busy_drops, 1, "{:?}", c);
    net.run(501, 6_000, 250);
    let got = net.b.sink.v4.borrow().clone();
    assert_eq!(
        got.iter().filter(|p| **p == first).count(),
        1,
        "owned once, sent once"
    );
    assert!(!got.iter().any(|p| p.len() == 600));
    assert_eq!(net.process.pool_used(), 0);
}

#[test]
fn pmtu_pool_exhaustion_and_busy_peer_are_bounded() {
    // Two Devices of one process share one retained-inner pool.
    let process = Arc::new(ProcessPmtu::with_pool_limit(3000));
    let dev1 = Net::with_process(
        Some(Policy::Required),
        Some(Policy::Required),
        AmneziaConfig::default(),
        false,
        Arc::clone(&process),
    );
    let dev2 = dev1.sibling(Some(Policy::Required), Some(Policy::Required));
    dev1.write(true, &ipv4(1500, true), 0);
    dev2.write(true, &ipv4(1500, true), 0);
    assert_eq!(process.pool_used(), 3000);
    // A busy peer holds one original; its next packet is dropped, counted.
    dev1.write(true, &ipv4(200, true), 1);
    assert_eq!(dev1.counters(true).busy_drops, 1);
    // The pool is spent: another Device's peer is refused, not queued.
    dev2.write(false, &ipv4(100, true), 2);
    assert_eq!(dev2.counters(false).pool_refusals, 1);
    assert_eq!(process.pool_used(), 3000);
    // Releasing one original (disable) lets the other peer proceed.
    disable(&mut dev1.a.peer.lock(), MonotonicMillis(3));
    assert_eq!(process.pool_used(), 1500);
    dev2.write(false, &ipv4(100, true), 4);
    assert_eq!(process.pool_used(), 1600);
}

/// Reassemble IPv4 fragments' payloads by offset.
fn reassemble(fragments: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for f in fragments {
        let ihl = usize::from(f[0] & 0x0f) * 4;
        let total = usize::from(u16::from_be_bytes([f[2], f[3]]));
        let offset = usize::from(u16::from_be_bytes([f[6], f[7]]) & 0x1fff) * 8;
        let body = &f[ihl..total];
        if out.len() < offset + body.len() {
            out.resize(offset + body.len(), 0);
        }
        out[offset..offset + body.len()].copy_from_slice(body);
    }
    out
}

#[test]
fn pmtu_ipv4_fragment_drain_rechecks_and_partial_drops() {
    let net = Net::new(Some(Policy::Preferred), Some(Policy::Preferred));
    // Outer cap 1228: U 1200 is also the maximum, so no upward search moves
    // the cap during the first drain.
    net.owner(true, |o| {
        o.profile_changed(
            with_outer(Policy::Preferred, 1228),
            &net.amnezia,
            MonotonicMillis(0),
            true,
        )
        .unwrap()
    });
    let t = net.establish(&ipv4(200, true));
    let original = ipv4(3000, false);
    let before = net.b.sink.v4.borrow().len();
    net.write(true, &original, t);
    // One fragment per dispatch, never more.
    assert_eq!(
        emitted(&net, true)
            .iter()
            .filter(|(k, _)| *k == Kind::Fragment)
            .count(),
        1
    );
    net.run(t, t + 2_000, 250);
    let frags: Vec<Vec<u8>> = net.b.sink.v4.borrow()[before..]
        .iter()
        .filter(|p| p[6] & 0x20 != 0 || u16::from_be_bytes([p[6], p[7]]) & 0x1fff != 0)
        .cloned()
        .collect();
    assert_eq!(frags.len(), 3, "3000 bytes at inner MPS 1168");
    assert_eq!(reassemble(&frags), original[20..].to_vec());
    for f in &frags {
        assert_eq!(&f[4..6], &original[4..6], "identification preserved");
        assert_eq!(checksum(&f[..20]), 0, "header checksum valid");
    }
    assert_eq!(
        net.process.pool_used(),
        0,
        "a completed drain releases the original"
    );
    // Mid-drain cap change: the rest is a partial drop, nothing replayed.
    let mark = net.b.sink.v4.borrow().len();
    net.write(true, &ipv4(3000, false), t + 3_000);
    assert!(net.process.pool_used() > 0);
    net.owner(true, |o| {
        o.profile_changed(
            with_outer(Policy::Preferred, 1000),
            &net.amnezia,
            MonotonicMillis(t + 3_001),
            true,
        )
        .unwrap()
    });
    net.run(t + 3_002, t + 6_000, 250);
    assert_eq!(net.counters(true).partial_drops, 1);
    assert_eq!(net.process.pool_used(), 0);
    let after: Vec<_> = net.b.sink.v4.borrow()[mark..]
        .iter()
        .filter(|p| p.len() > 900)
        .cloned()
        .collect();
    assert!(after.len() <= 1, "only the first fragment, never a replay");
}

#[test]
fn pmtu_source_feedback_uses_truthful_context_and_shared_limits() {
    let mut net = Net::new(Some(Policy::Preferred), Some(Policy::Preferred));
    let t = net.establish(&ipv4(200, true));
    let tokens = net.process.feedback_tokens();
    // DF=1 above inner MPS 1168: one ICMP fragmentation-needed, from the
    // TUN's own address, to the original source, injected once.
    net.write(true, &ipv4(1400, true), t);
    let fb = net.a.sink.v4.borrow().last().cloned().expect("feedback");
    assert_eq!(fb[9], 1, "ICMP");
    assert_eq!(&fb[12..16], &[10, 9, 0, 1], "the TUN's address");
    assert_eq!(&fb[16..20], &[10, 9, 0, 2], "toward the original source");
    assert_eq!((fb[20], fb[21]), (3, 4));
    assert_eq!(u16::from_be_bytes([fb[26], fb[27]]), 1168);
    assert_eq!(&fb[6..8], &[0x40, 0], "the atomic F4 policy is kept");
    assert_eq!(
        net.process.feedback_tokens(),
        tokens - 1,
        "one shared token"
    );
    // Per-peer limit: 10 in a burst, then rate limited, never more.
    for i in 0..12 {
        net.write(true, &ipv4(1400, true), t + 1 + i);
    }
    assert_eq!(net.counters(true).feedback_generated, 10);
    assert!(net.counters(true).feedback_suppressed >= 3);
    // Unknown facts suppress rather than guess.
    net.tun = TunFacts::default();
    let generated = net.counters(true).feedback_generated;
    net.write(true, &ipv4(1400, true), t + 5_000);
    assert_eq!(net.counters(true).feedback_generated, generated);
}

#[test]
fn pmtu_feedback_injection_failure_is_not_replayed() {
    let net = Net::new(Some(Policy::Preferred), Some(Policy::Preferred));
    let t = net.establish(&ipv4(200, true));
    let writes = net.a.sink.v4.borrow().len();
    net.a.sink.count.set(Some(10)); // a short TUN write
    net.write(true, &ipv4(1400, true), t);
    let c = net.counters(true);
    assert_eq!(
        (
            c.feedback_generated,
            c.feedback_injected,
            c.feedback_incomplete
        ),
        (1, 0, 1)
    );
    net.run(t + 1, t + 2_000, 250);
    assert_eq!(
        net.a.sink.v4.borrow().len(),
        writes + 1,
        "written once, never retried"
    );
    assert_eq!(net.counters(true).feedback_incomplete, 1);
}

#[test]
fn pmtu_inner_ipv6_unsupported_is_explicit() {
    // Outer cap 1339: U 1311, inner MPS 1279 -- below IPv6's 1280.
    for (outer, supported) in [(1339u32, false), (1340, true)] {
        let net = Net::new(Some(Policy::Preferred), Some(Policy::Preferred));
        net.owner(true, |o| {
            o.profile_changed(
                with_outer(Policy::Preferred, outer),
                &net.amnezia,
                MonotonicMillis(0),
                true,
            )
            .unwrap()
        });
        net.write(true, &ipv4(200, true), 0);
        net.run(0, 3_000, 250);
        // A real write after base confirmation ends the readiness handoff;
        // only then does the upward search run.
        net.write(true, &ipv4(200, true), 3_001);
        net.run(3_001, 12_000, 250);
        let before = net.b.sink.v6.borrow().len();
        net.write(true, &ipv6(1280), 12_001);
        net.run(12_001, 12_500, 250);
        let delivered = net.b.sink.v6.borrow().len() - before;
        let mut status = Vec::new();
        write_status(&mut net.a.peer.lock(), MonotonicMillis(12_501), &mut status);
        let status = String::from_utf8(status).unwrap();
        if supported {
            assert_eq!(delivered, 1, "{}", status);
            assert!(
                status.contains("pmtu_inner_ipv6_unsupported=0"),
                "{}",
                status
            );
        } else {
            assert_eq!(delivered, 0);
            assert!(net.counters(true).ipv6_unsupported >= 1);
            assert!(
                status.contains("pmtu_inner_ipv6_unsupported=1"),
                "{}",
                status
            );
        }
        assert!(
            net.b.sink.v4.borrow().iter().all(|p| p[9] != 58),
            "no fabricated PTB"
        );
        drop(net);
    }
}

// ================================================================ step 6

#[test]
fn pmtu_global_admission_is_shared_across_devices() {
    // Eleven Devices of one process each bring a session up, then all
    // restart capability at the same millisecond: the shared initiation
    // burst (10) admits ten, the eleventh is deferred, not sent.
    let first = Net::new(Some(Policy::Preferred), Some(Policy::Preferred));
    let mut devices = vec![];
    for _ in 0..10 {
        devices.push(first.sibling(Some(Policy::Preferred), Some(Policy::Preferred)));
    }
    let all: Vec<&Net> = std::iter::once(&first).chain(devices.iter()).collect();
    for d in &all {
        d.write(true, &ipv4(200, true), 0);
        d.run(0, 6_000, 250);
    }
    let at = 20_000;
    let before: Vec<u64> = all.iter().map(|d| d.counters(true).deferred).collect();
    for d in &all {
        d.owner(true, |o| o.activate(MonotonicMillis(at)));
        d.service(true, at);
    }
    let deferred: u64 = all
        .iter()
        .zip(&before)
        .map(|(d, b)| d.counters(true).deferred - b)
        .sum();
    assert_eq!(
        deferred, 1,
        "ten admitted from one shared burst, one deferred"
    );
    let cursor = first.process.rr_cursor();
    assert!(
        cursor > 0,
        "the round-robin cursor names the last admitted owner"
    );
}

#[test]
fn pmtu_round_robin_and_lease_clamp_under_1000_peers() {
    // Fair order over 1000 owners: ten grants per round, the cursor moving
    // to the last grant, every owner served exactly once in 100 rounds.
    let owners: BTreeMap<u64, u64> = (1..=1000).map(|i| (i, i)).collect();
    let mut cursor = 0;
    let mut served = vec![0u32; 1001];
    for _ in 0..100 {
        let order = round_robin(&owners, cursor);
        assert_eq!(order.len(), 1000);
        for (id, _) in order.iter().take(10) {
            served[*id as usize] += 1;
            cursor = *id;
        }
    }
    assert!(served[1..].iter().all(|&n| n == 1), "each owner once");
    // Scheduler/local pressure can expire evidence but never prolong it: with
    // every send of A refused after confirmation, the evidence lease clamps
    // within 82 s of the last success.
    let net = Net::new(Some(Policy::Preferred), Some(Policy::Preferred));
    let t = net.establish(&ipv4(200, true));
    assert!(net.status(true).confirmed.is_some());
    fail_sends_to(&net, net.b.addr, vec![Step::Fail(libc::ENOBUFS); 4096]);
    // Keep A application-active so idle does not end the lease first.
    let mut now = t;
    while now <= t + 82_000 {
        if now % 5_000 == 0 {
            net.write(true, &ipv4(100, true), now);
        }
        net.tick(now);
        now += 500;
    }
    let s = net.status(true);
    assert_eq!(s.confirmed, None, "{:?}", s);
}

#[test]
fn pmtu_control_only_traffic_does_not_extend_activity() {
    let net = Net::new(Some(Policy::Preferred), Some(Policy::Preferred));
    let t = net.establish(&ipv4(200, true));
    let stats = net.a.peer.lock().tunnel.stats();
    // Forty seconds of control traffic only (B keeps confirming its own
    // direction; A answers), and no application packet in either direction.
    net.run(t, t + 40_000, 500);
    let after = net.a.peer.lock().tunnel.stats();
    assert_eq!(
        (after.1, after.2),
        (stats.1, stats.2),
        "no application bytes"
    );
    // A's own outbound activity ended at its idle threshold regardless.
    let s = net.status(true);
    assert_eq!(s.confirmed, None, "{:?}", s);
    assert_eq!(s.reason, crate::pmtu::Reason::Idle, "{:?}", s);
}

#[test]
fn pmtu_single_activation_and_readiness_handoff() {
    let net = Net::new(Some(Policy::Required), Some(Policy::Required));
    // Explicit activation, twice: one demand, one bounded handshake cycle.
    net.owner(true, |o| o.activate(MonotonicMillis(0)));
    net.owner(true, |o| o.activate(MonotonicMillis(0)));
    net.run(0, 6_000, 250);
    let handshakes = emitted(&net, true)
        .iter()
        .filter(|(k, _)| *k == Kind::Handshake)
        .count();
    assert_eq!(handshakes, 1);
    let s = net.status(true);
    assert!(s.confirmed.is_some(), "{:?}", s);
    let deadline = s.readiness_deadline.expect("a bounded readiness handoff");
    // The first accepted write consumes the handoff.
    net.write(true, &ipv4(300, true), deadline.0 - 1);
    assert_eq!(net.status(true).readiness_deadline, None);
    net.deliver(false, deadline.0 - 1);
    assert_eq!(net.b.sink.v4.borrow().len(), 1);
}

#[test]
fn pmtu_status_advances_expiry_without_losing_actions() {
    let net = Net::new(Some(Policy::Preferred), Some(Policy::Preferred));
    let t = net.establish(&ipv4(200, true));
    assert!(net.status(true).confirmed.is_some());
    // Status long after the evidence lease, with no service in between.
    let later = t + 90_000;
    let mut out = Vec::new();
    write_status(&mut net.a.peer.lock(), MonotonicMillis(later), &mut out);
    let out = String::from_utf8(out).unwrap();
    assert!(out.contains("pmtu_confirmed_u=none"), "{}", out);
    assert!(!out.contains("pmtu_confirmed_u=1"), "{}", out);
    for line in out.lines() {
        assert!(line.starts_with("pmtu_"), "{}", line);
    }
    // Whatever that status tick produced is kept for the next service.
    let attempts = net.attempts(Site::PmtuShared);
    let pending = net.owner(true, |o| o.has_pending_probe());
    net.service(true, later);
    if pending {
        assert!(net.attempts(Site::PmtuShared) > attempts);
    }
}

#[test]
fn pmtu_no_busy_loop_on_error_or_missing_completion() {
    let net = Net::new(Some(Policy::Preferred), Some(Policy::Preferred));
    let t = net.establish(&ipv4(200, true));
    // A blocked output and repeated service at one instant: no resend.
    fail_sends_to(&net, net.b.addr, vec![Step::Fail(libc::EAGAIN)]);
    net.write(true, &ipv4(500, true), t);
    let attempts = net.attempts(Site::PmtuShared);
    for _ in 0..50 {
        net.service(true, t + 1);
    }
    assert_eq!(net.attempts(Site::PmtuShared), attempts);
    // A deferred initiation names a future time; service before it sends
    // nothing, however often it runs.
    net.diag.plan(Vec::new());
    net.writable(true, t + 2);
    net.owner(true, |o| o.activate(MonotonicMillis(t + 3)));
    net.service(true, t + 3);
    net.owner(true, |o| o.activate(MonotonicMillis(t + 4)));
    let attempts = net.attempts(Site::PmtuShared);
    for _ in 0..50 {
        net.service(true, t + 5);
    }
    let after = net.attempts(Site::PmtuShared);
    assert!(after - attempts <= 1, "{} -> {}", attempts, after);
    let due = net.owner(true, |o| o.next_due());
    assert!(due.map_or(true, |d| d > t + 5), "{:?}", due);
}

#[test]
fn pmtu_ipv6_paths_negotiate_on_qualified_sockets() {
    // The IPv6 family end to end: IPv6 qualified shared sockets, the IPv6
    // base U (1280 - 40 - 8 = 1232), shared and then connected egress.
    if !ipv6_available() {
        eprintln!("IPv6 loopback unavailable: this IPv6 case is not run here");
        return;
    }
    let net = Net::with(
        Some(Policy::Required),
        Some(Policy::Required),
        AmneziaConfig::default(),
        true,
    );
    net.write(true, &ipv4(200, true), 0);
    net.run(0, 6_000, 250);
    let s = net.status(true);
    assert_eq!(s.capability, CapabilityOutcome::Confirmed, "{:?}", s);
    // The IPv6 base is 1280 - 40 - 8 = 1232; the search then confirms the
    // interface-bounded maximum, 1500 - 40 - 8 = 1452.
    assert!(s.confirmed.map(|u| u.get()) >= Some(1232), "{:?}", s);
    assert_eq!(s.hard_max.get(), 1452, "{:?}", s);
    assert!(net.owner(false, |o| o.inbound_ready()));
    for (site, socket) in attempts_to(&net, net.b.addr) {
        assert_eq!(site, Site::PmtuShared);
        assert_eq!(
            socket,
            udp_diagnostics::SocketRef::Listener(net.a.shared.id)
        );
    }
    let a_shared = pmtu_socket::readback(&net.a.shared.sock, true).unwrap();
    assert!(a_shared.qualified(), "{:?}", a_shared);
    // The connected IPv6 path is qualified too, and is a new path.
    let path = net.owner(true, |o| o.path_generation());
    connect(&net, true);
    let conn = net
        .a
        .peer
        .lock()
        .endpoint()
        .conn
        .as_ref()
        .unwrap()
        .try_clone()
        .unwrap();
    assert!(pmtu_socket::readback(&conn, true).unwrap().qualified());
    net.write(true, &ipv4(300, true), 6_001);
    net.run(6_001, 12_000, 250);
    assert!(net.owner(true, |o| o.path_generation()) > path);
    assert!(net.attempts(Site::PmtuConnected) >= 1);
}

// ================================================================ coordinator regressions
//
// The five coordinator diagnostics of the 8db33bc review
// (task4-execution/coordinator-review-8db33bc/diagnostics{,-extra}.rs),
// committed as regression tests under their original names.
// Coordinator diagnostics: external export only; no product checkout edited.
#[test]
fn coordinator_required_blocked_data_cannot_cross_activate() {
    let net = Net::new(Some(Policy::Required), Some(Policy::Required));
    let t = net.establish(&ipv4(200, true));
    assert!(net.status(true).confirmed.is_some());
    fail_sends(&net, Site::PmtuShared, vec![Step::Fail(libc::EAGAIN)]);
    net.write(true, &ipv4(300, true), t);
    assert!(net.owner(true, |o| o.output_blocked(Class::Ordinary)));
    let held = net.owner(true, |o| o.output_bytes(Class::Ordinary).unwrap().to_vec());
    net.owner(true, |o| o.activate(MonotonicMillis(t + 1)));
    assert!(net.status(true).confirmed.is_none());
    net.writable(true, t + 2);
    let sent = net.take(false);
    assert!(
        !sent.iter().any(|(bytes, _, _)| bytes == &held),
        "required-mode data accepted after Activate revoked confirmation"
    );
}

#[test]
#[cfg(feature = "mock-instant")]
fn coordinator_tun_entry_refreshes_noise_key_age() {
    let net = Net::new(Some(Policy::Preferred), Some(Policy::Preferred));
    net.establish(&ipv4(200, true));
    mock_instant::thread_local::MockClock::advance(std::time::Duration::from_secs(179));
    net.service(true, 179_000);
    assert!(net.a.peer.lock().tunnel.pmtu_has_usable_session());
    mock_instant::thread_local::MockClock::advance(std::time::Duration::from_secs(2));
    net.write(true, &ipv4(300, true), 181_000);
    assert!(
        !net.a.peer.lock().tunnel.pmtu_has_usable_session(),
        "TUN entry left expired Noise keys usable before the next timer callback"
    );
}

#[test]
#[cfg(feature = "mock-instant")]
fn coordinator_expired_blocked_ciphertext_never_retried() {
    let net = Net::new(Some(Policy::Preferred), Some(Policy::Preferred));
    net.establish(&ipv4(200, true));
    mock_instant::thread_local::MockClock::advance(std::time::Duration::from_secs(179));
    net.service(true, 179_000);
    assert!(net.a.peer.lock().tunnel.pmtu_has_usable_session());
    net.take(false);
    fail_sends(&net, Site::PmtuShared, vec![Step::Fail(libc::EAGAIN)]);
    net.write(true, &ipv4(300, true), 179_000);
    let held = net.owner(true, |o| o.output_bytes(Class::Ordinary).unwrap().to_vec());
    mock_instant::thread_local::MockClock::advance(std::time::Duration::from_secs(2));
    net.service(true, 181_000);
    assert!(!net.a.peer.lock().tunnel.pmtu_has_usable_session());
    net.writable(true, 181_001);
    assert!(
        !net.take(false).iter().any(|(bytes, _, _)| bytes == &held),
        "writable retransmitted ciphertext whose session has retired"
    );
}
#[test]
fn coordinator_replacement_after_diag_exhaustion_invalidates() {
    let net = Net::new(Some(Policy::Preferred), Some(Policy::Preferred));
    let t = net.establish(&ipv4(200, true));
    let alloc = udp_diagnostics::GenAllocator::starting_at(0);
    let mut previous = 0;
    for i in 0..2 {
        {
            let mut p = net.a.peer.lock();
            p.shutdown_endpoint();
            drop(
                p.connect_endpoint_with(net.a.addr.port(), None, true)
                    .unwrap(),
            );
            assert_eq!(
                udp_diagnostics::commit_connected_socket_from(&net.diag, &mut p, &alloc),
                udp_diagnostics::DiagGen::Untracked
            );
            p.set_connected_qualified(true);
            p.commit_connection_lifetime();
        }
        net.service(true, t + 1 + i);
        let current = net.owner(true, |o| o.path_generation());
        assert!(
            current > previous,
            "replacement socket reused a PMTU pin after diagnostic allocator exhaustion"
        );
        previous = current;
    }
}

#[test]
fn coordinator_receive_max_update_reaches_wire_negotiation() {
    let net = Net::new(Some(Policy::Preferred), Some(Policy::Preferred));
    let t = net.establish(&ipv4(200, true));
    net.owner(false, |o| {
        let mut settings = o.settings();
        settings.receive_max_u = 1200;
        o.profile_changed(settings, &net.amnezia, MonotonicMillis(t + 1), true)
            .unwrap();
    });
    net.owner(true, |o| o.activate(MonotonicMillis(t + 1)));
    net.run(t + 1, t + 6_001, 250);
    assert_eq!(net.status(true).capability, CapabilityOutcome::Confirmed);
    assert!(
        net.status(true).hard_max.get() <= 1200,
        "new CAP_ACK advertised stale receive_max: {:?}",
        net.status(true)
    );
}

// ================================================================ F3 semantic identity

/// The semantic allocator hands out each identity once and then nothing:
/// unlike the diagnostic generations it never falls back to a shared value.
#[test]
fn pmtu_semantic_ids_fail_closed_when_spent() {
    let ids = pmtu_socket::SemanticIds::starting_at(u64::MAX - 1);
    assert_eq!(ids.allocate(), Some(u64::MAX - 1));
    assert_eq!(ids.allocate(), Some(u64::MAX));
    assert_eq!(ids.allocate(), None);
    assert_eq!(ids.allocate(), None);
}

/// A connected socket committed without a semantic identity (a spent
/// allocator) cannot be pinned: the owner sends nothing on it, and the
/// previous socket's identity is gone with it.
#[test]
fn pmtu_connected_without_semantic_identity_sends_nothing() {
    let net = Net::new(Some(Policy::Required), Some(Policy::Required));
    connect(&net, true);
    let t = net.establish(&ipv4(200, true));
    let before_sem = net.a.peer.lock().assigned_connected_semantic();
    assert!(before_sem.is_some());
    {
        let mut p = net.a.peer.lock();
        p.shutdown_endpoint();
        assert_eq!(p.assigned_connected_semantic(), None);
        drop(
            p.connect_endpoint_with(net.a.addr.port(), None, true)
                .unwrap(),
        );
        udp_diagnostics::commit_connected_socket(&net.diag, &mut p);
        p.set_connected_qualified(true);
        p.commit_connection_lifetime_with(None);
        assert_eq!(p.assigned_connected_semantic(), None);
    }
    net.take(false);
    let before = net.attempts(Site::PmtuConnected);
    net.write(true, &ipv4(300, true), t + 1);
    net.run(t + 1, t + 2_001, 250);
    assert_eq!(net.attempts(Site::PmtuConnected), before);
    assert!(net.take(false).is_empty());
}

// ================================================================ F4 codec configuration

/// Replace both ends' owners with owners built for `endpoint`'s family, as
/// a peer configured before its endpoint moved would hold them.
fn reowner(net: &Net, policy: Policy, endpoint: SocketAddr) {
    for end in [&net.a, &net.b] {
        let o =
            PeerPmtu::new(&net.process, settings(policy), &net.amnezia, Some(endpoint)).unwrap();
        end.peer.lock().pmtu = Some(Box::new(o));
    }
}

/// An owner created for one family and migrated to the other gives the
/// codec the new family's floor, response cap and local bound, and the
/// required inbound gate and capability are then earned afresh on the new
/// path: IPv4 to IPv6 raises the floor, IPv6 to IPv4 lowers it.
#[test]
fn pmtu_codec_follows_family_migration() {
    if !ipv6_available() {
        eprintln!("IPv6 loopback unavailable: the family migration is not run here");
        return;
    }
    let v6_floor = 1280 - 40 - 8;
    for (ipv6, created_for, before, after) in [
        (true, "192.0.2.1:51820", 548, v6_floor),
        (false, "[2001:db8::1]:51820", v6_floor, 548),
    ] {
        let net = Net::with(
            Some(Policy::Required),
            Some(Policy::Required),
            AmneziaConfig::default(),
            ipv6,
        );
        reowner(&net, Policy::Required, created_for.parse().unwrap());
        for a in [true, false] {
            let sizes = net.owner(a, |o| o.codec_sizes());
            assert_eq!(sizes.family_floor_u, before);
            assert_eq!(sizes.response_cap_u, before);
        }
        net.establish(&ipv4(600, true));
        let headers = if ipv6 { 40 } else { 20 };
        for a in [true, false] {
            let sizes = net.owner(a, |o| o.codec_sizes());
            assert_eq!(sizes.family_floor_u, after, "ipv6={}", ipv6);
            assert_eq!(sizes.response_cap_u, after, "ipv6={}", ipv6);
            assert_eq!(sizes.local_max_u, PROFILE_MAX_OUTER - headers - 8);
            assert_eq!(sizes.receive_max_u, crate::noise::pmtu_control::MAX_U);
        }
        let a = net.status(true);
        assert_eq!(a.capability, CapabilityOutcome::Confirmed, "ipv6={}", ipv6);
        assert!(a.confirmed.unwrap().get() >= after);
        assert!(net.owner(false, |o| o.inbound_ready()), "ipv6={}", ipv6);
    }
}

/// Bootstrap and receive-allowance increases and reductions, and an S4
/// profile change, reach the codec at once and end the old negotiation;
/// a fresh one confirms under the new sizes, and the same-path cap never
/// rises.
#[test]
fn pmtu_codec_follows_profile_changes() {
    let net = Net::new(Some(Policy::Preferred), Some(Policy::Preferred));
    let mut t = net.establish(&ipv4(200, true));
    let cap = net.status(true).operational.unwrap();
    let steps: [(Option<u32>, u32, AmneziaConfig); 4] = [
        (
            Some(1000),
            crate::noise::pmtu_control::MAX_U,
            AmneziaConfig::default(),
        ),
        (Some(1000), 1300, AmneziaConfig::new(0, 0, 0, 32)),
        (None, 1400, AmneziaConfig::new(0, 0, 0, 32)),
        (
            None,
            crate::noise::pmtu_control::MAX_U,
            AmneziaConfig::default(),
        ),
    ];
    for (bootstrap, receive_max, amnezia) in steps {
        net.owner(false, |o| {
            let s = PmtuSettings {
                bootstrap_u: bootstrap,
                receive_max_u: receive_max,
                ..o.settings()
            };
            o.profile_changed(s, &amnezia, MonotonicMillis(t + 1), true)
                .unwrap();
            let ack = mandatory_sizes(&amnezia).unwrap().ack;
            let sizes = o.codec_sizes();
            assert_eq!(sizes.receive_max_u, receive_max);
            assert_eq!(sizes.response_cap_u, bootstrap.unwrap_or(548).max(ack));
            assert_eq!(sizes.family_floor_u, 548);
            assert!(!o.has_inbound_negotiation(), "old negotiation survived");
        });
        net.owner(true, |o| o.activate(MonotonicMillis(t + 1)));
        net.run(t + 1, t + 6_001, 250);
        t += 6_001;
        let a = net.status(true);
        assert_eq!(a.capability, CapabilityOutcome::Confirmed);
        assert!(a.hard_max.get() <= receive_max, "{:?}", a);
        assert!(a.operational.unwrap() <= cap, "same-path cap rose");
    }
}

// ================================================================ F5 scheduling

#[test]
fn pmtu_init_queue_is_fifo_windowed_and_rotates_stale() {
    let mut q = InitQueue::default();
    for o in 1..=15 {
        assert_eq!(q.turn(o, false, 0), o as usize <= INIT_WINDOW, "{}", o);
    }
    assert_eq!(q.len(), 15);
    // A refreshed entry keeps its place.
    assert!(q.turn(3, false, 100));
    // Serialized owners leave; the next waiting ones enter the window.
    q.leave(1);
    q.leave(2);
    assert!(q.turn(11, false, 100) && q.turn(12, false, 100));
    assert!(!q.turn(13, false, 100));
    // A confirmation-due owner goes ahead of the normal lane.
    assert!(q.turn(14, true, 100));
    assert!(!q.turn(12, false, 100), "pushed out by the urgent entry");
    // An older entry whose deferral came due goes first: younger window
    // entries yield to it until it is serviced (or leaves).
    q.deferred(4, Some(150));
    assert!(q.turn(5, false, 149), "not yet due: no yield");
    assert!(!q.turn(5, false, 150), "yields to the due older entry");
    assert!(
        q.turn(3, false, 150),
        "older than the due entry: unaffected"
    );
    assert!(q.turn(4, false, 150));
    q.leave(4);
    assert!(q.turn(5, false, 150));
    // Window entries not serviced for INIT_STALE_MS give their turn away.
    assert!(q.turn(13, false, 150 + INIT_STALE_MS));
    assert_eq!((q.len(), q.rotated), (12, 10));
    // Entries whose owners stopped asking are dropped when they reach the
    // window; an owner at the back sees every one of them go.
    q.leave(13);
    assert!(q.turn(99, false, 150 + INIT_STALE_MS + INIT_DROP_MS));
    assert_eq!(q.len(), 1, "only 99 still asks");
    assert_eq!(q.dropped, 11);
    q.leave(99);
    assert_eq!(q.len(), 0);
}

#[test]
fn pmtu_due_queue_coalesces_and_stays_bounded() {
    let mut d = DueQueue::default();
    // A later due time never replaces an earlier one...
    d.arm(1, 100);
    d.arm(1, 200);
    d.arm(2, 50);
    assert_eq!(d.armed(), 2);
    assert!(d.take_due(49).is_empty());
    assert_eq!(d.take_due(100), vec![2, 1]);
    assert_eq!(d.armed(), 0);
    assert!(
        d.take_due(250).is_empty(),
        "the superseded entry is skipped"
    );
    // ...and an earlier one does.
    d.arm(3, 300);
    d.arm(3, 150);
    assert_eq!(d.take_due(150), vec![3]);
    assert!(d.take_due(u64::MAX).is_empty());
    for i in 0..10_000u64 {
        d.arm(7, 1_000_000 - i);
    }
    assert_eq!(d.armed(), 1);
    assert!(d.heap_len() <= 2 * d.armed() + 16, "{}", d.heap_len());
    d.disarm(7);
    assert!(d.take_due(u64::MAX).is_empty());
}

/// One Device context of bulk enabled peers for the scheduler test: real
/// owners with real sessions (in-memory handshakes), one qualified shared
/// socket, all endpoints at `sink`.
struct BulkDevice {
    dev: DevicePmtu,
    diag: DeviceUdpDiagnostics,
}

fn bulk_device(
    process: &Arc<ProcessPmtu>,
    diag: DeviceUdpDiagnostics,
    sink: SocketAddr,
    n: u32,
    first_index: u32,
    now: u64,
) -> BulkDevice {
    let mut dev = DevicePmtu::new(Arc::clone(process));
    dev.shared4 = Some(shared_socket(false));
    let tunn = |secret: x25519::StaticSecret, remote: x25519::PublicKey, index: u32| {
        Tunn::new_with_obfuscation(
            secret,
            remote,
            None,
            None,
            index,
            None,
            ObfuscationRanges::default(),
            AmneziaConfig::default(),
        )
        .unwrap()
    };
    for i in 0..n {
        let sa = x25519::StaticSecret::random_from_rng(OsRng);
        let sb = x25519::StaticSecret::random_from_rng(OsRng);
        let (pa, pb) = (x25519::PublicKey::from(&sa), x25519::PublicKey::from(&sb));
        let index = first_index + i;
        let mut a = tunn(sa, pb, index);
        let mut b = tunn(sb, pa, index + 0x8000);
        let (mut x, mut y) = (vec![0u8; 2048], vec![0u8; 2048]);
        let TunnResult::WriteToNetwork(init) = a.format_handshake_initiation(&mut x, false) else {
            panic!("initiation");
        };
        let TunnResult::WriteToNetwork(resp) = b.decapsulate(None, init, &mut y) else {
            panic!("response");
        };
        let resp = resp.to_vec();
        assert!(!matches!(
            a.decapsulate(None, &resp, &mut x),
            TunnResult::Err(_)
        ));
        assert!(a.pmtu_has_usable_session());
        let mut p = Peer::new(a, index, Some(sink), None);
        let mut o = PeerPmtu::new(
            process,
            settings(Policy::Preferred),
            &AmneziaConfig::default(),
            Some(sink),
        )
        .unwrap();
        o.activate(MonotonicMillis(now));
        let id = o.id();
        p.pmtu = Some(Box::new(o));
        dev.owners.insert(id, Arc::new(Mutex::new(p)));
    }
    BulkDevice { dev, diag }
}

enum Step5 {
    Service(u64),
    Due(u64),
    Stop,
}

/// One worker thread running a Device context's production rounds on
/// command; grants (serialized CAP_REQ/PROBE outputs) are journaled as
/// (owner, time). Reports the armed wakeups and the most live slots of any
/// owner after each step.
fn bulk_worker(
    bulk: BulkDevice,
    rx: std::sync::mpsc::Receiver<Step5>,
    done: std::sync::mpsc::Sender<(usize, usize)>,
    grants: &Mutex<Vec<(u64, u64)>>,
) -> BulkDevice {
    let sink = Sink::default();
    let tun = truthful_tun();
    let now = Cell::new(0u64);
    let clock = || MonotonicMillis(now.get());
    let seen: RefCell<HashMap<u64, usize>> = RefCell::default();
    let follow = |_: &Arc<Mutex<Peer>>, p: &mut Peer, _: Followup| {
        let o = p.pmtu.as_ref().unwrap();
        let mut seen = seen.borrow_mut();
        let from = seen.entry(o.id()).or_insert(0);
        for (kind, _) in &o.emitted[*from..] {
            if matches!(kind, Kind::CapReq | Kind::Probe) {
                grants.lock().push((o.id(), now.get()));
            }
        }
        *from = o.emitted.len();
        bulk.dev.note(p, MonotonicMillis(now.get()));
    };
    for step in rx {
        match step {
            Step5::Service(t) => {
                now.set(t);
                let env = bulk.dev.env(&bulk.diag, None, &sink, &tun, &clock);
                bulk.dev.service_round(&env, &follow);
            }
            Step5::Due(t) => {
                now.set(t);
                let env = bulk.dev.env(&bulk.diag, None, &sink, &tun, &clock);
                bulk.dev.due_round(&env, &follow);
            }
            Step5::Stop => break,
        }
        let outstanding = bulk
            .dev
            .owners
            .values()
            .map(|p| p.lock().pmtu.as_ref().map_or(0, |o| o.outstanding()))
            .max()
            .unwrap_or(0);
        let due = bulk.dev.due.lock();
        assert!(due.armed() <= bulk.dev.owners.len());
        assert!(due.heap_len() <= 2 * due.armed() + 16);
        done.send((due.armed(), outstanding)).unwrap();
    }
    bulk
}

/// The production scheduler under shared admission: 1000 real owners in
/// two Device contexts on two worker threads, the first Device always
/// serviced first (adversarial), plus a confirmed pair of a third context
/// serviced last. Initiation grants follow the process FIFO -- no owner's
/// repeat grant overtakes more than one window of first grants still
/// waiting -- every owner is granted within the 10/s ceiling's 100 s, the
/// ceiling holds at every grant, resources stay O(owners + slots), and the
/// pair's confirmation is never older than 82 s while it is reported.
#[test]
fn pmtu_fair_initiation_1000_owners_two_devices_two_workers() {
    let process = Arc::new(ProcessPmtu::new());
    let net = Net::with_process(
        Some(Policy::Preferred),
        Some(Policy::Preferred),
        AmneziaConfig::default(),
        false,
        Arc::clone(&process),
    );
    let t0 = net.establish(&ipv4(200, true)) + 250;
    assert!(net.status(true).confirmed.is_some());
    let initiations = |net: &Net| {
        [true, false]
            .iter()
            .map(|&a| {
                net.owner(a, |o| {
                    o.emitted
                        .iter()
                        .filter(|(k, _)| matches!(k, Kind::CapReq | Kind::Probe))
                        .count() as u64
                })
            })
            .sum::<u64>()
    };
    let pair_before = initiations(&net);
    let sink = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    sink.set_nonblocking(true).unwrap();
    let sink_addr = sink.local_addr().unwrap();
    let guard = net._guard.as_ref().unwrap();
    let d1 = bulk_device(
        &process,
        DeviceUdpDiagnostics::for_tests(guard),
        sink_addr,
        500,
        1_000,
        t0,
    );
    let d2 = bulk_device(
        &process,
        DeviceUdpDiagnostics::for_tests(guard),
        sink_addr,
        500,
        2_000,
        t0,
    );
    let bulk_ids: std::collections::BTreeSet<u64> = d1
        .dev
        .owners
        .keys()
        .chain(d2.dev.owners.keys())
        .copied()
        .collect();
    assert_eq!(bulk_ids.len(), 1000);
    let grants = Mutex::new(Vec::new());
    let end = t0 + 115_000;
    let mut confirmed_rounds = 0u32;
    let (d1, d2) = std::thread::scope(|s| {
        let (tx1, rx1) = std::sync::mpsc::channel();
        let (tx2, rx2) = std::sync::mpsc::channel();
        let (done1, back1) = std::sync::mpsc::channel();
        let (done2, back2) = std::sync::mpsc::channel();
        let g = &grants;
        let w1 = s.spawn(move || bulk_worker(d1, rx1, done1, g));
        let w2 = s.spawn(move || bulk_worker(d2, rx2, done2, g));
        let both = |step: fn(u64) -> Step5, t: u64| {
            for (tx, back) in [(&tx1, &back1), (&tx2, &back2)] {
                tx.send(step(t)).unwrap();
                let (_, outstanding) = back.recv().unwrap();
                assert!(outstanding <= 3);
            }
        };
        let mut t = t0;
        let mut buf = [0u8; 2048];
        while t <= end {
            both(Step5::Service, t);
            if (t - t0) % 5_000 == 0 {
                net.write(true, &ipv4(100, true), t);
            }
            net.tick(t);
            for k in 1..25 {
                both(Step5::Due, t + k * 10);
            }
            while sink.recv_from(&mut buf).is_ok() {}
            let a = net.status(true);
            if a.confirmed.is_some() {
                confirmed_rounds += 1;
                assert!(a.evidence_age_ms.unwrap() <= 82_000, "{:?}", a);
            }
            assert!(process.init_waiting() <= 1002);
            assert_eq!(process.pool_used(), 0);
            t += 250;
        }
        for tx in [&tx1, &tx2] {
            tx.send(Step5::Stop).unwrap();
        }
        (w1.join().unwrap(), w2.join().unwrap())
    });
    let grants = grants.into_inner();
    // The process ceiling at every grant (the pair's grants only lower it).
    for (i, &(_, at)) in grants.iter().enumerate() {
        let allowed = 10 + (at - t0) * 10 / 1000;
        assert!((i as u64) < allowed, "grant {} at {}", i, at - t0);
    }
    // Every owner granted within the ceiling's 100 s (+ one round).
    let mut first: HashMap<u64, u64> = HashMap::new();
    let mut later = Vec::new();
    for &(id, at) in &grants {
        assert!(bulk_ids.contains(&id));
        match first.entry(id) {
            std::collections::hash_map::Entry::Occupied(_) => later.push(at),
            std::collections::hash_map::Entry::Vacant(v) => {
                v.insert(at);
            }
        }
    }
    for d in [&d1, &d2] {
        for (id, p) in &d.dev.owners {
            let p = p.lock();
            let o = p.pmtu.as_ref().unwrap();
            assert!(first.contains_key(id), "{} {:?}", id, o.controller_status());
            assert!(o.outstanding() <= 3);
        }
    }
    let last_first = *first.values().max().unwrap();
    let repeats_before = later.iter().filter(|&&at| at < last_first).count() as u64;
    let pair_grants = initiations(&net) - pair_before;
    // The ceiling's own pace: 1000 first grants, the pair's and the repeats
    // ahead of the last first, after the burst, one round of slack.
    let bound = (1000 + pair_grants + repeats_before - 10) * 100 + 250;
    assert!(
        last_first - t0 <= bound,
        "{} > {} (pair {}, repeats {})",
        last_first - t0,
        bound,
        pair_grants,
        repeats_before
    );
    // FIFO across Devices: a repeat grant waits behind every first grant
    // but at most one window of them.
    let mut firsts: Vec<u64> = first.values().copied().collect();
    firsts.sort_unstable();
    assert!(
        !later.is_empty(),
        "no owner asked twice: the order is untested"
    );
    for at in later {
        let before = firsts.partition_point(|&f| f <= at);
        assert!(
            before + INIT_WINDOW >= 1000,
            "a repeat grant at {} overtook {} first grants",
            at - t0,
            1000 - before
        );
    }
    eprintln!(
        "grants {} (first {} by +{} ms, {} repeats before), pair {} grants,          confirmed {} of {} rounds, queue moves {:?}",
        grants.len(),
        first.len(),
        last_first - t0,
        repeats_before,
        pair_grants,
        confirmed_rounds,
        (end - t0) / 250 + 1,
        process.init_moves()
    );
}

/// Under genuine admission deferral -- every initiation token spent by
/// other peers at every instant, not an ENOBUFS stand-in -- a confirmed
/// owner sends no PROBE, reports deferrals, asks to be woken at the grant
/// time, and its confirmation clamps within 82 s of the last success.
#[test]
fn pmtu_admission_deferral_clamps_confirmation() {
    let net = Net::new(Some(Policy::Preferred), Some(Policy::Preferred));
    let t = net.establish(&ipv4(200, true));
    assert!(net.status(true).confirmed.is_some());
    let initiations = |net: &Net| {
        net.owner(true, |o| {
            o.emitted
                .iter()
                .filter(|(k, _)| matches!(k, Kind::CapReq | Kind::Probe))
                .count()
        })
    };
    let before = initiations(&net);
    let mut now = t;
    let mut woken = false;
    while now <= t + 82_000 {
        net.process.exhaust_initiation(MonotonicMillis(now));
        if now % 5_000 == 0 {
            net.write(true, &ipv4(100, true), now);
        }
        net.service(true, now);
        if let Some(due) = net.owner(true, |o| o.next_due()) {
            assert!(due > now, "an expired deadline is polled");
            woken |= net.owner(true, |o| o.counters().deferred) > 0 && due <= now + 1_000;
        }
        now += 250;
    }
    let s = net.status(true);
    assert_eq!(s.confirmed, None, "{:?}", s);
    assert!(net.counters(true).deferred > 0);
    assert!(woken, "a deferral did not arrange its own wakeup");
    assert_eq!(
        initiations(&net),
        before,
        "an initiation bypassed admission"
    );
}

/// Explicit Activate during the outage backoff (silent peer), through the
/// 16..256 s steps to the 600 s cap: the activation is serviced at the next
/// due tick, every wakeup up to the retry is a future deadline, nothing is
/// initiated before the retry, and the CAP_REQ goes out at the retry's
/// wakeup -- never a later 250 ms round, never a poll of an expired time.
#[test]
fn pmtu_backoff_activate_initiates_at_retry() {
    let net = Net::new(Some(Policy::Preferred), None);
    let dev = DevicePmtu::new(Arc::clone(&net.process));
    let id = net.owner(true, |o| o.id());
    let cap_reqs = |net: &Net| {
        net.owner(true, |o| {
            o.emitted.iter().filter(|(k, _)| *k == Kind::CapReq).count()
        })
    };
    net.write(true, &ipv4(200, true), 0);
    let mut now = 0;
    let mut delays = Vec::new();
    let mut last_retry = None;
    while now <= 2_500_000 && delays.last().map_or(true, |&d: &u64| d < 599_000) {
        net.tick(now);
        let s = net.status(true);
        let retry = s.retry_deadline.map(|r| r.0).filter(|&r| r > now);
        if s.state != crate::pmtu::State::LocalFallback || retry.is_none() || retry == last_retry {
            now += 1_000;
            continue;
        }
        let r = retry.unwrap();
        last_retry = retry;
        delays.push(r - now);
        // Activate during the backoff: serviced at the next tick.
        net.owner(true, |o| o.activate(MonotonicMillis(now)));
        assert!(net.owner(true, |o| o.next_due()).unwrap() <= now);
        let before = cap_reqs(&net);
        let mut t = now + DUE_TICK_MS;
        loop {
            dev.note(&net.a.peer.lock(), MonotonicMillis(t - DUE_TICK_MS));
            net.service(true, t);
            if cap_reqs(&net) > before {
                break;
            }
            let due = net
                .owner(true, |o| o.next_due())
                .expect("a wakeup up to the retry");
            assert!(due > t, "polled an expired deadline: {} at {}", due, t);
            assert!(due <= r, "slept past the retry: {} > {}", due, r);
            dev.forget(id);
            dev.note(&net.a.peer.lock(), MonotonicMillis(t));
            assert!(dev.due.lock().take_due(due - 1).is_empty());
            assert_eq!(dev.due.lock().take_due(due), vec![id]);
            t = due;
        }
        assert!(t >= r, "initiated before the retry: {} < {}", t, r);
        assert!(t <= r + DUE_TICK_MS, "late: {} for retry {}", t, r);
        assert_eq!(cap_reqs(&net), before + 1);
        now = t + 1_000 - t % 1_000;
    }
    assert!(
        delays.iter().any(|&d| (255_000..=256_000).contains(&d)),
        "{:?}",
        delays
    );
    assert!(
        delays.iter().any(|&d| (599_000..=600_000).contains(&d)),
        "{:?}",
        delays
    );
}

/// After idle ended the lease, the next application packet resumes
/// discovery promptly through the scheduler.
#[test]
fn pmtu_idle_resume_reconfirms() {
    let net = Net::new(Some(Policy::Preferred), Some(Policy::Preferred));
    let t = net.establish(&ipv4(200, true));
    net.run(t, t + 40_000, 500);
    let s = net.status(true);
    assert_eq!(s.confirmed, None, "{:?}", s);
    assert_eq!(s.reason, crate::pmtu::Reason::Idle, "{:?}", s);
    let t = t + 40_500;
    net.write(true, &ipv4(300, true), t);
    net.run(t, t + 6_000, 250);
    let s = net.status(true);
    assert!(s.confirmed.is_some(), "{:?}", s);
}

/// A status read while outputs are being canceled reports the cancellation
/// truthfully and sends, extends or consumes nothing.
#[test]
fn pmtu_status_during_cancellation() {
    let net = Net::new(Some(Policy::Required), Some(Policy::Required));
    let t = net.establish(&ipv4(200, true));
    fail_sends(&net, Site::PmtuShared, vec![Step::Fail(libc::EAGAIN); 8]);
    net.write(true, &ipv4(300, true), t);
    assert!(net.owner(true, |o| o.output_blocked(Class::Ordinary)));
    let attempts = net.attempts(Site::PmtuShared);
    let before = net.status(true);
    // The path changes: every blocked output is canceled; status between.
    net.fwmark.set(Some(7));
    net.service(true, t + 1);
    let mut text = Vec::new();
    write_status(&mut net.a.peer.lock(), MonotonicMillis(t + 1), &mut text);
    let text = String::from_utf8(text).unwrap();
    assert!(text.contains("pmtu_policy="), "{}", text);
    assert!(!net.owner(true, |o| o.output_blocked(Class::Ordinary)));
    assert_eq!(
        net.owner(true, |o| o.last_cancel().map(|c| c.reason)),
        Some(Cause::PathChanged)
    );
    let mut again = Vec::new();
    write_status(&mut net.a.peer.lock(), MonotonicMillis(t + 1), &mut again);
    assert_eq!(text.as_bytes(), &again[..], "status read changed state");
    assert_eq!(net.attempts(Site::PmtuShared), attempts, "status sent");
    let after = net.status(true);
    assert!(after.evidence_expiry <= before.evidence_expiry);
}

// ================================================================ F6 preflight and atomic apply

/// cap-1 / cap / cap+1 for non-default profiles, each decision repeated:
/// the deterministic bound gives the same answer every time.
#[test]
fn pmtu_mandatory_cap_boundaries_non_default_profiles() {
    use crate::noise::amnezia::AmneziaImitationProtocol as P;
    let profiles = [
        AmneziaConfig::new(200, 120, 0, 32),
        AmneziaConfig::new(16, 20, 24, 28)
            .with_header_protection([9u8; 32])
            .with_random_trailers(true),
        AmneziaConfig::new(16, 20, 24, 64)
            .with_pre_handshake_junk(3, 40, 1400, 0)
            .with_protocol_imitation(P::Dns, Some("a".repeat(63) + ".example.com")),
    ];
    for amnezia in profiles {
        let m = mandatory_sizes(&amnezia).unwrap();
        assert!(m.max() > 548 || m.max() > 160, "{:?}", m);
        for (bootstrap, ok) in [(m.max() - 1, false), (m.max(), true), (m.max() + 1, true)] {
            let s = PmtuSettings {
                policy: Policy::Required,
                bootstrap_u: Some(bootstrap),
                ..PmtuSettings::default()
            };
            for _ in 0..16 {
                assert_eq!(preflight(&s, &amnezia).is_ok(), ok, "{} {:?}", bootstrap, m);
            }
        }
    }
    // No provable bound: an explicit refusal at every door.
    let quic = AmneziaConfig::new(16, 20, 24, 64)
        .with_protocol_imitation(P::Quic, Some("example.com".to_owned()));
    assert_eq!(
        preflight(&settings(Policy::Preferred), &quic).err(),
        Some(ConfigRefusal::ImitationUnbounded)
    );
    let process = Arc::new(ProcessPmtu::new());
    let id = process.peek_owner_id();
    assert!(PeerPmtu::new(&process, settings(Policy::Preferred), &quic, None).is_err());
    assert_eq!(
        process.peek_owner_id(),
        id,
        "no identity spent on a refusal"
    );
}

/// A refused update prepares nothing and changes nothing on the owner,
/// including one valid on the current family but not on the family the
/// section installs; an accepted one commits exactly what it validated.
#[test]
fn pmtu_failed_update_changes_nothing() {
    let net = Net::new(Some(Policy::Preferred), Some(Policy::Preferred));
    let t = net.establish(&ipv4(200, true));
    let fingerprint = |o: &PeerPmtu| {
        (
            o.settings(),
            o.profile_generation(),
            o.path_generation(),
            o.codec_sizes(),
            o.output_ids(),
            o.counters(),
            o.controller_status(),
        )
    };
    let before = net.owner(true, |o| fingerprint(o));
    let v6: SocketAddr = "[2001:db8::1]:51820".parse().unwrap();
    let ipv4_only = PmtuSettings {
        max_outer: 1270,
        ..net.owner(true, |o| o.settings())
    };
    for (settings, endpoint) in [
        (
            PmtuSettings {
                bootstrap_u: Some(100),
                ..net.owner(true, |o| o.settings())
            },
            None,
        ),
        (ipv4_only.clone(), Some(v6)),
    ] {
        let refused = net.owner(true, |o| {
            o.prepare_profile(settings.clone(), &net.amnezia, true, endpoint)
                .err()
        });
        assert!(refused.is_some(), "{:?} {:?}", settings, endpoint);
        assert_eq!(net.owner(true, |o| fingerprint(o)), before);
    }
    // Valid on the current family: prepared, then committed as validated.
    let prepared = net
        .owner(true, |o| {
            o.prepare_profile(ipv4_only.clone(), &net.amnezia, true, None)
        })
        .unwrap();
    assert_eq!(
        net.owner(true, |o| fingerprint(o)),
        before,
        "prepare is pure"
    );
    net.owner(true, |o| o.commit_profile(prepared, MonotonicMillis(t + 1)));
    assert_eq!(net.owner(true, |o| o.settings()), ipv4_only);
    assert_eq!(net.owner(true, |o| o.profile_generation()), before.1 + 1);
}

/// A live device-wide change that cannot even be prepared stops E
/// fail-closed and visibly, instead of continuing on the old facts.
#[test]
fn pmtu_unpreparable_live_profile_fails_closed() {
    let net = Net::new(Some(Policy::Preferred), Some(Policy::Preferred));
    let t = net.establish(&ipv4(200, true));
    assert!(net.status(true).confirmed.is_some());
    net.owner(true, |o| o.set_profile_generation(u64::MAX));
    live_profile(
        &mut net.a.peer.lock(),
        &AmneziaConfig::new(0, 0, 0, 16),
        MonotonicMillis(t + 1),
    );
    let s = net.status(true);
    assert_eq!(s.state, crate::pmtu::State::Disabled, "{:?}", s);
    assert_eq!(s.confirmed, None);
    assert!(net.counters(true).controller_errors >= 1);
    let mut text = Vec::new();
    write_status(&mut net.a.peer.lock(), MonotonicMillis(t + 1), &mut text);
    assert!(
        String::from_utf8(text).unwrap().contains("profile_refused"),
        "the refusal is visible in status"
    );
}

// ================================================================ F8 adversarial coverage

/// All three transmit classes owned at once -- a CAP_REQ, a CAP_ACK and
/// data -- with their identities asserted before anything is received.
/// The controller's and the codec's first handles carry the same value in
/// their own namespaces and the Device identity keeps them apart. Data
/// ingress still progresses, and a mandatory WG response is refused before
/// any handshake state is consumed: the same initiation, delivered again
/// once the response class is free, is answered (a consumed one would be a
/// replay).
#[test]
fn pmtu_all_classes_busy_equal_handles_and_response_refusal() {
    let net = Net::new(Some(Policy::Preferred), Some(Policy::Preferred));
    net.write(true, &ipv4(200, true), 0);
    let mut t = 0;
    while t <= 3_000 && !net.a.peer.lock().tunnel.pmtu_has_usable_session() {
        net.tick(t);
        t += 250;
    }
    assert!(net.a.peer.lock().tunnel.pmtu_has_usable_session());
    fail_sends_to(&net, net.b.addr, vec![Step::Fail(libc::EAGAIN); 64]);
    let mut busy = false;
    while t <= 8_000 && !busy {
        t += 250;
        net.tick(t);
        net.write(true, &ipv4(300, true), t);
        busy = net.owner(true, |o| {
            [Class::Initiated, Class::Response, Class::Ordinary]
                .iter()
                .all(|&c| o.output_blocked(c))
        });
    }
    assert!(busy, "{:?}", net.owner(true, |o| o.output_ids()));
    let ids = net.owner(true, |o| o.output_ids());
    let [(i, ik), (r, rk), (d, dk)] = [ids[0].unwrap(), ids[1].unwrap(), ids[2].unwrap()];
    assert!(matches!(ik, Kind::CapReq | Kind::Probe), "{:?}", ik);
    assert_eq!(rk, Kind::ControlAck);
    assert!(matches!(dk, Kind::Data | Kind::Timer), "{:?}", dk);
    assert!(
        i != r && r != d && i != d,
        "Device identities never collide"
    );
    let handles = net.owner(true, |o| {
        (
            o.output_internal(Class::Initiated).unwrap(),
            o.output_internal(Class::Response).unwrap(),
        )
    });
    assert_eq!(handles.0, handles.1, "equal values in separate namespaces");
    // Data ingress progresses with every class owned.
    let delivered = net.a.sink.v4.borrow().len();
    net.write(false, &ipv4(500, true), t + 1);
    for (data, from, connected) in net.take(true) {
        net.ingress(true, &data, from, connected, t + 1);
    }
    assert_eq!(net.a.sink.v4.borrow().len(), delivered + 1);
    // A mandatory WG response cannot take the occupied response class.
    let init = {
        let mut buf = vec![0u8; 2048];
        match net
            .b
            .peer
            .lock()
            .tunnel
            .format_handshake_initiation(&mut buf, true)
        {
            TunnResult::WriteToNetwork(p) => p.to_vec(),
            other => panic!("{:?}", other),
        }
    };
    let responses = |net: &Net| {
        net.owner(true, |o| {
            o.emitted
                .iter()
                .filter(|(k, _)| *k == Kind::WgResponse)
                .count()
        })
    };
    let before = responses(&net);
    net.ingress(true, &init, net.b.addr, false, t + 2);
    assert_eq!(responses(&net), before, "a response displaced an owned one");
    assert_eq!(
        net.owner(true, |o| o.output_ids()),
        ids,
        "nothing overwritten"
    );
    // Free the classes: each completion reaches only its own class.
    net.diag.plan(Vec::new());
    net.writable(true, t + 3);
    net.owner(true, |o| {
        assert!(o.output_ids()[1].is_none(), "the response completed");
        assert!(o.output_accepted(Class::Initiated) || o.output_ids()[0].is_none());
    });
    net.ingress(true, &init, net.b.addr, false, t + 4);
    assert_eq!(
        responses(&net),
        before + 1,
        "the refused initiation was consumed"
    );
}

/// Every producer of a non-default profile -- protocol-shaped Jc junk, the
/// DNS imitation sequence, the S1-padded initiation -- leaves through the
/// owner within the cap, on the selected egress.
#[test]
fn pmtu_junk_and_imitation_producers_are_owned() {
    use crate::noise::amnezia::AmneziaImitationProtocol as P;
    let amnezia = AmneziaConfig::new(32, 0, 0, 0)
        .with_pre_handshake_junk(2, 100, 200, 0)
        .with_protocol_imitation(P::Dns, Some("example.com".to_owned()));
    let m = mandatory_sizes(&amnezia).unwrap();
    let net = Net::with(
        Some(Policy::Preferred),
        Some(Policy::Preferred),
        amnezia,
        false,
    );
    net.write(true, &ipv4(200, true), 0);
    // The burst keeps its protocol-natural spacing on Noise's own clock.
    let mut t = 0;
    while t <= 6_000 && !net.a.peer.lock().tunnel.pmtu_has_usable_session() {
        #[cfg(feature = "mock-instant")]
        mock_instant::thread_local::MockClock::advance(std::time::Duration::from_millis(250));
        #[cfg(not(feature = "mock-instant"))]
        std::thread::sleep(std::time::Duration::from_millis(20));
        net.tick(t);
        t += 250;
    }
    assert!(
        net.a.peer.lock().tunnel.pmtu_has_usable_session(),
        "{:?}",
        emitted(&net, true)
    );
    let out = emitted(&net, true);
    let pre: Vec<usize> = out
        .iter()
        .filter(|(k, _)| matches!(k, Kind::Handshake | Kind::Timer))
        .map(|&(_, len)| len)
        .collect();
    assert!(
        pre.contains(&(148 + 32)),
        "the padded initiation: {:?}",
        pre
    );
    assert!(
        pre.contains(&(m.imitation as usize)),
        "the imitation: {:?}",
        pre
    );
    assert!(
        pre.iter()
            .any(|&l| l >= m.junk as usize && l != 180 && l != m.imitation as usize),
        "protocol-shaped junk: {:?} (min {})",
        pre,
        m.junk
    );
    for (k, len) in &out {
        assert!(*len <= 1472, "{:?} {}", k, len);
    }
    for (site, socket) in attempts_to(&net, net.b.addr) {
        assert_eq!(site, Site::PmtuShared);
        assert_eq!(
            socket,
            udp_diagnostics::SocketRef::Listener(net.a.shared.id)
        );
    }
}

/// The shared source-feedback limiter is process-wide: ten peers spend its
/// burst at ten each, and an eleventh peer -- with its own burst untouched
/// -- is suppressed by the shared exhaustion, not its own limit.
#[test]
fn pmtu_shared_feedback_exhaustion_across_peers() {
    let first = Net::new(Some(Policy::Preferred), Some(Policy::Preferred));
    let mut nets = vec![];
    for _ in 0..10 {
        nets.push(first.sibling(Some(Policy::Preferred), Some(Policy::Preferred)));
    }
    let t = first.establish(&ipv4(200, true));
    for n in &nets {
        n.establish(&ipv4(200, true));
    }
    let t = t + 10;
    let full = first.process.feedback_tokens();
    for n in std::iter::once(&first).chain(&nets[..9]) {
        for i in 0..10 {
            n.write(true, &ipv4(1400, true), t + i);
        }
        assert_eq!(n.counters(true).feedback_generated, 10);
    }
    assert_eq!(first.process.feedback_tokens(), full - 100);
    let last = &nets[9];
    last.write(true, &ipv4(1400, true), t + 9);
    let c = last.counters(true);
    assert_eq!(c.feedback_generated, 0, "{:?}", c);
    assert_eq!(c.feedback_suppressed, 1);
}

/// TUN facts are known only for an interface that exists: a provided
/// descriptor's name finds nothing, and feedback is then suppressed.
#[test]
fn pmtu_tun_facts_known_only_for_an_existing_interface() {
    assert!(tun_facts_for(Some("lo")).known);
    let missing = tun_facts_for(Some("pmtu-no-such-if"));
    assert!(!missing.known);
    assert_eq!((missing.ipv4, missing.ipv6), (None, None));
    assert!(!tun_facts_for(None).known);
}

/// PR #129 F3 follow-up: per-interface facts are read under the name the
/// kernel reports for the attached interface, and kept only while it still
/// reports that name. No name (a lookup that failed: a provided descriptor
/// that is not a TUN, or whose interface this namespace cannot see), or a
/// rename between the two reads, gives unknown facts -- never another
/// interface's facts and never empty facts that read as safe.
#[test]
fn pmtu_attached_tun_facts_follow_the_kernel_name() {
    let stable = attached_tun_facts(|| Some("lo".to_string()));
    assert!(stable.known);
    assert_eq!(stable, tun_facts_for(Some("lo")));
    let failed = attached_tun_facts(|| None);
    assert!(!failed.known);
    assert_eq!(failed, tun_facts_for(None));
    let names = RefCell::new(vec!["pmtu-renamed".to_string(), "lo".to_string()]);
    let renamed = attached_tun_facts(|| names.borrow_mut().pop());
    assert!(
        !renamed.known,
        "renamed while read: unknown, not lo's facts"
    );
    assert_eq!(renamed.ipv4_broadcasts, Vec::<Ipv4Addr>::new());
}

/// PR #129 F3 follow-up: an echo request has a source only under facts
/// that were read and clear its target. Unknown facts give none even with
/// a validated override (they are no evidence the target is not a directed
/// broadcast of the TUN's prefixes), and facts that show the target local
/// or a directed broadcast give none either, whenever they are read.
#[test]
fn pmtu_echo_source_needs_facts_that_clear_the_target() {
    let target = IpAddr::V4(Ipv4Addr::new(10, 9, 0, 2));
    let mut settings = PmtuSettings {
        secondary: Some(SecondarySettings {
            target,
            scope: crate::pmtu::SecondaryScope::TunnelHost,
            responder: None,
        }),
        ..PmtuSettings::default()
    };
    let mut known = truthful_tun();
    known.ipv4_broadcasts = vec![Ipv4Addr::new(10, 9, 0, 255)];
    assert_eq!(
        echo_source(&settings, &known, target),
        Some(IpAddr::V4(Ipv4Addr::new(10, 9, 0, 1)))
    );
    let unknown = TunFacts {
        known: false,
        ..known.clone()
    };
    assert_eq!(echo_source(&settings, &unknown, target), None);
    settings.local_ipv4 = Some(Ipv4Addr::new(10, 9, 0, 7));
    assert_eq!(
        echo_source(&settings, &known, target),
        Some(IpAddr::V4(Ipv4Addr::new(10, 9, 0, 7)))
    );
    assert_eq!(echo_source(&settings, &unknown, target), None, "override");
    assert_eq!(echo_source(&settings, &TunFacts::default(), target), None);
    let broadcast = IpAddr::V4(Ipv4Addr::new(10, 9, 0, 255));
    assert_eq!(echo_source(&settings, &known, broadcast), None);
    let local = IpAddr::V4(Ipv4Addr::new(10, 9, 0, 1));
    assert_eq!(echo_source(&settings, &known, local), None);
}

// ================================================================ follow-up R2: waits follow blocked work

/// A writable wait lasts exactly as long as blocked work on its socket.
/// The owner entry that ends the last blocked output on the pinned socket
/// -- local expiry at T (not T-1), a successful retry, a revoked permission,
/// a retired session, a profile or path change, a move to another socket --
/// reports `unwait` for it, once; while another class is still blocked
/// there, it does not.
#[test]
fn pmtu_waits_follow_blocked_work() {
    let blocked_data = |policy: Policy| {
        let net = Net::new(Some(policy), Some(policy));
        let t = net.establish(&ipv4(200, true));
        fail_sends(&net, Site::PmtuShared, vec![Step::Fail(libc::EAGAIN)]);
        let f = net.write(true, &ipv4(300, true), t);
        let socket = f.arm_writable.expect("a blocked output arms a wait");
        assert!(net.owner(true, |o| o.blocked_on(socket.sem())));
        (net, t, socket)
    };
    // Local expiry: T-1 keeps the wait, T and T+1 end it, exactly once.
    for (dt, ends) in [(15_999u64, false), (16_000, true), (16_001, true)] {
        let (net, t, socket) = blocked_data(Policy::Preferred);
        let f = net.service(true, t + dt);
        assert_eq!(
            f.unwait,
            ends.then_some(socket),
            "T{:+}",
            dt as i64 - 16_000
        );
        assert_eq!(net.owner(true, |o| o.blocked_on(socket.sem())), !ends);
        if ends {
            assert_eq!(net.service(true, t + dt + 1).unwait, None, "once");
        }
    }
    // A successful retry on the writable event ends it.
    {
        let (net, t, socket) = blocked_data(Policy::Preferred);
        assert_eq!(net.writable(true, t + 1).unwait, Some(socket));
    }
    // A revoked directional permission (required mode, Activate) ends it.
    {
        let (net, t, socket) = blocked_data(Policy::Required);
        net.owner(true, |o| o.activate(MonotonicMillis(t + 1)));
        assert_eq!(net.service(true, t + 2).unwait, Some(socket));
    }
    // A profile change ends it.
    {
        let (net, t, socket) = blocked_data(Policy::Preferred);
        net.owner(true, |o| {
            let s = o.settings();
            o.profile_changed(s, &AmneziaConfig::default(), MonotonicMillis(t + 1), true)
                .unwrap();
        });
        assert_eq!(net.service(true, t + 2).unwait, Some(socket));
    }
    // A path change (fwmark) ends it.
    {
        let (net, t, socket) = blocked_data(Policy::Preferred);
        net.fwmark.set(Some(9));
        assert_eq!(net.service(true, t + 1).unwait, Some(socket));
    }
    // A move to the connected socket (the shared one is no longer pinned).
    {
        let (net, t, socket) = blocked_data(Policy::Preferred);
        connect(&net, true);
        assert_eq!(net.service(true, t + 1).unwait, Some(socket));
    }
    // A retired session ends it.
    #[cfg(feature = "mock-instant")]
    {
        let (net, t, socket) = blocked_data(Policy::Preferred);
        mock_instant::thread_local::MockClock::advance(std::time::Duration::from_secs(181));
        assert_eq!(net.service(true, t + 1).unwait, Some(socket));
    }
    // Several classes blocked on the same socket: the wait outlives each
    // class that ends and is given up with the last one, once.
    let net = Net::new(Some(Policy::Preferred), Some(Policy::Preferred));
    net.write(true, &ipv4(200, true), 0);
    let mut t = 0;
    while t <= 3_000 && !net.a.peer.lock().tunnel.pmtu_has_usable_session() {
        net.tick(t);
        t += 250;
    }
    fail_sends_to(&net, net.b.addr, vec![Step::Fail(libc::EAGAIN); 64]);
    let count = |net: &Net| {
        net.owner(true, |o| {
            [Class::Initiated, Class::Response, Class::Ordinary]
                .iter()
                .filter(|&&c| o.output_blocked(c))
                .count()
        })
    };
    while t <= 8_000 && count(&net) < 3 {
        t += 250;
        net.tick(t);
        net.write(true, &ipv4(300, true), t);
    }
    assert_eq!(count(&net), 3);
    let socket = net.owner(true, |o| o.pinned_socket()).unwrap();
    net.diag.plan(Vec::new());
    let mut partial = false;
    let mut ended = None;
    let mut now = t;
    while ended.is_none() && now < t + 40_000 {
        now += 250;
        let f = net.service(true, now);
        let blocked = count(&net);
        match f.unwait {
            Some(s) => {
                assert_eq!(blocked, 0, "given up with work still blocked");
                ended = Some(s);
            }
            None if blocked > 0 && blocked < 3 => partial = true,
            None => {}
        }
    }
    assert!(partial, "the classes ended at different times");
    assert_eq!(ended, Some(socket), "the last blocked output ends the wait");
    assert_eq!(net.service(true, now + 250).unwait, None, "once");
}

/// A composite section change -- keepalive and PMTU settings at once --
/// is one profile transition: the stale blocked output is canceled with
/// `ProfileChanged`, its bytes never reach the wire, and the transition is
/// the only one (the generation moves by one).
#[test]
fn pmtu_composite_transition_cancels_stale_outputs() {
    let net = Net::new(Some(Policy::Preferred), Some(Policy::Preferred));
    let t = net.establish(&ipv4(200, true));
    fail_sends(&net, Site::PmtuShared, vec![Step::Fail(libc::EAGAIN)]);
    net.write(true, &ipv4(300, true), t);
    let held = net.owner(true, |o| o.output_bytes(Class::Ordinary).unwrap().to_vec());
    let generation = net.owner(true, |o| o.profile_generation());
    let mut update = PmtuUpdate::default();
    assert_eq!(update.parse("pmtu_max_outer", "1400"), Some(Ok(())));
    let plan = net.owner(true, |o| {
        prepare(
            &net.process,
            Some(o),
            &update,
            &net.amnezia,
            None,
            true,
            &mut || Ok(()),
        )
    });
    let Ok(Plan::Update(prepared, false)) = plan else {
        panic!("one prepared transition for the composite change");
    };
    net.owner(true, |o| {
        o.commit_profile(*prepared, MonotonicMillis(t + 1))
    });
    assert_eq!(net.owner(true, |o| o.profile_generation()), generation + 1);
    assert!(
        net.owner(true, |o| o.output_ids()[2].is_none()),
        "the stale output is gone"
    );
    assert!(matches!(
        net.owner(true, |o| o.last_cancel().map(|c| c.reason)),
        Some(Cause::ProfileChanged | Cause::Controller(crate::pmtu::Reason::ProfileChanged))
    ));
    let s = net.status(true);
    assert_eq!(s.configured.get(), 1372);
    assert_eq!(s.binding.profile, generation + 1);
    net.writable(true, t + 2);
    assert!(
        !net.take(false).iter().any(|(bytes, _, _)| bytes == &held),
        "canceled bytes reached the wire"
    );
    // An ordinary change alone is one transition too; none is no transition.
    let empty = PmtuUpdate::default();
    let live = net.owner(true, |o| {
        prepare(
            &net.process,
            Some(o),
            &empty,
            &net.amnezia,
            None,
            true,
            &mut || Ok(()),
        )
    });
    assert!(matches!(live, Ok(Plan::Live(..))));
    let none = net.owner(true, |o| {
        prepare(
            &net.process,
            Some(o),
            &empty,
            &net.amnezia,
            None,
            false,
            &mut || Ok(()),
        )
    });
    assert!(matches!(none, Ok(Plan::Keep)));
    // A plan made stale by a commit in between is never applied.
    let mut receive = PmtuUpdate::default();
    assert_eq!(receive.parse("pmtu_receive_max_u", "1300"), Some(Ok(())));
    let Ok(Plan::Update(stale, _)) = net.owner(true, |o| {
        prepare(
            &net.process,
            Some(o),
            &receive,
            &net.amnezia,
            None,
            false,
            &mut || Ok(()),
        )
    }) else {
        panic!("prepared");
    };
    let mut other = PmtuUpdate::default();
    assert_eq!(other.parse("pmtu_bootstrap_u", "1000"), Some(Ok(())));
    let Ok(Plan::Update(first, _)) = net.owner(true, |o| {
        prepare(
            &net.process,
            Some(o),
            &other,
            &net.amnezia,
            None,
            false,
            &mut || Ok(()),
        )
    }) else {
        panic!("prepared");
    };
    net.owner(true, |o| o.commit_profile(*first, MonotonicMillis(t + 3)));
    let generation = net.owner(true, |o| o.profile_generation());
    net.owner(true, |o| o.commit_profile(*stale, MonotonicMillis(t + 4)));
    assert_eq!(
        net.owner(true, |o| o.settings().receive_max_u),
        crate::noise::pmtu_control::MAX_U,
        "not applied"
    );
    assert_eq!(net.owner(true, |o| o.profile_generation()), generation);
    assert_eq!(net.status(true).state, crate::pmtu::State::Disabled);
    let mut text = Vec::new();
    write_status(&mut net.a.peer.lock(), MonotonicMillis(t + 4), &mut text);
    assert!(String::from_utf8(text)
        .unwrap()
        .contains("pmtu_local_refusal=stale_profile_plan"));
}

// ================================================================ independent review F-A: response admission

/// The WG responses this end's owner produced so far.
fn wg_responses(net: &Net, a: bool) -> usize {
    net.owner(a, |o| {
        o.emitted
            .iter()
            .filter(|(k, _)| *k == Kind::WgResponse)
            .count()
    })
}

/// A fresh handshake initiation from one end's tunnel, as its timers would
/// send it. Its timestamp is later than any before it: the handshake reads
/// the mock clock, which only the tests move.
fn initiation_from(net: &Net, a: bool) -> Vec<u8> {
    #[cfg(feature = "mock-instant")]
    mock_instant::thread_local::MockClock::advance(std::time::Duration::from_millis(1));
    let mut buf = vec![0u8; 2048];
    match net
        .end(a)
        .peer
        .lock()
        .tunnel
        .format_handshake_initiation(&mut buf, true)
    {
        TunnResult::WriteToNetwork(p) => p.to_vec(),
        other => panic!("{:?}", other),
    }
}

/// One end's `get=1` PMTU status lines at `now`.
fn status_text(net: &Net, a: bool, now: u64) -> String {
    let mut text = Vec::new();
    write_status(&mut net.end(a).peer.lock(), MonotonicMillis(now), &mut text);
    String::from_utf8(text).unwrap()
}

fn status_value(text: &str, key: &str) -> Option<String> {
    text.lines()
        .find_map(|l| l.strip_prefix(key)?.strip_prefix('='))
        .map(str::to_owned)
}

/// A blocked output whose local deadline is T = 16 s, and a peer
/// initiation delivered at T-1, T and T+1 through the shared ingress: the
/// expiry and its cancellation record share the receive entry at T and
/// T+1. The mandatory response is owned and sent exactly once in every
/// case -- nothing is committed and then dropped -- and the identical
/// initiation again is a replay, so it is never answered twice.
#[test]
fn pmtu_wg_response_pending_cancellation_before_commit() {
    for (at, expires) in [(15_999u64, false), (16_000, true), (16_001, true)] {
        let label = format!("T{:+}", at as i64 - 16_000);
        let net = Net::new(Some(Policy::Preferred), None);
        fail_sends(&net, Site::PmtuShared, vec![Step::Fail(libc::EAGAIN)]);
        net.write(true, &ipv4(200, true), 0);
        assert!(net.owner(true, |o| o.output_blocked(Class::Ordinary)));
        assert!(
            net.take(false).is_empty(),
            "the blocked initiation never left"
        );
        net.write(false, &ipv4(200, true), 0);
        let to_a = net.take(true);
        assert_eq!(to_a.len(), 1, "{}: B's handshake initiation", label);
        let (init, from, connected) = to_a[0].clone();
        assert_eq!(init[0], 1, "message type: handshake initiation");
        let before = net.counters(true);
        let attempts = net.attempts(Site::PmtuShared);
        net.ingress(true, &init, from, connected, at);
        let after = net.counters(true);
        assert_eq!(
            after.expired,
            before.expired + u64::from(expires),
            "{}: {:?}",
            label,
            after
        );
        assert_eq!(after.response_dropped, 0, "{}: dropped after commit", label);
        assert_eq!(after.response_refused, 0, "{}: refused", label);
        assert_eq!(wg_responses(&net, true), 1, "{}: one response", label);
        assert!(net.attempts(Site::PmtuShared) > attempts, "{}: sent", label);
        // The identical initiation again is a replay: still exactly once.
        net.ingress(true, &init, from, connected, at + 1);
        assert_eq!(wg_responses(&net, true), 1, "{}: exactly once", label);
        let to_b = net.take(false);
        let answers: Vec<_> = to_b.iter().filter(|(d, _, _)| d[0] == 2).collect();
        assert_eq!(answers.len(), 1, "{}: B got one response", label);
        // B completes its handshake from it.
        net.ingress(false, &answers[0].0, answers[0].1, false, at + 1);
        assert!(
            net.b.peer.lock().tunnel.pmtu_has_usable_session(),
            "{}: B's handshake completed",
            label
        );
        assert_eq!(net.counters(true).response_dropped, 0, "{}", label);
    }
}

/// A blocked WG response owns the response class; a peer's handshake
/// response that needs a completing keepalive arrives meanwhile. It is
/// refused before its commit -- no session installed, the owned response's
/// identity and bytes untouched, nothing else emitted -- and the identical
/// datagram commits once the class is free, with one keepalive.
#[test]
fn pmtu_wg_response_busy_handshake_completion() {
    let net = Net::new(Some(Policy::Preferred), None);
    // B (legacy) initiates; A's handshake response blocks.
    net.write(false, &ipv4(200, true), 0);
    fail_sends(&net, Site::PmtuShared, vec![Step::Fail(libc::EAGAIN)]);
    assert_eq!(net.deliver(true, 0), 1);
    assert!(net.owner(true, |o| o.output_blocked(Class::Response)));
    let held = net.owner(true, |o| o.output_ids()[1]);
    assert_eq!(held.map(|(_, k)| k), Some(Kind::WgResponse));
    let held_bytes = net.owner(true, |o| o.output_bytes(Class::Response).unwrap().to_vec());
    // A starts its own handshake; B answers it.
    assert!(!net.a.peer.lock().tunnel.pmtu_has_usable_session());
    net.write(true, &ipv4(200, true), 1);
    let init = net
        .take(false)
        .into_iter()
        .find(|(d, _, _)| d[0] == 1)
        .expect("A's handshake initiation");
    net.ingress(false, &init.0, init.1, false, 1);
    let resp = net
        .take(true)
        .into_iter()
        .find(|(d, _, _)| d[0] == 2)
        .expect("B's handshake response");
    let before = net.counters(true);
    let mark = net.owner(true, |o| o.emitted.len());
    net.ingress(true, &resp.0, resp.1, false, 2);
    let after = net.counters(true);
    assert!(
        !net.a.peer.lock().tunnel.pmtu_has_usable_session(),
        "no session installed while its keepalive cannot be owned"
    );
    assert_eq!(after.response_refused, before.response_refused + 1);
    assert_eq!(after.response_dropped, 0);
    assert_eq!(
        net.owner(true, |o| o.emitted[mark..].to_vec()),
        Vec::new(),
        "nothing emitted by the refused entry"
    );
    assert_eq!(net.owner(true, |o| o.output_ids()[1]), held);
    assert_eq!(
        net.owner(true, |o| o.output_bytes(Class::Response).unwrap().to_vec()),
        held_bytes
    );
    assert!(net.owner(true, |o| o.output_blocked(Class::Response)));
    // The class frees when the owned response leaves on writable.
    net.writable(true, 3);
    assert!(!net.owner(true, |o| o.output_blocked(Class::Response)));
    assert!(net.take(false).iter().any(|(d, _, _)| *d == held_bytes));
    // The identical handshake response now commits, with one keepalive.
    net.ingress(true, &resp.0, resp.1, false, 4);
    assert!(net.a.peer.lock().tunnel.pmtu_has_usable_session());
    let emitted = net.owner(true, |o| o.emitted[mark..].to_vec());
    assert_eq!(
        emitted
            .iter()
            .filter(|(k, _)| *k == Kind::WgResponse)
            .count(),
        1,
        "{:?}",
        emitted
    );
    let c = net.counters(true);
    assert_eq!((c.response_dropped, c.response_refused), (0, 1));
    assert!(!net.take(false).is_empty(), "the keepalive reached B");
}

/// A handshake initiation from a new source is answered on the path it
/// moves the endpoint to, so its answer is admitted under that candidate
/// path's limits before anything commits -- at authentication and again at
/// the commit. The candidate's egress link (scripted route facts) is one
/// byte too small for the response while the current path's budget is
/// ample: refused before the commit, the endpoint and path untouched,
/// nothing sent, and the same datagram retried later is accepted once the
/// candidate carries the response exactly; its copy is a replay. A reading
/// from the current source needs no preview (no lookup).
#[test]
fn pmtu_move_answer_admitted_on_candidate_path() {
    use super::pmtu::test_routes;
    for arrival in [true, false] {
        let label = if arrival { "authenticate" } else { "commit" };
        let net = Net::new(Some(Policy::Preferred), None);
        net.arrival.set(arrival);
        let t = net.establish(&ipv4(200, true));
        net.take(true);
        // The current source: answered, no route lookup for it.
        let looked = test_routes::seen().len();
        let init = initiation_from(&net, false);
        let responses = wg_responses(&net, true);
        net.ingress(true, &init, net.b.addr, false, t);
        assert_eq!(wg_responses(&net, true), responses + 1, "{}", label);
        assert_eq!(test_routes::seen().len(), looked, "{}: no preview", label);
        let response = net
            .take(false)
            .into_iter()
            .find(|(d, _, _)| d[0] == 2)
            .expect("the current-source response");
        let size = response.0.len() as u32;
        let roamed = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        roamed.set_nonblocking(true).unwrap();
        let new_from = roamed.local_addr().unwrap();
        let egress = |if_mtu: u32| pmtu_socket::RouteFacts {
            local: IpAddr::V4(Ipv4Addr::LOCALHOST),
            ifindex: 99,
            if_mtu,
        };
        // One byte short on the candidate path; the current one has room.
        test_routes::script(new_from, Some(egress(size + 28 - 1)));
        assert!(net.owner(true, |o| o.host_cap().0) > size);
        let path = net.owner(true, |o| o.path_generation());
        let before = net.counters(true);
        let responses = wg_responses(&net, true);
        let init = initiation_from(&net, false);
        net.ingress(true, &init, new_from, false, t + 1);
        let after = net.counters(true);
        assert_eq!(
            after.response_refused,
            before.response_refused + 1,
            "{}: refused",
            label
        );
        assert_eq!(after.response_dropped, before.response_dropped, "{}", label);
        assert_eq!(
            net.a.peer.lock().endpoint().addr,
            Some(net.b.addr),
            "{}: the endpoint stays",
            label
        );
        assert_eq!(net.owner(true, |o| o.path_generation()), path, "{}", label);
        assert_eq!(wg_responses(&net, true), responses, "{}", label);
        let mut buf = [0u8; 2048];
        assert!(
            roamed.recv_from(&mut buf).is_err(),
            "{}: nothing sent",
            label
        );
        // The candidate carries the response exactly: the same datagram is
        // accepted, once, and answered on the new path.
        test_routes::script(new_from, Some(egress(size + 28)));
        net.ingress(true, &init, new_from, false, t + 2);
        assert_eq!(
            net.a.peer.lock().endpoint().addr,
            Some(new_from),
            "{}: adopted",
            label
        );
        assert!(net.owner(true, |o| o.path_generation()) > path, "{}", label);
        assert_eq!(net.owner(true, |o| o.host_cap().0), size, "{}", label);
        assert_eq!(wg_responses(&net, true), responses + 1, "{}", label);
        let (n, _) = roamed
            .recv_from(&mut buf)
            .expect("the response, on the new path");
        assert_eq!((n as u32, buf[0]), (size, 2), "{}", label);
        net.ingress(true, &init, new_from, false, t + 3);
        assert_eq!(
            wg_responses(&net, true),
            responses + 1,
            "{}: the copy is a replay",
            label
        );
        let c = net.counters(true);
        assert_eq!(
            (c.response_dropped, c.response_refused),
            (before.response_dropped, before.response_refused + 1),
            "{}",
            label
        );
    }
}

/// Mandatory response admission on both ingress paths. Connected: a busy
/// response class refuses an initiation before its commit while data from
/// the peer is still delivered, and the identical initiation is answered
/// once the class is free; an expiry in the same connected entry does not
/// cost the response. Shared: an authenticated new source adopted by the
/// commit, and a path change the entry itself detects, cancel old-path work
/// without costing the response, which leaves once, on the new path; the
/// initiation is authenticated and committed once (its copy is a replay).
#[test]
fn pmtu_wg_response_shared_connected_admission() {
    // Connected, busy response class.
    let net = Net::new(Some(Policy::Preferred), None);
    connect(&net, true);
    let t = net.establish(&ipv4(200, true));
    assert!(net.a.peer.lock().tunnel.pmtu_has_usable_session());
    net.take(true);
    let first = initiation_from(&net, false);
    fail_sends(&net, Site::PmtuConnected, vec![Step::Fail(libc::EAGAIN)]);
    net.ingress(true, &first, net.b.addr, true, t);
    assert!(net.owner(true, |o| o.output_blocked(Class::Response)));
    let responses = wg_responses(&net, true);
    let held = net.owner(true, |o| o.output_bytes(Class::Response).unwrap().to_vec());
    let second = initiation_from(&net, false);
    let refused = net.counters(true).response_refused;
    net.ingress(true, &second, net.b.addr, true, t + 1);
    assert_eq!(net.counters(true).response_refused, refused + 1);
    assert_eq!(wg_responses(&net, true), responses, "only the blocked one");
    assert_eq!(
        net.owner(true, |o| o.output_bytes(Class::Response).unwrap().to_vec()),
        held
    );
    // Data from the peer is delivered with the class busy.
    let delivered = net.a.sink.v4.borrow().len();
    net.write(false, &ipv4(500, true), t + 2);
    for (data, from, connected) in net.take(true) {
        assert!(connected);
        net.ingress(true, &data, from, connected, t + 2);
    }
    assert_eq!(net.a.sink.v4.borrow().len(), delivered + 1);
    net.writable(true, t + 3);
    assert!(!net.owner(true, |o| o.output_blocked(Class::Response)));
    net.ingress(true, &second, net.b.addr, true, t + 4);
    assert_eq!(
        wg_responses(&net, true),
        responses + 1,
        "the identical initiation answered"
    );
    net.ingress(true, &second, net.b.addr, true, t + 5);
    assert_eq!(wg_responses(&net, true), responses + 1, "and only once");
    assert_eq!(net.counters(true).response_dropped, 0);

    drop(net);
    // Connected, an expiry inside the receive entry.
    let net = Net::new(Some(Policy::Preferred), None);
    connect(&net, true);
    let t = net.establish(&ipv4(200, true));
    net.take(true);
    fail_sends(&net, Site::PmtuConnected, vec![Step::Fail(libc::EAGAIN)]);
    net.write(true, &ipv4(300, true), t);
    assert!(net.owner(true, |o| o.output_blocked(Class::Ordinary)));
    let responses = wg_responses(&net, true);
    let init = initiation_from(&net, false);
    let before = net.counters(true);
    net.ingress(true, &init, net.b.addr, true, t + 16_000);
    let after = net.counters(true);
    assert_eq!(after.expired, before.expired + 1, "{:?}", after);
    assert_eq!(wg_responses(&net, true), responses + 1);
    assert_eq!((after.response_dropped, after.response_refused), (0, 0));

    drop(net);
    // Shared, an authenticated new source adopted by the commit.
    let net = Net::new(Some(Policy::Preferred), None);
    let t = net.establish(&ipv4(200, true));
    net.take(true);
    fail_sends(&net, Site::PmtuShared, vec![Step::Fail(libc::EAGAIN)]);
    net.write(true, &ipv4(300, true), t);
    assert!(net.owner(true, |o| o.output_blocked(Class::Ordinary)));
    let blocked = net.owner(true, |o| o.output_ids()[2]).unwrap();
    let roamed = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    roamed.set_nonblocking(true).unwrap();
    let new_from = roamed.local_addr().unwrap();
    let path = net.owner(true, |o| o.path_generation());
    let responses = wg_responses(&net, true);
    let canceled = net.counters(true).canceled;
    let init = initiation_from(&net, false);
    net.ingress(true, &init, new_from, false, t + 1);
    assert_eq!(net.a.peer.lock().endpoint().addr, Some(new_from));
    assert!(net.owner(true, |o| o.path_generation()) > path);
    assert_ne!(net.owner(true, |o| o.output_ids()[2]), Some(blocked));
    assert!(
        net.counters(true).canceled > canceled,
        "old-path work canceled"
    );
    assert_eq!(wg_responses(&net, true), responses + 1);
    let mut buf = [0u8; 2048];
    let (n, _) = roamed
        .recv_from(&mut buf)
        .expect("the response, on the new path");
    assert!(n > 0 && buf[0] == 2);
    net.ingress(true, &init, new_from, false, t + 2);
    assert_eq!(
        wg_responses(&net, true),
        responses + 1,
        "the copy is a replay"
    );
    let c = net.counters(true);
    assert_eq!((c.response_dropped, c.response_refused), (0, 0));

    drop(net);
    // Shared, a path change the receive entry itself detects (fwmark).
    let net = Net::new(Some(Policy::Preferred), None);
    let t = net.establish(&ipv4(200, true));
    net.take(true);
    fail_sends(&net, Site::PmtuShared, vec![Step::Fail(libc::EAGAIN)]);
    net.write(true, &ipv4(300, true), t);
    let blocked = net.owner(true, |o| o.output_ids()[2]).unwrap();
    let responses = wg_responses(&net, true);
    let canceled = net.counters(true).canceled;
    let path = net.owner(true, |o| o.path_generation());
    net.fwmark.set(Some(7));
    let init = initiation_from(&net, false);
    net.ingress(true, &init, net.b.addr, false, t + 1);
    assert!(net.owner(true, |o| o.path_generation()) > path);
    assert_ne!(net.owner(true, |o| o.output_ids()[2]), Some(blocked));
    assert!(
        net.counters(true).canceled > canceled,
        "old-path work canceled"
    );
    assert_eq!(wg_responses(&net, true), responses + 1);
    assert!(net.take(false).iter().any(|(d, _, _)| d[0] == 2));
    let c = net.counters(true);
    assert_eq!((c.response_dropped, c.response_refused), (0, 0));
}

/// The process's output identities are spent: an owner answers with the
/// identity it already reserved, then refuses the next initiation before
/// its commit -- no wrap, no growth, nothing retained -- and that initiation
/// was not consumed: answered by the same tunnel once the peer is legacy.
#[test]
fn pmtu_wg_response_identity_exhaustion_before_commit() {
    let process = Arc::new(ProcessPmtu::with_counters(1, u64::MAX));
    let net = Net::with_process(
        Some(Policy::Preferred),
        None,
        AmneziaConfig::default(),
        false,
        process,
    );
    assert_eq!(
        net.process.peek_output_id(),
        0,
        "the last identity is reserved"
    );
    // The reserved identity answers B's first initiation.
    net.write(false, &ipv4(200, true), 0);
    assert_eq!(net.deliver(true, 0), 1);
    assert_eq!(wg_responses(&net, true), 1);
    assert!(net.take(false).iter().any(|(d, _, _)| d[0] == 2));
    // None is left for the next one: refused before its commit.
    let init = initiation_from(&net, false);
    let before = net.counters(true);
    for at in [1u64, 2, 3] {
        net.ingress(true, &init, net.b.addr, false, at);
    }
    let after = net.counters(true);
    assert_eq!(after.response_refused, before.response_refused + 3);
    assert_eq!(after.response_dropped, 0);
    assert!(after.identity_exhausted > before.identity_exhausted);
    assert_eq!(wg_responses(&net, true), 1);
    assert_eq!(net.process.peek_output_id(), 0, "never wraps");
    assert_eq!(net.owner(true, |o| o.output_ids()), [None, None, None]);
    assert_eq!(net.owner(true, |o| o.retained_bytes()), 0);
    assert!(net.take(false).is_empty(), "nothing reached B");
    // The refused initiation was not consumed: the same tunnel, now
    // legacy, answers the identical bytes (not a replay).
    disable(&mut net.a.peer.lock(), MonotonicMillis(4));
    net.ingress(true, &init, net.b.addr, false, 4);
    assert!(net.take(false).iter().any(|(d, _, _)| d[0] == 2));
}

// ================================================================ F-A.1: reservation order

/// Where one end's identity-draw log stands now.
fn draw_mark(net: &Net, a: bool) -> usize {
    net.owner(a, |o| o.identity_draws().len())
}

/// The identities one end's owner drew from the process since `mark`, each
/// with the cancellation records pending at that draw.
fn draws_since(net: &Net, a: bool, mark: usize) -> Vec<(Option<u64>, usize)> {
    net.owner(a, |o| o.identity_draws()[mark..].to_vec())
}

/// Cancellation priority at the shared admission boundary. A answers one
/// initiation with its reserved identity; its next handshake output blocks
/// and a committed profile change -- the UAPI update's own preparation and
/// commit, with no status, timer, service or finish after it -- cancels it,
/// leaving one record pending and no identity reserved. The next valid
/// initiation's admission consumes that record before it draws the
/// replacement identity: the draw sees no pending record. The response is
/// owned and sent once, the peer completes its handshake, the cancellation
/// diagnostics stay, and the canceled bytes never leave -- not on a later
/// writable event either. With an identity still reserved (the device-wide
/// live change), the reserved identity answers once the entry has consumed
/// the record; nothing is drawn while it is pending.
#[test]
fn coordinator_response_reservation_obeys_cancellation_priority() {
    let net = Net::new(Some(Policy::Preferred), None);
    let first = initiation_from(&net, false);
    net.ingress(true, &first, net.b.addr, false, 0);
    assert_eq!(wg_responses(&net, true), 1);
    assert_eq!(
        net.owner(true, |o| o.response_reservation()),
        (None, 0),
        "the initial reserved identity answered"
    );
    net.take(false);
    fail_sends(&net, Site::PmtuShared, vec![Step::Fail(libc::EAGAIN)]);
    net.write(true, &ipv4(200, true), 1);
    assert!(net.owner(true, |o| o.output_blocked(Class::Ordinary)));
    let (blocked, _) = net.owner(true, |o| o.output_ids()[2]).unwrap();
    let blocked_bytes = net.owner(true, |o| o.output_bytes(Class::Ordinary).unwrap().to_vec());
    let canceled = net.counters(true).canceled;
    net.owner(true, |o| {
        let mut next = o.settings();
        next.max_outer = 1400;
        let prepared = o.prepare_profile(next, &net.amnezia, true, None).unwrap();
        o.commit_profile(prepared, MonotonicMillis(2));
    });
    let record = CancelRecord {
        id: blocked,
        class: Class::Ordinary,
        reason: Cause::ProfileChanged,
    };
    assert_eq!(net.owner(true, |o| o.output_ids()[2]), None);
    assert_eq!(net.counters(true).canceled, canceled + 1);
    assert_eq!(net.owner(true, |o| o.last_cancel()), Some(record));
    assert_eq!(
        net.owner(true, |o| o.response_reservation()),
        (None, 1),
        "a real cancellation pending, no identity reserved"
    );
    let next = net.process.peek_output_id();
    let mark = draw_mark(&net, true);
    let second = initiation_from(&net, false);
    net.ingress(true, &second, net.b.addr, false, 3);
    let draws = draws_since(&net, true, mark);
    assert_eq!(
        draws.first(),
        Some(&(Some(next), 0)),
        "the replacement identity is drawn with no record pending: {:?}",
        draws
    );
    assert!(
        draws.iter().all(|&(_, pending)| pending == 0),
        "{:?}",
        draws
    );
    assert_eq!(net.owner(true, |o| o.response_reservation()).1, 0);
    assert_eq!(wg_responses(&net, true), 2);
    let c = net.counters(true);
    assert_eq!((c.response_dropped, c.response_refused), (0, 0));
    assert_eq!(c.canceled, canceled + 1, "consuming cancels nothing more");
    assert_eq!(net.owner(true, |o| o.last_cancel()), Some(record));
    net.writable(true, 4);
    let to_b = net.take(false);
    assert!(
        to_b.iter().all(|(d, _, _)| *d != blocked_bytes),
        "canceled bytes never sent"
    );
    let answers: Vec<_> = to_b.iter().filter(|(d, _, _)| d[0] == 2).collect();
    assert_eq!(answers.len(), 1, "one response to the second initiation");
    net.ingress(false, &answers[0].0, answers[0].1, false, 4);
    assert!(net.b.peer.lock().tunnel.pmtu_has_usable_session());
    net.ingress(true, &second, net.b.addr, false, 5);
    assert_eq!(wg_responses(&net, true), 2, "the copy is a replay");

    drop(net);
    // An identity reserved before the cancellation (live device-wide change).
    let net = Net::new(Some(Policy::Preferred), None);
    let (spare, pending) = net.owner(true, |o| o.response_reservation());
    let spare = spare.expect("the initial reserved identity");
    assert_eq!(pending, 0);
    fail_sends(&net, Site::PmtuShared, vec![Step::Fail(libc::EAGAIN); 2]);
    net.write(true, &ipv4(200, true), 0);
    assert!(net.owner(true, |o| o.output_blocked(Class::Ordinary)));
    let (blocked, _) = net.owner(true, |o| o.output_ids()[2]).unwrap();
    let blocked_bytes = net.owner(true, |o| o.output_bytes(Class::Ordinary).unwrap().to_vec());
    live_profile(&mut net.a.peer.lock(), &net.amnezia, MonotonicMillis(1));
    assert_eq!(
        net.owner(true, |o| o.response_reservation()),
        (Some(spare), 1)
    );
    assert_eq!(
        net.owner(true, |o| o.last_cancel()),
        Some(CancelRecord {
            id: blocked,
            class: Class::Ordinary,
            reason: Cause::ProfileChanged,
        })
    );
    let mark = draw_mark(&net, true);
    let init = initiation_from(&net, false);
    net.ingress(true, &init, net.b.addr, false, 2);
    assert_eq!(
        net.owner(true, |o| o.output_ids()[1]),
        Some((spare, Kind::WgResponse)),
        "the reserved identity owns the response"
    );
    assert!(net.owner(true, |o| o.output_blocked(Class::Response)));
    let draws = draws_since(&net, true, mark);
    assert!(
        draws.iter().all(|&(_, pending)| pending == 0),
        "{:?}",
        draws
    );
    assert_eq!(net.owner(true, |o| o.response_reservation()), (None, 0));
    let held = net.owner(true, |o| o.output_bytes(Class::Response).unwrap().to_vec());
    net.writable(true, 3);
    let to_b = net.take(false);
    assert!(to_b.iter().all(|(d, _, _)| *d != blocked_bytes));
    let answer = to_b
        .iter()
        .find(|(d, _, _)| *d == held)
        .expect("the identical owned response");
    net.ingress(false, &answer.0, answer.1, false, 3);
    assert!(net.b.peer.lock().tunnel.pmtu_has_usable_session());
    assert_eq!(wg_responses(&net, true), 1);
    let c = net.counters(true);
    assert_eq!((c.response_dropped, c.response_refused), (0, 0));
}

/// Cancellation priority after the connected receive's own entry, under a
/// busy response class and with the process's identities spent.
/// Connected: an expiry inside the receive entry leaves a record pending
/// when the replacement identity is drawn after `enter`; it is consumed
/// first and the response is sent once. Busy: the response class owns a
/// blocked response, so nothing is drawn; the initiation is refused before
/// its commit, the entry's record does not linger, and the identical
/// datagram is answered once the class frees. Spent: the record left by
/// canceling the response that holds the last identity is consumed, the
/// draw finds nothing (no wrap), the initiation is refused before its
/// commit, and it was not consumed.
#[test]
fn pmtu_wg_response_reservation_follows_cancellations() {
    // Connected, a record created inside the receive entry.
    let net = Net::new(Some(Policy::Preferred), None);
    connect(&net, true);
    let t = net.establish(&ipv4(200, true));
    net.take(true);
    let first = initiation_from(&net, false);
    net.ingress(true, &first, net.b.addr, true, t);
    let responses = wg_responses(&net, true);
    assert_eq!(net.owner(true, |o| o.response_reservation()), (None, 0));
    net.take(false);
    fail_sends(&net, Site::PmtuConnected, vec![Step::Fail(libc::EAGAIN)]);
    net.write(true, &ipv4(300, true), t + 1);
    assert!(net.owner(true, |o| o.output_blocked(Class::Ordinary)));
    let (blocked, _) = net.owner(true, |o| o.output_ids()[2]).unwrap();
    let blocked_bytes = net.owner(true, |o| o.output_bytes(Class::Ordinary).unwrap().to_vec());
    let before = net.counters(true);
    let mark = draw_mark(&net, true);
    let init = initiation_from(&net, false);
    net.ingress(true, &init, net.b.addr, true, t + 16_001);
    let after = net.counters(true);
    assert_eq!(after.expired, before.expired + 1, "{:?}", after);
    assert_eq!(
        net.owner(true, |o| o.last_cancel()),
        Some(CancelRecord {
            id: blocked,
            class: Class::Ordinary,
            reason: Cause::LocalExpiry,
        })
    );
    let draws = draws_since(&net, true, mark);
    assert!(!draws.is_empty(), "the replacement identity was drawn");
    assert!(
        draws.iter().all(|&(_, pending)| pending == 0),
        "{:?}",
        draws
    );
    assert_eq!(wg_responses(&net, true), responses + 1);
    assert_eq!((after.response_dropped, after.response_refused), (0, 0));
    net.writable(true, t + 16_002);
    let to_b = net.take(false);
    assert!(to_b.iter().all(|(d, _, _)| *d != blocked_bytes));
    assert_eq!(to_b.iter().filter(|(d, _, _)| d[0] == 2).count(), 1);

    drop(net);
    // Connected, a busy response class and a record from the same entry.
    let net = Net::new(Some(Policy::Preferred), None);
    connect(&net, true);
    let t = net.establish(&ipv4(200, true));
    net.take(true);
    fail_sends(&net, Site::PmtuConnected, vec![Step::Fail(libc::EAGAIN); 2]);
    net.write(true, &ipv4(300, true), t);
    assert!(net.owner(true, |o| o.output_blocked(Class::Ordinary)));
    let blocked_bytes = net.owner(true, |o| o.output_bytes(Class::Ordinary).unwrap().to_vec());
    let first = initiation_from(&net, false);
    net.ingress(true, &first, net.b.addr, true, t + 5_000);
    assert!(net.owner(true, |o| o.output_blocked(Class::Response)));
    let held_id = net.owner(true, |o| o.output_ids()[1]);
    let held = net.owner(true, |o| o.output_bytes(Class::Response).unwrap().to_vec());
    let responses = wg_responses(&net, true);
    assert_eq!(net.owner(true, |o| o.response_reservation()), (None, 0));
    let before = net.counters(true);
    let mark = draw_mark(&net, true);
    let second = initiation_from(&net, false);
    net.ingress(true, &second, net.b.addr, true, t + 16_000);
    let after = net.counters(true);
    assert_eq!(after.expired, before.expired + 1, "{:?}", after);
    assert_eq!(after.response_refused, before.response_refused + 1);
    assert_eq!(after.response_dropped, 0);
    let draws = draws_since(&net, true, mark);
    assert!(
        draws.iter().all(|&(_, pending)| pending == 0),
        "{:?}",
        draws
    );
    assert_eq!(
        net.owner(true, |o| o.response_reservation()),
        (None, 0),
        "nothing reserved while the class is busy, no record left behind"
    );
    assert_eq!(net.owner(true, |o| o.output_ids()[1]), held_id);
    assert_eq!(
        net.owner(true, |o| o.output_bytes(Class::Response).unwrap().to_vec()),
        held
    );
    assert_eq!(wg_responses(&net, true), responses);
    net.writable(true, t + 16_001);
    let to_b = net.take(false);
    assert!(to_b.iter().any(|(d, _, _)| *d == held));
    assert!(to_b.iter().all(|(d, _, _)| *d != blocked_bytes));
    let mark = draw_mark(&net, true);
    net.ingress(true, &second, net.b.addr, true, t + 16_002);
    let draws = draws_since(&net, true, mark);
    assert!(!draws.is_empty(), "the replacement identity was drawn");
    assert!(
        draws.iter().all(|&(_, pending)| pending == 0),
        "{:?}",
        draws
    );
    assert_eq!(
        wg_responses(&net, true),
        responses + 1,
        "the identical initiation answered"
    );
    net.ingress(true, &second, net.b.addr, true, t + 16_003);
    assert_eq!(wg_responses(&net, true), responses + 1, "and only once");
    let c = net.counters(true);
    assert_eq!((c.response_dropped, c.response_refused), (0, 1));

    drop(net);
    // Spent identities: the record of the canceled last-identity response.
    let process = Arc::new(ProcessPmtu::with_counters(1, u64::MAX));
    let net = Net::with_process(
        Some(Policy::Preferred),
        None,
        AmneziaConfig::default(),
        false,
        process,
    );
    assert_eq!(net.process.peek_output_id(), 0);
    let spare = net.owner(true, |o| o.response_reservation()).0.unwrap();
    fail_sends(&net, Site::PmtuShared, vec![Step::Fail(libc::EAGAIN)]);
    let first = initiation_from(&net, false);
    net.ingress(true, &first, net.b.addr, false, 0);
    assert_eq!(
        net.owner(true, |o| o.output_ids()[1]),
        Some((spare, Kind::WgResponse))
    );
    let held = net.owner(true, |o| o.output_bytes(Class::Response).unwrap().to_vec());
    live_profile(&mut net.a.peer.lock(), &net.amnezia, MonotonicMillis(1));
    assert_eq!(net.owner(true, |o| o.response_reservation()), (None, 1));
    assert_eq!(
        net.owner(true, |o| o.last_cancel()),
        Some(CancelRecord {
            id: spare,
            class: Class::Response,
            reason: Cause::ProfileChanged,
        })
    );
    let before = net.counters(true);
    let mark = draw_mark(&net, true);
    let second = initiation_from(&net, false);
    net.ingress(true, &second, net.b.addr, false, 2);
    assert_eq!(
        draws_since(&net, true, mark),
        vec![(None, 0)],
        "the record consumed before the draw, which finds nothing"
    );
    let after = net.counters(true);
    assert_eq!(after.response_refused, before.response_refused + 1);
    assert_eq!(after.identity_exhausted, before.identity_exhausted + 1);
    assert_eq!(after.response_dropped, 0);
    assert_eq!(net.owner(true, |o| o.response_reservation()), (None, 0));
    assert_eq!(net.process.peek_output_id(), 0, "never wraps");
    assert_eq!(net.owner(true, |o| o.output_ids()), [None, None, None]);
    net.writable(true, 3);
    assert!(
        net.take(false).iter().all(|(d, _, _)| *d != held),
        "the canceled response is never sent"
    );
    // The refused initiation was not consumed: the same tunnel, now
    // legacy, answers the identical bytes (not a replay).
    disable(&mut net.a.peer.lock(), MonotonicMillis(4));
    net.ingress(true, &second, net.b.addr, false, 4);
    assert!(net.take(false).iter().any(|(d, _, _)| d[0] == 2));
}

// ================================================================ independent review F-B: latched stop

fn policy_value(policy: Policy) -> &'static str {
    match policy {
        Policy::Required => "endpoint_required",
        Policy::Preferred => "endpoint_preferred",
        Policy::Disabled => "disabled",
    }
}

/// Every PMTU-specific restart attempt a stopped owner must refuse, and the
/// changes it must accept while staying stopped.
fn assert_restart_refused(net: &Net, a: bool) {
    let plan = |update: &PmtuUpdate, ordinary: bool| {
        net.owner(a, |o| {
            prepare(
                &net.process,
                Some(o),
                update,
                &net.amnezia,
                None,
                ordinary,
                &mut || Ok(()),
            )
        })
    };
    let policy = net.owner(a, |o| o.settings().policy);
    let other = match policy {
        Policy::Required => Policy::Preferred,
        _ => Policy::Required,
    };
    for (key, value) in [
        ("pmtu_activate", "true"),
        ("pmtu_max_outer", "1400"),
        ("pmtu_bootstrap_u", "1000"),
        ("pmtu_policy", policy_value(other)),
    ] {
        let mut update = PmtuUpdate::default();
        assert_eq!(update.parse(key, value), Some(Ok(())));
        assert!(
            matches!(plan(&update, false), Err(ConfigRefusal::RestartRequired)),
            "{}={} was not refused",
            key,
            value
        );
    }
    // An ordinary change or an unchanged reload makes no transition.
    assert!(matches!(plan(&PmtuUpdate::default(), true), Ok(Plan::Keep)));
    let mut same = PmtuUpdate::default();
    assert_eq!(
        same.parse("pmtu_policy", policy_value(policy)),
        Some(Ok(()))
    );
    assert!(matches!(plan(&same, true), Ok(Plan::Keep)));
    // Explicit disable is the way out.
    let mut off = PmtuUpdate::default();
    assert_eq!(off.parse("pmtu_policy", "disabled"), Some(Ok(())));
    assert!(matches!(plan(&off, false), Ok(Plan::Disable)));
}

/// A failed live preparation (a test-only `ConfigRefusal::Entropy` that the
/// real device-wide `live_profile` path receives from `prepare_profile`)
/// stops a confirmed owner at an ordinary generation, in both policies. The
/// stop is latched and its status truthful: no capability or readiness
/// claimed, the cause and counters visible. Restart attempts are refused;
/// ordinary, device-wide, activation, path and session events and 20 s of
/// traffic in both directions neither revive E nor make any request (no
/// disabled-codec refusal loop); required blocks both directions, preferred
/// delivers inbound only. Exhaustion stops are separate and never undone,
/// and refused codec sizes on a path change latch the same way.
#[test]
fn pmtu_fail_closed_status_is_coherent() {
    for policy in [Policy::Preferred, Policy::Required] {
        let label = format!("{:?}", policy);
        let net = Net::new(Some(policy), Some(policy));
        let t = net.establish(&ipv4(200, true));
        assert_eq!(net.status(true).capability, CapabilityOutcome::Confirmed);
        let generation = net.owner(true, |o| o.profile_generation());
        net.owner(true, |o| o.inject_prepare_failure(ConfigRefusal::Entropy));
        live_profile(&mut net.a.peer.lock(), &net.amnezia, MonotonicMillis(t + 1));
        assert_eq!(net.owner(true, |o| o.stopped()), Some("profile_refused"));
        assert_eq!(net.owner(true, |o| o.profile_generation()), generation);
        assert_restart_refused(&net, true);
        // Nothing that would have resumed the controller does.
        live_profile(&mut net.a.peer.lock(), &net.amnezia, MonotonicMillis(t + 2));
        net.owner(true, |o| o.activate(MonotonicMillis(t + 3)));
        net.fwmark.set(Some(9));
        net.service(true, t + 4);
        net.fwmark.set(None);
        net.service(true, t + 5);
        assert_eq!(net.owner(true, |o| o.profile_generation()), generation);
        let before = net.counters(true);
        let mark = net.owner(true, |o| o.emitted.len());
        let to_a = net.a.sink.v4.borrow().len();
        let to_b = net.b.sink.v4.borrow().len();
        let mut now = t + 6;
        while now <= t + 20_000 {
            net.write(true, &ipv4(300, true), now);
            net.write(false, &ipv4(300, true), now);
            net.run(now, now + 750, 250);
            now += 1_000;
        }
        let after = net.counters(true);
        assert_eq!(after.encode_refused, before.encode_refused, "{}", label);
        assert_eq!(net.owner(true, |o| o.profile_generation()), generation);
        assert_eq!(
            net.status(true).state,
            crate::pmtu::State::Disabled,
            "{}",
            label
        );
        let emitted = net.owner(true, |o| o.emitted[mark..].to_vec());
        assert!(
            emitted.iter().all(|(k, _)| !matches!(
                k,
                Kind::CapReq | Kind::Probe | Kind::ControlAck | Kind::Data
            )),
            "{}: {:?}",
            label,
            emitted
        );
        assert_eq!(
            net.b.sink.v4.borrow().len(),
            to_b,
            "{}: outbound blocked",
            label
        );
        match policy {
            Policy::Required => {
                assert_eq!(net.a.sink.v4.borrow().len(), to_a, "inbound blocked");
                assert!(after.inbound_gated > before.inbound_gated);
            }
            _ => assert!(net.a.sink.v4.borrow().len() > to_a, "inbound delivered"),
        }
        let text = status_text(&net, true, now);
        let value = |k: &str| status_value(&text, k);
        assert_eq!(value("pmtu_policy").as_deref(), Some(policy_value(policy)));
        assert_eq!(value("pmtu_state").as_deref(), Some("disabled"), "{}", text);
        assert_eq!(
            value("pmtu_capability").as_deref(),
            Some("none"),
            "{}",
            text
        );
        assert_eq!(
            value("pmtu_confirmed_u").as_deref(),
            Some("none"),
            "{}",
            text
        );
        assert_eq!(
            value("pmtu_outbound_ready").as_deref(),
            Some("0"),
            "{}",
            text
        );
        assert_eq!(
            value("pmtu_inbound_ready").as_deref(),
            Some("0"),
            "{}",
            text
        );
        assert_eq!(
            value("pmtu_stopped").as_deref(),
            Some("profile_refused"),
            "{}",
            text
        );
        assert_eq!(
            value("pmtu_local_refusal").as_deref(),
            Some("profile_refused"),
            "{}",
            text
        );
        assert_eq!(
            value("pmtu_errors"),
            Some(format!(
                "encode_refused:{},response_dropped:{},response_refused:{},controller_errors:{}",
                after.encode_refused,
                after.response_dropped,
                after.response_refused,
                after.controller_errors
            )),
            "{}",
            text
        );
        assert!(after.controller_errors >= 1);
    }

    // A spent profile generation stops the owner for good: the generation
    // stays at its maximum, and with the process's owner identities spent
    // too, a fresh opt-in after disable is refused.
    let process = Arc::new(ProcessPmtu::with_counters(u64::MAX, 1));
    let net = Net::with_process(
        Some(Policy::Preferred),
        None,
        AmneziaConfig::default(),
        false,
        Arc::clone(&process),
    );
    net.owner(true, |o| o.set_profile_generation(u64::MAX));
    live_profile(&mut net.a.peer.lock(), &net.amnezia, MonotonicMillis(1));
    assert_eq!(net.owner(true, |o| o.stopped()), Some("profile_refused"));
    assert_restart_refused(&net, true);
    let errors = net.counters(true).controller_errors;
    live_profile(&mut net.a.peer.lock(), &net.amnezia, MonotonicMillis(2));
    assert_eq!(net.owner(true, |o| o.profile_generation()), u64::MAX);
    assert_eq!(
        net.counters(true).controller_errors,
        errors,
        "a stopped owner prepares nothing more"
    );
    let mut enable = PmtuUpdate::default();
    assert_eq!(
        enable.parse("pmtu_policy", "endpoint_preferred"),
        Some(Ok(()))
    );
    let fresh = |process: &Arc<ProcessPmtu>| {
        prepare(
            process,
            None,
            &enable,
            &net.amnezia,
            Some(net.b.addr),
            false,
            &mut || Ok(()),
        )
    };
    assert!(matches!(fresh(&process), Err(ConfigRefusal::Exhausted)));
    assert_eq!(process.peek_owner_id(), 0, "never wraps");
    // A spent output identity source refuses a fresh owner as well.
    let spent = Arc::new(ProcessPmtu::with_counters(1, 0));
    assert!(matches!(fresh(&spent), Err(ConfigRefusal::Exhausted)));

    drop(net);
    // A spent path generation is a terminal stop too.
    let net = Net::new(Some(Policy::Preferred), Some(Policy::Preferred));
    let t = net.establish(&ipv4(200, true));
    net.owner(true, |o| o.set_path_generation(u64::MAX));
    net.fwmark.set(Some(9));
    net.service(true, t + 1);
    assert_eq!(
        net.owner(true, |o| o.stopped()),
        Some("path_generation_exhausted")
    );
    assert_restart_refused(&net, true);
    let before = net.counters(true);
    net.fwmark.set(None);
    net.run(t + 2, t + 10_000, 250);
    assert_eq!(net.owner(true, |o| o.path_generation()), u64::MAX);
    assert_eq!(net.counters(true).encode_refused, before.encode_refused);
    assert_eq!(net.status(true).state, crate::pmtu::State::Disabled);
    let text = status_text(&net, true, t + 10_001);
    assert_eq!(
        status_value(&text, "pmtu_stopped").as_deref(),
        Some("path_generation_exhausted")
    );
    assert_eq!(
        status_value(&text, "pmtu_outbound_ready").as_deref(),
        Some("0")
    );
    drop(net);

    // Codec sizes refused on a path change (a test-only refusal injected
    // into the real reconfiguration): the stop is latched, and the path
    // change event of the same entry does not resume the controller.
    let net = Net::new(Some(Policy::Preferred), Some(Policy::Preferred));
    let t = net.establish(&ipv4(200, true));
    let path = net.owner(true, |o| o.path_generation());
    net.owner(true, |o| o.refuse_next_codec_sizes());
    net.fwmark.set(Some(9));
    net.service(true, t + 1);
    assert!(net.owner(true, |o| o.path_generation()) > path);
    assert_eq!(
        net.owner(true, |o| o.stopped()),
        Some("codec_config_refused")
    );
    assert_eq!(net.status(true).state, crate::pmtu::State::Disabled);
    assert_restart_refused(&net, true);
    let before = net.counters(true);
    net.fwmark.set(None);
    let mut now = t + 2;
    while now <= t + 10_000 {
        net.write(true, &ipv4(300, true), now);
        net.run(now, now + 750, 250);
        now += 1_000;
    }
    assert_eq!(net.counters(true).encode_refused, before.encode_refused);
    assert_eq!(net.status(true).state, crate::pmtu::State::Disabled);
    let text = status_text(&net, true, now);
    assert_eq!(
        status_value(&text, "pmtu_stopped").as_deref(),
        Some("codec_config_refused")
    );
    assert_eq!(
        status_value(&text, "pmtu_capability").as_deref(),
        Some("none")
    );
}

/// Device owners and FFI contexts in one process spend from one accounting
/// authority: the global Device instance shares the global FFI instance,
/// a Device's charge is visible to an FFI owner (never a second
/// allowance), and an FFI owner's retained original is the Device's pool
/// use. The FFI owner's host clock is unrelated to the accounting clock;
/// its shared charges are moved onto the accounting clock.
#[cfg(feature = "ffi-bindings")]
#[test]
fn pmtu_coexistence_shares_one_accounting_authority() {
    use crate::pmtu::owner::Owner;
    use crate::pmtu::shared::Accounting;
    use crate::pmtu::{CallLimits, Family, InnerFacts, OwnerConfig, PathFacts, RxFacts};
    assert!(Arc::ptr_eq(
        &ProcessPmtu::global().accounting,
        Accounting::global()
    ));
    let acct = Arc::new(Accounting::with_manual_clock(5_000));
    let process = ProcessPmtu::with_accounting(Arc::clone(&acct));
    let ka = x25519::StaticSecret::random_from_rng(OsRng);
    let kb = x25519::StaticSecret::random_from_rng(OsRng);
    let pa = x25519::PublicKey::from(&ka);
    let pb = x25519::PublicKey::from(&kb);
    let mut a = Tunn::new(ka, pb, None, None, 1, None, 0, 0, 0, 0, 0, 0, 0, 0).unwrap();
    let mut b = Tunn::new(kb, pa, None, None, 2, None, 0, 0, 0, 0, 0, 0, 0, 0).unwrap();
    let cfg = OwnerConfig {
        policy: Policy::Preferred,
        family: Family::Ipv4,
        base_u: None,
        floor_u: None,
        maximum_u: None,
        fallback_u: None,
        bootstrap_u: None,
        receive_max_u: None,
        host_features: 7,
        profile_id: 1,
    };
    let path = PathFacts {
        path_generation: 1,
        profile_generation: 1,
        hard_u: 1472,
        ip_header_bytes: 20,
        qualification_bits: 31,
        family: Family::Ipv4,
    };
    // A host clock far from the accounting clock.
    let host = |ms: u64| MonotonicMillis(9_000_000 + ms);
    let mut owner = Owner::attach(
        &mut a,
        &acct,
        &cfg,
        &path,
        host(0),
        Box::new(crate::noise::pmtu_control::OsEntropy),
    )
    .unwrap();
    let lim = CallLimits {
        transport_u: 1472,
        control_u: 1472,
        candidate_u: 1472,
    };
    let inner = InnerFacts::default();
    let mut pkt = vec![0u8; 64];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&64u16.to_be_bytes());
    pkt[6] = 0x40;
    pkt[8] = 64;
    pkt[9] = 17;
    pkt[12..16].copy_from_slice(&[10, 9, 0, 1]);
    pkt[16..20].copy_from_slice(&[10, 9, 0, 2]);
    let sum = ipv4_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&sum.to_be_bytes());
    let mut dst = vec![0u8; 2048];
    let sent = |owner: &mut Owner, a: &mut Tunn, o: &crate::pmtu::CallOutcome, at: u64| {
        let e = crate::pmtu::HostEvent::Sent {
            handle: o.handle.unwrap(),
            path_generation: o.path_generation,
            profile_generation: o.profile_generation,
            actual_u: o.output_len,
            accepted_at: host(at),
        };
        assert_eq!(owner.host_event(a, &e, host(at)), Ok(()));
    };
    // The handshake: initiation, B's legacy answer, keepalive.
    let o = owner.write(&mut a, &pkt, &inner, &lim, host(0), &mut dst);
    let init = dst[..o.output_len as usize].to_vec();
    sent(&mut owner, &mut a, &o, 0);
    let mut out = vec![0u8; 2048];
    let resp = match b.decapsulate(None, &init, &mut out) {
        TunnResult::WriteToNetwork(r) => r.to_vec(),
        other => panic!("{:?}", other),
    };
    let rx = RxFacts {
        candidate_path: path,
        source: "192.0.2.2:51821".parse().unwrap(),
        original_u: resp.len() as u32,
        truncated: false,
        retired_socket: false,
    };
    let o = owner.read(&mut a, &resp, &rx, &lim, host(0), &mut dst);
    let keepalive = dst[..o.output_len as usize].to_vec();
    sent(&mut owner, &mut a, &o, 0);
    let _ = b.decapsulate(None, &keepalive, &mut out);
    // The Device side spends the whole initiation budget at accounting
    // time 5000: the FFI owner's CAP_REQ is deferred, not a fresh grant.
    process.exhaust_initiation(MonotonicMillis(5_000));
    let o = owner.poll(&mut a, &lim, host(1), &mut dst);
    assert_ne!(
        o.kind,
        crate::pmtu::OutputKind::Network,
        "the Device's charge is the FFI owner's too: {:?}",
        o
    );
    // One refill on the accounting clock (100 ms) admits it.
    acct.set_manual(5_100);
    let mut granted = None;
    for step in 2..6 {
        let o = owner.poll(&mut a, &lim, host(step), &mut dst);
        if o.kind == crate::pmtu::OutputKind::Network {
            granted = Some(o.output_len);
            break;
        }
    }
    assert_eq!(granted, Some(160), "a CAP_REQ after the shared refill");
    // An FFI retained original is the Device instance's pool use.
    assert_eq!(process.pool_used(), 0);
    assert!(acct.reserve(1234));
    assert_eq!(process.pool_used(), 1234);
    acct.release(1234);
    owner.detach(&mut a);
}

#[cfg(feature = "ffi-bindings")]
fn ipv4_checksum(b: &[u8]) -> u16 {
    let mut s = 0u32;
    for c in b.chunks(2) {
        s += u32::from(u16::from_be_bytes([c[0], c[1]]));
    }
    while s >> 16 != 0 {
        s = (s & 0xffff) + (s >> 16);
    }
    !(s as u16)
}

// ---------------------------------------------------------------- PR126 R5

/// Two AWG-padded Preferred ends; A searched up to at least U1400 while
/// application-active. Returns the net, the time and A's evidence expiry.
fn padded_searched(padding: u32) -> (Net, u64, u64) {
    let amnezia = AmneziaConfig::default().with_content_padding_addition(padding, padding, 1420);
    searched(amnezia)
}

/// Two Preferred ends with `amnezia`; A searched up to at least U1400 while
/// application-active. Returns the net, the time and A's evidence expiry.
fn searched(amnezia: AmneziaConfig) -> (Net, u64, u64) {
    let net = Net::with(
        Some(Policy::Preferred),
        Some(Policy::Preferred),
        amnezia,
        false,
    );
    let mut t = net.establish(&ipv4(200, true));
    while net.status(true).operational.map_or(0, |u| u.get()) < 1400 && t < 200_000 {
        if t % 2_000 == 0 {
            net.write(true, &ipv4(200, true), t);
        }
        net.tick(t);
        t += 250;
    }
    let s = net.status(true);
    assert!(s.operational.map_or(0, |u| u.get()) >= 1400, "{:?}", s);
    let expiry = s.evidence_expiry.expect("an evidence lease").0;
    (net, t, expiry)
}

/// PR126 R5: every held output is rechecked against the byte cap of its
/// kind before writable resends its retained bytes.
///
/// Over the cap: A's padded passive keepalive -- a transport output with no
/// data permission, which the old retry never rechecked -- is serialized
/// under A's searched cap (above U1200), held on WouldBlock, and kept on
/// the same path and session while A's evidence lease ends and its cap
/// falls below the retained length (within the output's own deadline).
/// Writable sends none of those bytes. A WG answer cannot be held above
/// that cap on the Device: the completing keepalive is serialized after
/// its own handshake's session change has already lowered the cap (the
/// report records this), so the WG answer is the fitting case here: held
/// on WouldBlock and then sent once, with its original bytes.
#[test]
fn pr126_r5_writable_rechecks_held_outputs_against_the_current_cap() {
    // Over the cap: the held padded keepalive across the lease's end (the
    // tunnel's keepalive timer runs on the mock clock).
    #[cfg(feature = "mock-instant")]
    pr126_r5_over_the_cap();
    pr126_r5_fitting_answer();
}

#[cfg(feature = "mock-instant")]
fn pr126_r5_over_the_cap() {
    let (net, t, _) = padded_searched(1300);
    let s = net.status(true);
    // A's cap falls when its activity window ends (no confirmation is
    // renewed while every send to B would block).
    let end = s
        .idle_deadline
        .or(s.evidence_expiry)
        .expect("a deadline that ends the lease")
        .0;
    let at = end.saturating_sub(4_000).max(t + 250);
    net.service(true, at);
    fail_sends_to(&net, net.b.addr, vec![Step::Fail(libc::EAGAIN); 4096]);
    // A persistent keepalive (the tunnel's timers run on the mock clock),
    // serialized under A's searched cap and held on WouldBlock.
    net.a.peer.lock().tunnel.set_persistent_keepalive(Some(1));
    mock_instant::thread_local::MockClock::advance(std::time::Duration::from_secs(2));
    let mark = net.owner(true, |o| o.emitted.len());
    let mut now = at;
    let mut held = None;
    while now < at + 3_000 {
        now += 250;
        net.service(true, now);
        let timer = net.owner(true, |o| {
            o.emitted[mark..].iter().any(|(k, _)| *k == Kind::Timer)
                && o.output_blocked(Class::Ordinary)
        });
        if timer {
            held = Some(net.owner(true, |o| o.output_bytes(Class::Ordinary).unwrap().to_vec()));
            break;
        }
    }
    let held = held.expect("A's padded keepalive, held");
    net.a.peer.lock().tunnel.set_persistent_keepalive(None);
    let cap_then = net.owner(true, |o| o.ordinary_cap_now());
    assert!(
        held.len() > 1200 && held.len() <= cap_then as usize,
        "{} / {}",
        held.len(),
        cap_then
    );
    let path = net.owner(true, |o| o.path_generation());
    let session = net.a.peer.lock().tunnel.pmtu_current_session();
    let served = now;
    while net.owner(true, |o| o.ordinary_cap_now()) as usize >= held.len() && now < served + 12_000
    {
        now += 250;
        net.service(true, now);
    }
    let cap = net.owner(true, |o| o.ordinary_cap_now());
    assert!(
        (cap as usize) < held.len(),
        "the cap fell: {} < {}",
        cap,
        held.len()
    );
    // The recheck may already have dropped it at this entry (a cap that no
    // longer holds it); either way, its bytes must never go.
    if !net.owner(true, |o| o.output_blocked(Class::Ordinary)) {
        let c = net.owner(true, |o| o.last_cancel()).expect("canceled");
        assert_eq!((c.class, c.reason), (Class::Ordinary, Cause::CapReduced));
    }
    assert_eq!(net.owner(true, |o| o.path_generation()), path, "same path");
    let same = net.a.peer.lock().tunnel.pmtu_current_session();
    assert_eq!(same, session, "same session");
    net.diag.plan(vec![]);
    net.take(false);
    net.writable(true, now);
    let to_b = net.take(false);
    assert!(
        to_b.iter()
            .all(|(d, _, _)| *d != held && d.len() <= cap as usize),
        "none of the held bytes, nothing above cap {}: {:?}",
        cap,
        to_b.iter().map(|(d, _, _)| d.len()).collect::<Vec<_>>()
    );
    assert!(
        !net.owner(true, |o| o.output_blocked(Class::Ordinary)),
        "canceled"
    );
}

/// The fitting WG answer: A's padded completing keepalive, held and then
/// sent once, unchanged.
fn pr126_r5_fitting_answer() {
    let (net, t, _) = padded_searched(1000);
    let at = t + 250;
    let init = initiation_from(&net, true);
    net.ingress(false, &init, net.a.addr, false, at);
    let resp = net
        .take(true)
        .into_iter()
        .find(|(d, _, _)| d[0] == 2)
        .expect("B's handshake response");
    fail_sends_to(&net, net.b.addr, vec![Step::Fail(libc::EAGAIN); 4096]);
    net.ingress(true, &resp.0, resp.1, false, at);
    assert!(
        net.owner(true, |o| o.output_blocked(Class::Response)),
        "held"
    );
    let answer = net.owner(true, |o| o.output_bytes(Class::Response).unwrap().to_vec());
    assert!(answer.len() >= 1032, "padded: {}", answer.len());
    assert!(net.owner(true, |o| o.ordinary_cap_now()) as usize >= answer.len());
    net.service(true, at + 2_000);
    net.diag.plan(vec![]);
    net.take(false);
    net.writable(true, at + 2_000);
    let sent = net
        .take(false)
        .into_iter()
        .filter(|(d, _, _)| *d == answer)
        .count();
    assert_eq!(sent, 1, "a fitting held answer goes once, with its bytes");
}

// ---------------------------------------------------------------- PR126 R6

/// Route facts toward a move's new source with link MTU `if_mtu`.
fn egress(if_mtu: u32) -> pmtu_socket::RouteFacts {
    pmtu_socket::RouteFacts {
        local: IpAddr::V4(Ipv4Addr::LOCALHOST),
        ifindex: 90 + (if_mtu % 7),
        if_mtu,
    }
}

/// PR126 R6: a move's route is observed by the authentication preflight
/// and again by the final pre-commit admission; adoption then uses exactly
/// that final observation (its route, socket and ceiling), with no further
/// lookup. Scripted observations distinguish the three: a final admission
/// whose ceiling is too small refuses before the commit (the preflight's
/// larger one does not decide); a final admission that fits exactly is the
/// adopted route even though a later lookup would have found a lower one;
/// an unavailable final lookup is adopted as unknown (the family floor),
/// not replaced by a later observation. The response goes to the new
/// source once, under the adopted facts.
#[test]
fn pr126_r6_device_adopts_the_route_admitted_on() {
    use super::pmtu::test_routes;
    // The answer size, on the current source (no lookup).
    let net = Net::new(Some(Policy::Preferred), None);
    let t = net.establish(&ipv4(200, true));
    net.take(true);
    net.ingress(true, &initiation_from(&net, false), net.b.addr, false, t);
    let size = net
        .take(false)
        .into_iter()
        .find(|(d, _, _)| d[0] == 2)
        .expect("the response")
        .0
        .len() as u32;
    drop(net);
    for (label, final_facts, post, want_cap) in [
        (
            "final admission too small",
            Some(egress(size + 27)),
            Some(egress(1500)),
            None,
        ),
        (
            "final admission fits exactly, a later lookup lower",
            Some(egress(size + 28)),
            Some(egress(size + 18)),
            Some(size),
        ),
        (
            "final lookup unavailable",
            None,
            Some(egress(1500)),
            Some(548),
        ),
        (
            "final admission 1500, a later lookup unavailable",
            Some(egress(1500)),
            None,
            Some(1472),
        ),
    ] {
        let net = Net::new(Some(Policy::Preferred), None);
        let t = net.establish(&ipv4(200, true));
        net.take(true);
        let roamed = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        roamed.set_nonblocking(true).unwrap();
        let new_from = roamed.local_addr().unwrap();
        // preflight (authenticate), final admission (commit), and what an
        // unintended post-commit lookup would see.
        test_routes::script_sequence(new_from, vec![Some(egress(1500)), final_facts, post]);
        let looked = test_routes::seen().len();
        let before = net.counters(true);
        let responses = wg_responses(&net, true);
        net.ingress(true, &initiation_from(&net, false), new_from, false, t + 1);
        let lookups = test_routes::seen()[looked..]
            .iter()
            .filter(|(to, _, _)| *to == new_from)
            .count();
        assert_eq!(lookups, 2, "{}: preflight and final admission only", label);
        let mut buf = [0u8; 2048];
        match want_cap {
            None => {
                assert_eq!(
                    net.counters(true).response_refused,
                    before.response_refused + 1,
                    "{}: refused before the commit",
                    label
                );
                assert_eq!(
                    net.a.peer.lock().endpoint().addr,
                    Some(net.b.addr),
                    "{}",
                    label
                );
                assert!(
                    roamed.recv_from(&mut buf).is_err(),
                    "{}: nothing sent",
                    label
                );
            }
            Some(cap) => {
                assert_eq!(
                    net.a.peer.lock().endpoint().addr,
                    Some(new_from),
                    "{}",
                    label
                );
                let (host, route) = net.owner(true, |o| o.host_cap());
                assert_eq!(
                    route, final_facts,
                    "{}: the admitted route is adopted",
                    label
                );
                assert_eq!(host, cap, "{}: its ceiling", label);
                assert_eq!(wg_responses(&net, true), responses + 1, "{}", label);
                let (n, _) = roamed.recv_from(&mut buf).expect("the response");
                assert_eq!((n as u32, buf[0]), (size, 2), "{}", label);
                assert_eq!(net.counters(true).response_dropped, 0, "{}", label);
            }
        }
    }
}

/// PR126 R3 on the Device: a roaming CAP_REQ moves B to a new source whose
/// route gives different effective codec sizes (a 1300 link against the
/// loopback). The adopted sizes bind before the CAP_REQ is dispatched, so
/// this first request makes the inbound negotiation and its CAP_ACK goes to
/// the new source. Control: a new source with the same sizes.
#[test]
fn pr126_r3_device_roaming_cap_req_answered_under_adopted_sizes() {
    use super::pmtu::test_routes;
    // Each case its own source: scripted routes persist on the thread.
    for (label, if_mtu, roamed) in [
        ("smaller ceiling", Some(1300u32), "127.0.0.3:40405"),
        ("same sizes", None, "127.0.0.4:40406"),
    ] {
        let net = Net::new(Some(Policy::Preferred), Some(Policy::Preferred));
        net.write(true, &ipv4(200, true), 0);
        let roamed: SocketAddr = roamed.parse().unwrap();
        if let Some(mtu) = if_mtu {
            test_routes::script(roamed, Some(egress(mtu)));
        }
        let mut seen = None;
        let mut t = 0;
        while t <= 1_000 && seen.is_none() {
            step_with(&net, t, &mut |to_a, data, _| {
                if !to_a && data.len() == CAP_REQ_U && seen.is_none() {
                    let path = net.owner(false, |o| o.path_generation());
                    let local = net.owner(false, |o| o.codec().sizes().local_max_u);
                    net.ingress(false, data, roamed, false, t);
                    let moved = net.owner(false, |o| o.path_generation()) > path;
                    let after = net.owner(false, |o| o.codec().sizes().local_max_u);
                    let inbound = net.owner(false, |o| o.codec().has_inbound_negotiation());
                    let answered = !attempts_to(&net, roamed).is_empty()
                        || net.owner(false, |o| {
                            o.codec().response_pending() || o.output_ids()[1].is_some()
                        });
                    seen = Some((moved, (local, after), inbound, answered));
                    return false;
                }
                true
            });
            t += 250;
        }
        let (moved, (local, after), inbound, answered) = seen.expect("B's roaming CAP_REQ");
        assert!(moved, "{}: adopted", label);
        assert_eq!(
            local != after,
            if_mtu.is_some(),
            "{}: sizes {} -> {}",
            label,
            local,
            after
        );
        assert!(inbound, "{}: this first CAP_REQ negotiates", label);
        assert!(
            answered,
            "{}: its CAP_ACK is owned for the new source",
            label
        );
    }
}

/// PR126 R5 follow-up: A's held WG handshake *response* itself, with AWG
/// 3.1 RandomTrailers on. A responder keeps its current session, so the
/// response -- serialized, under A's searched cap, with a trailer set by
/// the existing deterministic draw seam (`amnezia::OPTIONAL_DRAW_WORD`) --
/// can be held on WouldBlock across the end of A's activity lease, same
/// path and same session, while A's cap falls below it. Over the cap: a
/// 1300-byte response; writable sends none of its bytes (it is canceled for
/// the reduced cap). Fitting: a 1000-byte response, sent once, unchanged.
#[test]
fn pr126_r5_held_handshake_response_with_random_trailers() {
    use crate::noise::amnezia::OPTIONAL_DRAW_WORD;
    for (label, len, fits) in [("over the cap", 1300usize, false), ("fitting", 1000, true)] {
        let (net, t, _) = searched(AmneziaConfig::default().with_random_trailers(true));
        // The trailer is drawn within the tunnel's UDP window, the largest
        // datagram seen on this endpoint: large application data both ways
        // (U 1382, within the searched cap) opens it above the response.
        let t = t + 250;
        net.write(true, &ipv4(1350, true), t);
        net.write(false, &ipv4(1350, true), t);
        net.tick(t);
        let s = net.status(true);
        let end = s
            .idle_deadline
            .or(s.evidence_expiry)
            .expect("a deadline that ends the lease")
            .0;
        let at = end.saturating_sub(4_000).max(t + 250);
        net.service(true, at);
        let init = initiation_from(&net, false);
        fail_sends_to(&net, net.b.addr, vec![Step::Fail(libc::EAGAIN); 4096]);
        let session = net.a.peer.lock().tunnel.pmtu_current_session();
        // The response's trailer: the next optional draw, set to exactly
        // `len - 92` (a draw word below the range is the drawn value).
        OPTIONAL_DRAW_WORD.with(|c| c.set(Some((len - 92) as u64)));
        net.ingress(true, &init, net.b.addr, false, at);
        let armed = OPTIONAL_DRAW_WORD.with(|c| c.take());
        assert!(armed.is_none(), "{}: the trailer draw used the word", label);
        assert!(
            net.owner(true, |o| o.output_blocked(Class::Response)),
            "{}: held",
            label
        );
        let ids = net.owner(true, |o| o.output_ids());
        assert_eq!(ids[1].map(|(_, k)| k), Some(Kind::WgResponse), "{}", label);
        let held = net.owner(true, |o| o.output_bytes(Class::Response).unwrap().to_vec());
        assert_eq!(held.len(), len, "{}: the trailer-extended response", label);
        assert_eq!(held[0], 2, "{}: a handshake response", label);
        let cap_then = net.owner(true, |o| o.ordinary_cap_now());
        assert!(
            held.len() <= cap_then as usize,
            "{}: it fit when serialized",
            label
        );
        let path = net.owner(true, |o| o.path_generation());
        let mut now = at;
        while net.owner(true, |o| o.ordinary_cap_now()) >= cap_then && now < at + 12_000 {
            now += 250;
            net.service(true, now);
        }
        let cap = net.owner(true, |o| o.ordinary_cap_now());
        assert!(
            cap < cap_then,
            "{}: the cap fell ({} -> {})",
            label,
            cap_then,
            cap
        );
        assert_eq!(
            (cap as usize) >= held.len(),
            fits,
            "{}: {} vs {}",
            label,
            cap,
            held.len()
        );
        assert!(
            now < at + 16_000,
            "{}: within the response's own deadline",
            label
        );
        assert_eq!(
            net.owner(true, |o| o.path_generation()),
            path,
            "{}: same path",
            label
        );
        let same = net.a.peer.lock().tunnel.pmtu_current_session();
        assert_eq!(same, session, "{}: same session", label);
        if !fits && !net.owner(true, |o| o.output_blocked(Class::Response)) {
            let c = net.owner(true, |o| o.last_cancel()).expect("canceled");
            assert_eq!(
                (c.class, c.reason),
                (Class::Response, Cause::CapReduced),
                "{}",
                label
            );
        }
        net.diag.plan(vec![]);
        net.take(false);
        net.writable(true, now);
        let to_b = net.take(false);
        let sent = to_b.iter().filter(|(d, _, _)| *d == held).count();
        if fits {
            assert_eq!(sent, 1, "{}: sent once, unchanged", label);
        } else {
            assert_eq!(sent, 0, "{}: none of the held bytes", label);
            assert!(
                to_b.iter().all(|(d, _, _)| d.len() <= cap as usize),
                "{}: nothing above cap {}",
                label,
                cap
            );
        }
    }
}

// ================================================================ stage 7.L: OS hints
//
// The Linux error-queue adapter and Device wiring (contract §§10-12, plan
// §3). Reports enter through the owner's ordinary report path
// (`hint_records`, which the connected handler's drain calls) as plain
// kernel records: fault-injected where a test needs a record the loopback
// kernel cannot produce (an ICMP size report), the real kernel queue where
// it can (`device_hints_quote_measured_from_udp_payload`). The pure 7.0
// classifier and controller do every grading, row and count; nothing here
// mints a validated hint.

use super::pmtu::errqueue::{self, ErrRecord};
use crate::pmtu::hints::{HintGrade, HintOutcome, HintRejectionReason, IdentityLimit, SentClass};

/// Owner settings with no fallback or local bound (the written traces).
fn hint_settings(policy: Policy) -> PmtuSettings {
    PmtuSettings {
        policy,
        ..PmtuSettings::default()
    }
}

/// The first lease jitter a controller seeded with `n` draws: the
/// controller's own derivation (ChaCha20 over the epoch nonce and
/// "PMTU jitter v001", rejection-sampled onto 0..=3000). A trace that needs
/// zero jitter checks the lease it observes, so a drift here fails loudly.
fn first_jitter(n: [u8; 16]) -> u64 {
    use rand_chacha::ChaCha20Rng;
    use rand_core::{RngCore, SeedableRng};
    let mut seed = [0u8; 32];
    seed[..16].copy_from_slice(&n);
    seed[16..].copy_from_slice(b"PMTU jitter v001");
    let mut rng = ChaCha20Rng::from_seed(seed);
    let range = 3001u64;
    let zone = u64::MAX - u64::MAX % range;
    loop {
        let v = rng.next_u64();
        if v < zone {
            return v % range;
        }
    }
}

fn zero_jitter_nonce() -> [u8; 16] {
    (1u64..)
        .map(|i| {
            let mut n = [0xA5u8; 16];
            n[..8].copy_from_slice(&i.to_le_bytes());
            n
        })
        .find(|&n| first_jitter(n) == 0)
        .expect("a nonce with zero first jitter")
}

impl Net {
    /// Replace one end's owner: `settings`, `pmtu_os_hints`, and an epoch
    /// nonce for its controller (queued for both construction draws).
    fn hint_owner(&self, a: bool, settings: PmtuSettings, hints: bool, nonce: Option<[u8; 16]>) {
        if let Some(n) = nonce {
            test_nonces::push(n);
            test_nonces::push(n);
        }
        let end = self.end(a);
        let to = self.end(!a).addr;
        let mut o = PeerPmtu::new(&self.process, settings, &self.amnezia, Some(to)).unwrap();
        o.set_os_hints(hints);
        end.peer.lock().pmtu = Some(Box::new(o));
    }

    /// Drained records reaching one end's owner through the ordinary report
    /// path, as from its current connected socket (or `socket` if given).
    fn report_on(&self, a: bool, records: Vec<ErrRecord>, socket: Option<u64>, now: u64) {
        let end = self.end(a);
        let now = self.at(now);
        let clock = || MonotonicMillis(self.clock.get());
        let env = self.env(end, &clock);
        let mut p = end.peer.lock();
        let sem = socket.unwrap_or_else(|| p.assigned_connected_semantic().unwrap_or(0));
        hint_records(&mut p, &env, &records, sem, now);
    }

    fn report(&self, a: bool, records: Vec<ErrRecord>, now: u64) {
        self.report_on(a, records, None, now)
    }

    /// The classifier outcomes this end's owner recorded since the last call.
    fn outcomes(&self, a: bool) -> Vec<Option<HintOutcome>> {
        self.owner(a, |o| std::mem::take(&mut o.hint_outcomes))
    }

    /// One end's `get=1` PMTU lines at `now`.
    fn lines(&self, a: bool, now: u64) -> HashMap<String, String> {
        let mut out = Vec::new();
        write_status(&mut self.end(a).peer.lock(), MonotonicMillis(now), &mut out);
        String::from_utf8(out)
            .unwrap()
            .lines()
            .filter_map(|l| l.split_once('='))
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect()
    }

    /// The peer's endpoint as the kernel would name it in `msg_name`.
    fn endpoint_of(&self, a: bool) -> SocketAddr {
        self.end(a).peer.lock().endpoint().addr.unwrap()
    }

    /// Every datagram queued for the other end, by U, without delivering.
    fn sent_by(&self, a: bool) -> Vec<Vec<u8>> {
        self.take(!a).into_iter().map(|(d, _, _)| d).collect()
    }

    fn connected_fd(&self, a: bool) -> i32 {
        use std::os::unix::io::AsRawFd;
        self.end(a)
            .peer
            .lock()
            .endpoint()
            .conn
            .as_ref()
            .unwrap()
            .as_raw_fd()
    }
}

/// Commit a qualified connected socket for one end, with the error option
/// iff `hints`, as the device's upgrade does.
fn connect_hinted(net: &Net, a: bool, hints: bool) {
    let end = net.end(a);
    let mut p = end.peer.lock();
    let sock = p
        .connect_endpoint_hinted(end.addr.port(), None, true, hints)
        .expect("qualified connected socket");
    drop(sock);
    udp_diagnostics::commit_connected_socket(&net.diag, &mut p);
    p.set_connected_qualified(true);
    p.commit_connection_lifetime();
}

fn recverr(net: &Net, a: bool) -> bool {
    let p = net.end(a).peer.lock();
    let ep = p.endpoint();
    let ipv6 = ep.addr.unwrap().is_ipv6();
    pmtu_socket::recverr_enabled(ep.conn.as_ref().unwrap(), ipv6).unwrap()
}

/// A, preferred with no fallback and hints `hints`, on a qualified connected
/// socket (with the option iff `option`), E established with B on loopback.
fn hint_pair(hints: bool, option: bool) -> (Net, u64) {
    let net = Net::new(Some(Policy::Preferred), Some(Policy::Preferred));
    net.hint_owner(true, hint_settings(Policy::Preferred), hints, None);
    connect_hinted(&net, true, option);
    let t = net.establish(&ipv4(200, true));
    let t = drive_complete(&net, t);
    (net, t)
}

/// Run both ends, with A's application traffic every 250 ms step, until A's
/// search completes on the open loopback path (C at the hard maximum).
fn drive_complete(net: &Net, from: u64) -> u64 {
    let mut now = from;
    while net.status(true).state != crate::pmtu::State::Complete {
        assert!(
            now < from + 120_000,
            "no completion: {:?}",
            net.status(true)
        );
        now += 250;
        {
            net.write(true, &ipv4(208, true), now);
        }
        net.tick(now);
    }
    now
}

fn validated(o: &Option<HintOutcome>) -> (u32, HintGrade) {
    match o {
        Some(HintOutcome::Validated(h)) => (h.value().get(), h.grade()),
        other => panic!("not validated: {:?}", other),
    }
}

fn rejected(o: &Option<HintOutcome>) -> HintRejectionReason {
    match o {
        Some(HintOutcome::Rejected(r)) => r.reason,
        other => panic!("not rejected: {:?}", other),
    }
}

/// One ordinary datagram from A carrying an inner packet of `inner` bytes (a
/// multiple of 16, so no padding), fully Sent: its exact bytes, whose
/// length is the U (32 + S4 + inner).
fn ordinary(net: &Net, inner: usize, now: u64) -> Vec<u8> {
    assert_eq!(inner % 16, 0);
    let u = inner + net.a.peer.lock().tunnel.pmtu_transport_overhead() as usize;
    net.take(false);
    net.write(true, &ipv4(inner, true), now);
    let sent = net.sent_by(true);
    sent.into_iter()
        .find(|d| d.len() == u)
        .unwrap_or_else(|| panic!("no datagram of U {}", u))
}

// ---------------------------------------------------------------- lifecycle (§10.2)

#[test]
fn pmtu_hints_option_read_back() {
    // The option reads back on both families' qualified sockets, and leaves
    // every qualification read-back as it was (lab Q-L6).
    for ipv6 in [false, true] {
        if ipv6 && !ipv6_available() {
            continue;
        }
        let domain = if ipv6 {
            socket2::Domain::IPV6
        } else {
            socket2::Domain::IPV4
        };
        let s = socket2::Socket::new(domain, socket2::Type::DGRAM, None).unwrap();
        let before = pmtu_socket::qualify(&s, ipv6).unwrap();
        assert!(before.qualified());
        assert!(!pmtu_socket::recverr_enabled(&s, ipv6).unwrap());
        pmtu_socket::enable_recverr(&s, ipv6).unwrap();
        assert!(pmtu_socket::recverr_enabled(&s, ipv6).unwrap());
        assert_eq!(
            pmtu_socket::readback(&s, ipv6).unwrap(),
            before,
            "ipv6={}",
            ipv6
        );
    }
}

#[test]
fn pmtu_hints_all_off_unchanged() {
    // Hints off: the connected socket gets no option, nothing is recorded or
    // drained, every counter stays zero, and the status says off.
    let net = Net::new(Some(Policy::Preferred), Some(Policy::Preferred));
    let hints = wants_hints(&net.a.peer.lock());
    assert!(!hints);
    let sock = net
        .a
        .peer
        .lock()
        .connect_endpoint_hinted(net.a.addr.port(), None, true, hints)
        .unwrap();
    drop(sock);
    {
        let mut p = net.a.peer.lock();
        udp_diagnostics::commit_connected_socket(&net.diag, &mut p);
        p.set_connected_qualified(true);
        p.commit_connection_lifetime();
    }
    assert!(!recverr(&net, true));
    let t = net.establish(&ipv4(200, true));
    ordinary(&net, 1152, t);
    net.owner(true, |o| {
        assert!(!o.hint_records.is_empty(), "every full Sent was offered");
        assert!(
            o.hint_records.iter().all(|(_, stored)| !stored),
            "nothing recorded"
        );
        assert!(o.hint_outcomes.is_empty(), "nothing drained");
        assert_eq!(o.hint_counters(), Default::default());
        assert_eq!(o.counters().hint_drained, 0);
    });
    let conn = net
        .a
        .peer
        .lock()
        .endpoint()
        .conn
        .as_ref()
        .unwrap()
        .try_clone()
        .unwrap();
    assert!(errqueue::read_errqueue(&conn, false, 16).is_empty());
    let l = net.lines(true, t + 1);
    assert_eq!(l["pmtu_os_hints"], "off");
    assert_eq!(l["pmtu_os_hint_u"], "none");
    assert_eq!(l["pmtu_search_bound_u"], "none");
}

#[test]
fn pmtu_hints_opt_in_pending_until_connected_socket() {
    // An existing peer opting in keeps its socket and path: pending until
    // the next connected-socket creation; with no connected socket at all it
    // is unavailable, a different state.
    let net = Net::new(Some(Policy::Preferred), Some(Policy::Preferred));
    let t = net.establish(&ipv4(200, true));
    net.owner(true, |o| o.set_os_hints(true));
    assert_eq!(
        net.lines(true, t)["pmtu_os_hints"],
        "unavailable_no_connected_socket"
    );
    connect_hinted(&net, true, false);
    net.service(true, t + 1);
    let gen = net.owner(true, |o| o.path_generation());
    let sem = net.a.peer.lock().assigned_connected_semantic();
    assert_eq!(net.lines(true, t + 2)["pmtu_os_hints"], "pending");
    // The setting itself is a plan of its own, not a profile transition.
    let update = PmtuUpdate {
        os_hints: Some(true),
        ..PmtuUpdate::default()
    };
    let plan = {
        let p = net.a.peer.lock();
        prepare(
            &net.process,
            p.pmtu.as_deref(),
            &update,
            &net.amnezia,
            None,
            false,
            &mut || Ok(()),
        )
        .unwrap()
    };
    assert!(matches!(plan, Plan::Hints(ref inner, true) if matches!(**inner, Plan::Keep)));
    net.service(true, t + 3);
    assert_eq!(
        net.owner(true, |o| o.path_generation()),
        gen,
        "no path change"
    );
    assert_eq!(
        net.a.peer.lock().assigned_connected_semantic(),
        sem,
        "same socket"
    );
    assert!(!recverr(&net, true), "never set in place");
    // The next creation (here: after the socket retires) carries it.
    net.a.peer.lock().shutdown_endpoint();
    let hints = wants_hints(&net.a.peer.lock());
    assert!(hints);
    connect_hinted(&net, true, hints);
    assert!(recverr(&net, true));
    assert_eq!(net.lines(true, t + 4)["pmtu_os_hints"], "on");
}

#[test]
fn pmtu_hints_new_peer_socket_has_option() {
    // A peer configured with hints on gets the option at creation of its
    // qualified connected socket, which is otherwise qualified as before.
    let net = Net::new(Some(Policy::Preferred), Some(Policy::Preferred));
    let update = PmtuUpdate {
        policy: Some(Policy::Preferred),
        os_hints: Some(true),
        ..PmtuUpdate::default()
    };
    let plan = prepare(
        &net.process,
        None,
        &update,
        &net.amnezia,
        Some(net.b.addr),
        false,
        &mut || Ok(()),
    )
    .unwrap();
    let Plan::Hints(inner, true) = plan else {
        panic!("a hints plan")
    };
    let Plan::Attach(mut owner, _) = *inner else {
        panic!("a new owner")
    };
    owner.set_os_hints(true);
    net.a.peer.lock().pmtu = Some(owner);
    let hints = wants_hints(&net.a.peer.lock());
    assert!(hints);
    connect_hinted(&net, true, hints);
    assert!(recverr(&net, true));
    let p = net.a.peer.lock();
    let ep = p.endpoint();
    assert!(pmtu_socket::readback(ep.conn.as_ref().unwrap(), false)
        .unwrap()
        .qualified());
}

#[test]
fn pmtu_hints_shared_socket_never_set() {
    // Shared qualified sockets never carry the option, whatever a peer asks;
    // a peer on them has no hints (unavailable) and records nothing.
    let net = Net::new(Some(Policy::Preferred), Some(Policy::Preferred));
    net.hint_owner(true, hint_settings(Policy::Preferred), true, None);
    let t = net.establish(&ipv4(200, true));
    for s in [&net.a.shared, &net.b.shared] {
        assert!(!pmtu_socket::recverr_enabled(&s.sock, false).unwrap());
    }
    let fresh = pmtu_socket::new_shared(false, 0, None).unwrap();
    assert!(!pmtu_socket::recverr_enabled(&fresh, false).unwrap());
    ordinary(&net, 1152, t);
    net.owner(true, |o| {
        assert!(
            o.hint_records.iter().all(|(_, stored)| !stored),
            "{:?}",
            o.hint_records
        )
    });
    assert_eq!(
        net.lines(true, t + 1)["pmtu_os_hints"],
        "unavailable_no_connected_socket"
    );
}

#[test]
fn pmtu_hints_mixed_peers_independent() {
    // A hints on (its socket with the option), B off (without): each peer's
    // socket and accounting is its own.
    let net = Net::new(Some(Policy::Preferred), Some(Policy::Preferred));
    net.hint_owner(true, hint_settings(Policy::Preferred), true, None);
    connect_hinted(&net, true, true);
    connect_hinted(&net, false, false);
    let t = net.establish(&ipv4(200, true));
    assert!(recverr(&net, true));
    assert!(!recverr(&net, false));
    let to_b = net.endpoint_of(true);
    net.report(true, vec![errqueue::ptb_record(to_b, 1128, &[])], t + 10);
    let out = net.outcomes(true);
    assert_eq!(out.len(), 1);
    assert_eq!(
        net.owner(true, |o| o.hint_counters().applied()),
        1,
        "{:?}",
        out
    );
    assert_eq!(net.owner(false, |o| o.hint_counters()), Default::default());
    assert_eq!(net.lines(true, t + 11)["pmtu_os_hints"], "on");
    assert_eq!(net.lines(false, t + 11)["pmtu_os_hints"], "off");
    assert_eq!(net.lines(false, t + 11)["pmtu_os_hint_u"], "none");
}

#[test]
fn pmtu_hints_disable_drains_without_effect() {
    // Off is immediate for effects: later entries are still drained and
    // counted `hints_disabled` with no observation or controller effect; the
    // option stays on the socket and an existing bound keeps its own rules.
    let (net, t) = hint_pair(true, true);
    let to_b = net.endpoint_of(true);
    let s0 = net.status(true);
    assert!(s0.confirmed.expect("confirmed").get() > 1300);
    let d = ordinary(&net, 1264, t);
    let u = d.len() as u32;
    // A matched report below C: S1 with a bound (raw = MTU - 28 = U - 8).
    net.report(
        true,
        vec![errqueue::ptb_record(to_b, u + 20, &d[..64])],
        t + 10,
    );
    let (v, g) = validated(&net.outcomes(true)[0]);
    assert!(matches!(g, HintGrade::Matched(_)), "{:?}", g);
    let bound = net.status(true).search_bound;
    assert!(bound.is_some());
    assert!(net.status(true).os_hint.is_some());
    assert_eq!(v, u - 8);
    net.owner(true, |o| o.set_os_hints(false));
    assert!(net.status(true).os_hint.is_none(), "observation cleared");
    let before = net.status(true);
    net.report(true, vec![errqueue::ptb_record(to_b, 600, &[])], t + 20);
    assert_eq!(
        rejected(&net.outcomes(true)[0]),
        HintRejectionReason::HintsDisabled
    );
    let after = net.status(true);
    assert_eq!(after.search_bound, bound, "bound kept by its own rules");
    assert_eq!(
        (after.operational, after.state, after.os_hint),
        (before.operational, before.state, None)
    );
    assert_eq!(
        net.owner(true, |o| o
            .hint_counters()
            .ignored(HintRejectionReason::HintsDisabled)),
        1
    );
    assert!(
        recverr(&net, true),
        "the option stays until the socket retires"
    );
    assert_eq!(net.lines(true, t + 21)["pmtu_os_hints"], "off");
}

#[test]
fn pmtu_hints_socket_replacement() {
    // Replacing the connected socket is a path change: the old socket's ring
    // entries can no longer match, its reports are stale, and the new socket
    // has the option iff hints are on at its creation.
    let (net, t) = hint_pair(true, true);
    let to_b = net.endpoint_of(true);
    let d = ordinary(&net, 1264, t);
    let gen = net.owner(true, |o| o.path_generation());
    net.a.peer.lock().shutdown_endpoint();
    connect_hinted(&net, true, true);
    net.service(true, t + 10);
    assert!(net.owner(true, |o| o.path_generation()) > gen);
    assert!(recverr(&net, true));
    // A long quote of the old socket's datagram matches nothing stored.
    net.report(
        true,
        vec![errqueue::ptb_record(to_b, 1200, &d[..64])],
        t + 20,
    );
    assert_eq!(
        rejected(&net.outcomes(true)[0]),
        HintRejectionReason::NonmatchingQuote
    );
    // A short report from the retired socket (identity 0) is stale.
    net.report_on(
        true,
        vec![errqueue::ptb_record(to_b, 1200, &[])],
        Some(0),
        t + 21,
    );
    assert_eq!(
        rejected(&net.outcomes(true)[0]),
        HintRejectionReason::StaleSocket
    );
    // Hints off at the next creation: that socket has no option.
    net.owner(true, |o| o.set_os_hints(false));
    net.a.peer.lock().shutdown_endpoint();
    let hints = wants_hints(&net.a.peer.lock());
    connect_hinted(&net, true, hints);
    assert!(!recverr(&net, true));
}

// ---------------------------------------------------------------- acquisition

#[test]
fn device_hints_errqueue_record_to_report() {
    // Every adapted field comes from the record: msg_name, origin, type,
    // code, ee_info and the quote; malformed records make no report.
    let to: SocketAddr = "192.0.2.7:51820".parse().unwrap();
    let quote: Vec<u8> = (0..64u8).collect();
    let rec = errqueue::ptb_record(to, 1300, &quote);
    let r = errqueue::adapt(&rec, 42, MonotonicMillis(7)).unwrap();
    assert_eq!(r.socket, 42);
    assert_eq!(r.destination, to);
    assert!(r.message_too_large);
    assert_eq!(r.origin, crate::pmtu::hints::HintOrigin::Icmp);
    assert_eq!((r.icmp_type, r.icmp_code, r.mtu), (3, 4, Some(1300)));
    assert_eq!(r.received_at, MonotonicMillis(7));
    assert_eq!(r.quote, &quote[..]);
    let v6: SocketAddr = "[2001:db8::7]:51820".parse().unwrap();
    let r6 = errqueue::ptb_record(v6, 1280, &[]);
    let r6 = errqueue::adapt(&r6, 1, MonotonicMillis(0)).unwrap();
    assert_eq!(
        (r6.origin, r6.icmp_type, r6.icmp_code),
        (crate::pmtu::hints::HintOrigin::Icmp6, 2, 0)
    );
    let local = errqueue::local_record(to, 1500);
    let rl = errqueue::adapt(&local, 1, MonotonicMillis(0)).unwrap();
    assert_eq!(rl.origin, crate::pmtu::hints::HintOrigin::Local);
    // Malformed: control truncation, no extended error, the other family's
    // origin, no destination; an absent MTU is a report without one.
    let mut m = rec.clone();
    m.control_truncated = true;
    assert_eq!(
        errqueue::adapt(&m, 1, MonotonicMillis(0)).err(),
        Some(errqueue::Malformed::ControlTruncated)
    );
    let mut m = rec.clone();
    m.error = None;
    assert_eq!(
        errqueue::adapt(&m, 1, MonotonicMillis(0)).err(),
        Some(errqueue::Malformed::NoExtendedError)
    );
    let mut m = rec.clone();
    m.foreign = true;
    assert_eq!(
        errqueue::adapt(&m, 1, MonotonicMillis(0)).err(),
        Some(errqueue::Malformed::WrongFamily)
    );
    let mut m = rec.clone();
    m.ipv6 = true;
    assert_eq!(
        errqueue::adapt(&m, 1, MonotonicMillis(0)).err(),
        Some(errqueue::Malformed::WrongFamily)
    );
    let mut m = rec.clone();
    m.name = None;
    assert_eq!(
        errqueue::adapt(&m, 1, MonotonicMillis(0)).err(),
        Some(errqueue::Malformed::NoDestination)
    );
    let mut m = rec.clone();
    m.error.as_mut().unwrap().origin = 4;
    assert_eq!(
        errqueue::adapt(&m, 1, MonotonicMillis(0)).err(),
        Some(errqueue::Malformed::UnknownOrigin)
    );
    let mut m = rec;
    m.error.as_mut().unwrap().info = 0;
    assert_eq!(
        errqueue::adapt(&m, 1, MonotonicMillis(0)).unwrap().mtu,
        None
    );
}

#[test]
fn device_hints_quote_measured_from_udp_payload() {
    // The real loopback kernel: a datagram to a closed port draws an ICMP
    // error that lands on the error queue of a socket carrying the option.
    // Its data is the UDP payload from the first byte and its name the
    // original destination (Q-L1/Q-L2 on this kernel, unprivileged).
    let s = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None).unwrap();
    assert!(pmtu_socket::qualify(&s, false).unwrap().qualified());
    pmtu_socket::enable_recverr(&s, false).unwrap();
    let closed = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let to = closed.local_addr().unwrap();
    drop(closed);
    s.bind(&SocketAddr::from((Ipv4Addr::LOCALHOST, 0)).into())
        .unwrap();
    s.connect(&to.into()).unwrap();
    let payload: Vec<u8> = (0..300u32).map(|i| (i * 7 + 3) as u8).collect();
    s.send(&payload).unwrap();
    let mut records = Vec::new();
    for _ in 0..50 {
        records = errqueue::read_errqueue(&s, false, 16);
        if !records.is_empty() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert_eq!(records.len(), 1, "{:?}", records);
    let r = &records[0];
    assert_eq!(r.name, Some(to));
    assert_eq!(r.data, payload, "the quote starts at the UDP payload");
    let e = r.error.unwrap();
    assert_eq!((e.origin, e.icmp_type, e.icmp_code), (2, 3, 3));
    let report = errqueue::adapt(r, 9, MonotonicMillis(1)).unwrap();
    assert!(
        !report.message_too_large,
        "a port error is not a size report"
    );
    assert_eq!(report.quote, &payload[..]);
    // The queue is drained, bounded, and nothing is left.
    assert!(errqueue::read_errqueue(&s, false, 16).is_empty());
}

#[test]
fn device_hints_ring_records_send_time_w_and_window() {
    // A full Sent records the actual bytes at the send-time W: with S4 0 a
    // 32-byte quote matches; with a 64-byte S4 only a quote reaching
    // W + 32 = 96 bytes can, and 95 bytes is identity-limited.
    for s4 in [0usize, 64] {
        let net = Net::with(
            Some(Policy::Preferred),
            Some(Policy::Preferred),
            AmneziaConfig::new(0, 0, 0, s4 as u16),
            false,
        );
        net.hint_owner(true, hint_settings(Policy::Preferred), true, None);
        connect_hinted(&net, true, true);
        let t = net.establish(&ipv4(200, true));
        let to_b = net.endpoint_of(true);
        let seen = net.owner(true, |o| o.hint_records.len());
        let d = ordinary(&net, 960, t);
        let u = d.len();
        assert_eq!(u, 992 + s4);
        net.owner(true, |o| {
            assert!(
                o.hint_records[seen..].contains(&(Kind::Data, true)),
                "{:?}",
                o.hint_records
            );
        });
        let mtu = (u as u32) - 100 + 28;
        // W + 31 bytes: the window is not covered (with W = 0 that is also
        // shorter than a window, the `short` identity).
        net.report(
            true,
            vec![errqueue::ptb_record(to_b, mtu, &d[..s4 + 31])],
            t + 10,
        );
        let (_, g) = validated(&net.outcomes(true)[0]);
        let limit = if s4 == 0 {
            IdentityLimit::Short
        } else {
            IdentityLimit::Insufficient
        };
        assert_eq!(g, HintGrade::FlowOnly(limit), "s4={}", s4);
        // W + 32 bytes: covered and equal at the stored W.
        net.report(
            true,
            vec![errqueue::ptb_record(to_b, mtu, &d[..s4 + 32])],
            t + 11,
        );
        let (v, g) = validated(&net.outcomes(true)[0]);
        assert!(
            matches!(g, HintGrade::Matched(m) if m.size.get() == u as u32),
            "s4={} {:?}",
            s4,
            g
        );
        assert_eq!(v, (u as u32) - 100);
    }
}

/// `initiation_from` under a Jc profile: the tunnel sends its junk first,
/// so take outputs until one is framed as the initiation itself.
fn initiation_past_junk(net: &Net, a: bool) -> Vec<u8> {
    use crate::noise::op_report::PacketKind;
    for _ in 0..16 {
        let d = initiation_from(net, a);
        if net.end(a).peer.lock().tunnel.last_output_kind() == PacketKind::HandshakeInitiation {
            return d;
        }
    }
    panic!("no initiation after 16 outputs");
}

#[test]
fn device_hints_ring_skips_handshake_cookie_junk() {
    // Handshake, junk and imitation datagrams carry no correlation window
    // and are never records, however the classifier is later asked about
    // them. A timer output or WG answer is judged by how its producer framed
    // it, not by its producer class: with no padding its transport
    // keepalives (exactly 32 bytes at W = 0) carry a window but stay below
    // the ring's floor + 8, and every other datagram here (initiations,
    // A's genuine handshake response, junk) carries none. The cookie
    // reply's rule is `device_hints_window_only_for_framed_transport`.
    use crate::noise::op_report::PacketKind as P;
    let net = Net::with(
        Some(Policy::Preferred),
        Some(Policy::Preferred),
        AmneziaConfig::new(0, 0, 0, 0).with_pre_handshake_junk(3, 600, 1400, 0),
        false,
    );
    net.hint_owner(true, hint_settings(Policy::Preferred), true, None);
    connect_hinted(&net, true, true);
    net.establish(&ipv4(200, true));
    // A genuine handshake response from A: B initiates.
    let from_b = initiation_past_junk(&net, false);
    net.ingress(true, &from_b, net.b.addr, false, 6_000);
    net.run(6_000, 7_000, 250);
    net.owner(true, |o| {
        // Each datagram is named by how its producer framed it, never by its
        // length: the Device's control budget clamps ordinary junk (Jmin
        // 600) down to whatever it allows at that moment.
        let framed = |p: P| {
            o.hint_offers
                .iter()
                .filter(move |(_, f, _, _)| *f == Some(p))
                .collect::<Vec<_>>()
        };
        let init = framed(P::HandshakeInitiation);
        assert!(
            init.iter()
                .any(|(k, _, w, u)| matches!(k, Kind::Handshake | Kind::Timer) && *u == 148 && !w),
            "an initiation: {:?}",
            o.hint_offers
        );
        assert!(
            framed(P::HandshakeResponse)
                .iter()
                .any(|(k, _, w, u)| *k == Kind::WgResponse && *u == 92 && !w),
            "A's handshake response: {:?}",
            o.hint_offers
        );
        let junk = framed(P::Junk);
        assert!(
            junk.iter()
                .any(|(k, _, _, _)| matches!(k, Kind::Handshake | Kind::Timer)),
            "junk: {:?}",
            o.hint_offers
        );
        assert!(
            framed(P::TransportKeepalive)
                .iter()
                .any(|(k, _, w, u)| *k == Kind::WgResponse && *u == 32 && *w),
            "the completing keepalive is framed as transport: {:?}",
            o.hint_offers
        );
        for ((k, f, window, u), (k2, stored)) in o.hint_offers.iter().zip(&o.hint_records) {
            assert_eq!(k, k2);
            if matches!(k, Kind::Handshake | Kind::Timer | Kind::WgResponse) {
                let transport = matches!(f, Some(P::TransportKeepalive | P::TransportData));
                assert_eq!(*window, transport, "{:?} framed {:?} of U {}", k, f, u);
                assert!(!stored, "{:?} framed {:?} of U {} was recorded", k, f, u);
            }
        }
        assert!(
            o.hint_records.iter().any(|(k, s)| *k == Kind::CapReq && *s),
            "{:?}",
            o.hint_records
        );
    });
    // A long quote of a handshake initiation matches no stored entry.
    let init = initiation_past_junk(&net, true);
    assert_eq!(init.len(), 148);
    let to_b = net.endpoint_of(true);
    net.report(
        true,
        vec![errqueue::ptb_record(to_b, 1000, &init[..64])],
        7_010,
    );
    assert_eq!(
        rejected(&net.outcomes(true)[0]),
        HintRejectionReason::NonmatchingQuote
    );
}

#[test]
fn device_hints_window_only_for_framed_transport() {
    // The rule `emit` applies: E control and data are transport by their
    // producer; a timer output or WG answer only as its producer framed it.
    use crate::noise::op_report::PacketKind as P;
    let produced = [
        None,
        Some(P::None),
        Some(P::HandshakeInitiation),
        Some(P::HandshakeResponse),
        Some(P::CookieReply),
        Some(P::TransportData),
        Some(P::TransportKeepalive),
        Some(P::Junk),
        Some(P::Imitation),
    ];
    for p in produced {
        for k in [
            Kind::CapReq,
            Kind::Probe,
            Kind::ControlAck,
            Kind::Data,
            Kind::Fragment,
            Kind::Drain,
        ] {
            assert!(carries_window(k, p), "{:?} {:?}", k, p);
        }
        assert!(!carries_window(Kind::Handshake, p), "{:?}", p);
        let transport = matches!(p, Some(P::TransportData | P::TransportKeepalive));
        for k in [Kind::Timer, Kind::WgResponse] {
            assert_eq!(carries_window(k, p), transport, "{:?} {:?}", k, p);
        }
    }
}

// ---------------------------------------------------------------- keepalives (§10.3)

/// The IPv4 ring threshold of an ordinary or response record: the family
/// floor (U548) + 8.
const V4_RING_MIN: usize = 548 + 8;

/// Preferred ends with AWG content padding `padding` and S4 `s4`; A with
/// hints on a qualified connected socket carrying the error option,
/// searched to at least U1400 while application-active.
fn hinted_padded(padding: u32, s4: u16) -> (Net, u64) {
    let amnezia =
        AmneziaConfig::new(0, 0, 0, s4).with_content_padding_addition(padding, padding, 1420);
    let net = Net::with(
        Some(Policy::Preferred),
        Some(Policy::Preferred),
        amnezia,
        false,
    );
    net.hint_owner(true, hint_settings(Policy::Preferred), true, None);
    connect_hinted(&net, true, true);
    let mut t = net.establish(&ipv4(200, true));
    while net.status(true).operational.map_or(0, |u| u.get()) < 1400 && t < 200_000 {
        if t % 2_000 == 0 {
            net.write(true, &ipv4(200, true), t);
        }
        net.tick(t);
        t += 250;
    }
    let s = net.status(true);
    assert!(s.operational.map_or(0, |u| u.get()) >= 1400, "{:?}", s);
    assert!(recverr(&net, true));
    (net, t)
}

/// A's next persistent keepalive, serviced from `from` while every send to
/// B blocks: its held bytes and the time (the tunnel's timers run on the
/// mock clock).
#[cfg(feature = "mock-instant")]
fn held_timer_keepalive(net: &Net, from: u64) -> (Vec<u8>, u64) {
    fail_sends_to(net, net.b.addr, vec![Step::Fail(libc::EAGAIN); 4096]);
    net.a.peer.lock().tunnel.set_persistent_keepalive(Some(1));
    mock_instant::thread_local::MockClock::advance(std::time::Duration::from_secs(2));
    let mark = net.owner(true, |o| o.emitted.len());
    let mut now = from;
    while now < from + 3_000 {
        now += 250;
        net.service(true, now);
        let held = net.owner(true, |o| {
            o.emitted[mark..].iter().any(|(k, _)| *k == Kind::Timer)
                && o.output_blocked(Class::Ordinary)
        });
        if held {
            net.a.peer.lock().tunnel.set_persistent_keepalive(None);
            let bytes = net.owner(true, |o| o.output_bytes(Class::Ordinary).unwrap().to_vec());
            return (bytes, now);
        }
    }
    panic!("no held timer keepalive");
}

/// The held `kind` output of `class` is eligible for slots 1-3 (at least
/// floor + 8, within the operational cap) and was not offered to the ring
/// while held (`mark`: the offer count before it was produced). Writable at
/// `now` sends it exactly once with its held bytes; that full Sent alone is
/// offered, with a window, and stored.
fn release_held(net: &Net, class: Class, kind: Kind, held: &[u8], mark: usize, now: u64) {
    let op = net.status(true).operational.expect("operational").get() as usize;
    assert!(
        held.len() >= V4_RING_MIN && held.len() <= op,
        "eligible: U{} within [{}, {}]",
        held.len(),
        V4_RING_MIN,
        op
    );
    net.owner(true, |o| {
        assert!(o.output_blocked(class), "held");
        assert!(
            o.hint_records[mark..].iter().all(|(k, _)| *k != kind),
            "offered before its full Sent: {:?}",
            o.hint_records
        );
    });
    net.diag.plan(vec![]);
    net.take(false);
    net.writable(true, now);
    let sent = net
        .take(false)
        .into_iter()
        .filter(|(d, _, _)| d.as_slice() == held)
        .count();
    assert_eq!(sent, 1, "the held bytes go once, unchanged");
    net.owner(true, |o| {
        let offered: Vec<_> = o.hint_offers[mark..]
            .iter()
            .filter(|(k, _, _, _)| *k == kind)
            .collect();
        assert_eq!(
            offered,
            vec![&(
                kind,
                Some(crate::noise::op_report::PacketKind::TransportKeepalive),
                true,
                held.len()
            )],
            "{:?}",
            o.hint_offers
        );
        let stored: Vec<_> = o.hint_records[mark..]
            .iter()
            .filter(|(k, _)| *k == kind)
            .collect();
        assert_eq!(stored, vec![&(kind, true)], "{:?}", o.hint_records);
    });
}

/// A current, otherwise valid report quoting `held` from the UDP payload
/// start through W + 32 is Matched to its own `class` record (never slot
/// 0), with its U; it confirms nothing.
fn assert_matched(net: &Net, held: &[u8], w: usize, class: SentClass, now: u64) {
    let to_b = net.endpoint_of(true);
    let u = held.len() as u32;
    let before = net.status(true);
    net.report(
        true,
        vec![errqueue::ptb_record(to_b, u - 100 + 28, &held[..w + 32])],
        now,
    );
    let (v, g) = validated(&net.outcomes(true)[0]);
    assert!(
        matches!(g, HintGrade::Matched(m) if m.size.get() == u && m.class == class),
        "W{} {:?}",
        w,
        g
    );
    assert_eq!(v, u - 100);
    // A quote is no delivery: it never confirms a size. (Below C, a Matched
    // hint may lower C, the black-hole row; it never raises or creates one.)
    let after = net.status(true).confirmed;
    assert!(
        after.is_none() || (before.confirmed.is_some() && after <= before.confirmed),
        "{:?} -> {:?}",
        before.confirmed,
        after
    );
}

#[cfg(feature = "mock-instant")]
#[test]
fn device_hints_records_padded_timer_keepalive() {
    // PR #126 R5's padded persistent keepalive on a hints socket: the timer
    // site frames it as transport, so once fully Sent -- after a WouldBlock
    // hold, with its original bytes -- it is an ordinary record at its
    // send-time W (0, and 64 as the nonzero-W control).
    for s4 in [0u16, 64] {
        let (net, t) = hinted_padded(1000, s4);
        let at = t + 250;
        net.service(true, at);
        let mark = net.owner(true, |o| o.hint_records.len());
        let (held, now) = held_timer_keepalive(&net, at);
        assert!(held.len() > 1000, "padded: {}", held.len());
        release_held(&net, Class::Ordinary, Kind::Timer, &held, mark, now);
        assert_matched(&net, &held, s4 as usize, SentClass::Ordinary, now + 10);
    }
}

#[test]
fn device_hints_records_padded_completing_keepalive() {
    // PR #126 R5's fitting WG answer on a hints socket: A's padded
    // handshake-completing keepalive, framed as transport by the receive
    // site, held on WouldBlock and then fully Sent once with its bytes, is a
    // response record at its send-time W (0, and 64).
    for s4 in [0u16, 64] {
        let (net, t) = hinted_padded(1000, s4);
        let at = t + 250;
        let init = initiation_from(&net, true);
        net.ingress(false, &init, net.a.addr, false, at);
        let resp = net
            .take(true)
            .into_iter()
            .find(|(d, _, _)| d[0] == 2)
            .expect("B's handshake response");
        let mark = net.owner(true, |o| o.hint_records.len());
        fail_sends_to(&net, net.b.addr, vec![Step::Fail(libc::EAGAIN); 4096]);
        net.ingress(true, &resp.0, resp.1, false, at);
        let held = net.owner(true, |o| o.output_bytes(Class::Response).unwrap().to_vec());
        assert!(held.len() > 1000, "padded: {}", held.len());
        net.service(true, at + 2_000);
        release_held(
            &net,
            Class::Response,
            Kind::WgResponse,
            &held,
            mark,
            at + 2_000,
        );
        assert_matched(&net, &held, s4 as usize, SentClass::Response, at + 2_010);
    }
}

#[cfg(feature = "mock-instant")]
#[test]
fn device_hints_canceled_keepalive_never_recorded() {
    // An incomplete output is never a record: a padded keepalive held on
    // WouldBlock and canceled by a path change is never offered, and its
    // bytes never go.
    let (net, t) = hinted_padded(1000, 0);
    let at = t + 250;
    net.service(true, at);
    let mark = net.owner(true, |o| o.hint_records.len());
    let (held, now) = held_timer_keepalive(&net, at);
    net.a.peer.lock().shutdown_endpoint();
    connect_hinted(&net, true, true);
    net.service(true, now + 10);
    net.diag.plan(vec![]);
    net.take(false);
    net.writable(true, now + 20);
    assert!(
        net.take(false).iter().all(|(d, _, _)| *d != held),
        "the canceled bytes never go"
    );
    net.owner(true, |o| {
        assert!(!o.output_blocked(Class::Ordinary));
        assert!(
            o.hint_records[mark..]
                .iter()
                .all(|(k, _)| *k != Kind::Timer),
            "{:?}",
            o.hint_records
        );
    });
}

#[test]
fn device_hints_ipv6_unqualified_family_until_q_l3() {
    // An IPv6 PTB is rejected `unqualified_family`: Q-L3 is answered by the
    // lab, but qualifying IPv6 hints is a 7.0 classifier amendment.
    if !ipv6_available() {
        return;
    }
    let net = Net::with(
        Some(Policy::Preferred),
        Some(Policy::Preferred),
        AmneziaConfig::default(),
        true,
    );
    net.hint_owner(true, hint_settings(Policy::Preferred), true, None);
    connect_hinted(&net, true, true);
    let t = net.establish(&ipv6(200));
    assert!(recverr(&net, true));
    let to_b = net.endpoint_of(true);
    let before = net.status(true);
    net.report(true, vec![errqueue::ptb_record(to_b, 1300, &[])], t + 10);
    assert_eq!(
        rejected(&net.outcomes(true)[0]),
        HintRejectionReason::UnqualifiedFamily
    );
    let after = net.status(true);
    assert_eq!(
        (after.operational, after.confirmed, after.os_hint),
        (before.operational, before.confirmed, None)
    );
}

#[test]
fn device_hints_rejected_never_reaches_controller() {
    // Rejected reports change only the classifier's rejection counters: the
    // controller's status is otherwise identical.
    let (net, t) = hint_pair(true, true);
    let to_b = net.endpoint_of(true);
    let before = net.status(true);
    let wrong: SocketAddr = SocketAddr::new(to_b.ip(), to_b.port().wrapping_add(1));
    let mut not_too_big = errqueue::ptb_record(to_b, 1300, &[]);
    not_too_big.error.as_mut().unwrap().errno = libc::ECONNREFUSED as u32;
    let records = vec![
        errqueue::ptb_record(wrong, 1300, &[]),
        errqueue::local_record(to_b, 1300),
        not_too_big,
        errqueue::ptb_record(to_b, 60, &[]),
        errqueue::ptb_record(to_b, 1500 + 28, &[]),
    ];
    net.report(true, records, t);
    let reasons: Vec<_> = net.outcomes(true).iter().map(rejected).collect();
    assert_eq!(
        reasons,
        vec![
            HintRejectionReason::WrongFlow,
            HintRejectionReason::LocalOrigin,
            HintRejectionReason::OtherErrno,
            HintRejectionReason::MtuInvalid,
            HintRejectionReason::NotSmaller,
        ]
    );
    let after = net.status(true);
    assert_eq!(after, before, "no controller effect");
    let h = net.owner(true, |o| o.hint_counters());
    assert_eq!((h.applied(), h.ignored_total()), (0, 5));
}

// ---------------------------------------------------------------- exact-time drivers

/// Bring A's owner from a cold start at `start` to a confirmed capability:
/// the first application packet at `start` (demand, handshake), every
/// exchange at `start` until A has fully Sent its CAP_REQ, B's answers at
/// `start`, and B's CAP ACK delivered to A only at `ack_at` (SRTT =
/// `ack_at - start`).
fn bring_up(net: &Net, start: u64, ack_at: u64) {
    net.write(true, &ipv4(208, true), start);
    for _ in 0..12 {
        net.deliver(false, start);
        net.service(false, start);
        let sent = net.owner(true, |o| {
            o.emitted.iter().any(|(k, _)| *k == Kind::CapReq) && o.output_accepted(Class::Initiated)
        });
        if sent {
            break;
        }
        net.deliver(true, start);
        net.service(true, start);
    }
    net.deliver(false, start);
    net.service(false, start);
    net.deliver(true, ack_at);
    assert_eq!(
        net.status(true).capability,
        CapabilityOutcome::Confirmed,
        "{:?}",
        net.status(true)
    );
}

/// Service A at `at` until it has fully Sent an initiated PROBE of U `u`;
/// the PROBE's bytes, taken off B's queue without delivery.
fn sent_probe(net: &Net, at: u64, u: usize) -> Vec<u8> {
    net.take(false);
    let before = net.owner(true, |o| o.initiations());
    net.service(true, at);
    assert_eq!(
        net.owner(true, |o| o.initiations()),
        before + 1,
        "{:?}",
        net.status(true)
    );
    assert!(net.owner(true, |o| o.output_accepted(Class::Initiated)));
    net.sent_by(true)
        .into_iter()
        .find(|d| d.len() == u)
        .unwrap_or_else(|| panic!("no PROBE of U {}", u))
}

// ---------------------------------------------------------------- D-H6

#[test]
fn pmtu_hints_preempted_send_is_terminal_refused() {
    let (net, t) = hint_pair(true, true);
    let to_b = net.endpoint_of(true);
    // A send fails on a queued remote error (fault-injected send result and
    // queue): one terminal local refusal, the queue drained and classified,
    // the output released once, never resent, never a loss.
    fail_sends(&net, Site::PmtuConnected, vec![Step::Fail(libc::EMSGSIZE)]);
    errqueue::inject(
        net.connected_fd(true),
        vec![errqueue::ptb_record(to_b, 1300, &[])],
    );
    let before = net.counters(true);
    let timeouts = net.status(true).network_timeouts;
    net.write(true, &ipv4(496, true), t + 10);
    let c = net.counters(true);
    assert_eq!(c.send_preempted, before.send_preempted + 1);
    assert_eq!(
        (c.emsgsize, c.refused),
        (before.emsgsize, before.refused),
        "{:?}",
        c
    );
    assert_eq!(net.owner(true, |o| o.output_ids()[2]), None, "released");
    let out = net.outcomes(true);
    assert_eq!(out.len(), 1, "drained and classified");
    assert_eq!(
        validated(&out[0]).1,
        HintGrade::FlowOnly(IdentityLimit::Short)
    );
    assert_eq!(
        net.lines(true, t + 11)["pmtu_local_refusal"],
        "send_preempted_by_async_error"
    );
    let attempts = net.attempts(Site::PmtuConnected);
    net.writable(true, t + 20);
    net.service(true, t + 30);
    assert_eq!(net.attempts(Site::PmtuConnected), attempts, "never resent");
    assert_eq!(net.status(true).network_timeouts, timeouts, "not a loss");
    // Control: a definite WouldBlock keeps its same-bytes writable retry and
    // drains nothing.
    errqueue::inject(
        net.connected_fd(true),
        vec![errqueue::ptb_record(to_b, 1300, &[])],
    );
    fail_sends(&net, Site::PmtuConnected, vec![Step::Fail(libc::EAGAIN)]);
    net.write(true, &ipv4(496, true), t + 40);
    assert!(net.owner(true, |o| o.output_blocked(Class::Ordinary)));
    let held = net.owner(true, |o| o.output_bytes(Class::Ordinary).unwrap().to_vec());
    assert!(net.outcomes(true).is_empty());
    assert_eq!(
        errqueue::take_injected(net.connected_fd(true)).len(),
        1,
        "a WouldBlock drains nothing"
    );
    net.take(false);
    net.writable(true, t + 50);
    assert_eq!(
        net.take(false)
            .iter()
            .filter(|(d, _, _)| *d == held)
            .count(),
        1
    );
    // Control: a local EMSGSIZE (its own LOCAL entry, lab Q-L5) is the
    // ordinary local refusal, not a preemption. (One fixture at a time: each
    // holds the diagnostics test lock.)
    drop(net);
    let (net2, t2) = hint_pair(true, true);
    let to_b2 = net2.endpoint_of(true);
    fail_sends(&net2, Site::PmtuConnected, vec![Step::Fail(libc::EMSGSIZE)]);
    errqueue::inject(
        net2.connected_fd(true),
        vec![errqueue::local_record(to_b2, 1500)],
    );
    let b2 = net2.counters(true);
    net2.write(true, &ipv4(496, true), t2 + 10);
    let c2 = net2.counters(true);
    assert_eq!(
        (c2.send_preempted, c2.emsgsize),
        (b2.send_preempted, b2.emsgsize + 1)
    );
    assert_eq!(
        rejected(&net2.outcomes(true)[0]),
        HintRejectionReason::LocalOrigin
    );
}

// ---------------------------------------------------------------- ordinary core

#[test]
fn device_hints_ordinary_core_path() {
    // Qualified connected socket -> its queue -> plain record -> report ->
    // the 7.0 classifier -> the controller: the drain reads the socket's
    // queue (fault-injected entries in the place of the kernel's) and the
    // owner path applies the validated result.
    let (net, t) = hint_pair(true, true);
    let to_b = net.endpoint_of(true);
    let d = ordinary(&net, 1264, t);
    errqueue::inject(
        net.connected_fd(true),
        vec![errqueue::ptb_record(to_b, 1300, &d[..64])],
    );
    let records = {
        let p = net.a.peer.lock();
        let ep = p.endpoint();
        let r = errqueue::read_errqueue(ep.conn.as_ref().unwrap(), false, errqueue::DRAIN_LIMIT);
        r
    };
    assert_eq!(records.len(), 1);
    net.report(true, records, t + 10);
    let (v, g) = validated(&net.outcomes(true)[0]);
    assert_eq!(v, 1272);
    assert!(matches!(g, HintGrade::Matched(_)));
    let s = net.status(true);
    assert_eq!(s.search_bound.map(|u| u.get()), Some(1272));
    assert_eq!(
        s.search_bound_expiry,
        Some(MonotonicMillis(t + 10 + 600_000))
    );
    assert_eq!(
        s.os_hint.map(|h| (h.value.get(), h.age_ms)),
        Some((1272, 0))
    );
    assert_eq!(s.reason, crate::pmtu::Reason::OsHint);
    let l = net.lines(true, t + 10);
    assert_eq!(l["pmtu_os_hint_grade"], "matched");
    assert_eq!(l["pmtu_search_bound_u"], "1272");
    assert_eq!(
        l["pmtu_hints"],
        "applied:1,ignored:0,short:0,insufficient:0,ambiguous:0,below_min:0,contradicted:0"
    );
}

/// The HE-28a subject (contract §11.6): qualified preferred IPv4 E, floor
/// 548, mandatory/bootstrap 600 (an S1 of 452 makes the initiation 600),
/// hard 1472; CAP at `n-2000` with its ACK at `n-1960`, the first Base h
/// fully Sent at `n-1000` (network deadline `n+15000`). Returns h's bytes.
fn he28a(n: u64) -> (Net, Vec<u8>) {
    let net = Net::with(None, None, AmneziaConfig::new(452, 0, 0, 0), false);
    let settings = PmtuSettings {
        bootstrap_u: Some(600),
        ..hint_settings(Policy::Preferred)
    };
    net.hint_owner(false, settings.clone(), false, None);
    net.hint_owner(true, settings, true, None);
    connect_hinted(&net, true, true);
    bring_up(&net, n - 2000, n - 1960);
    let h = sent_probe(&net, n - 1000, 1200);
    assert_eq!(
        net.owner(true, |o| o.initiated_network_deadline()),
        Some(n + 15_000)
    );
    let s = net.status(true);
    assert_eq!(
        (s.state, s.operational.map(|u| u.get()), s.confirmed),
        (crate::pmtu::State::Base, Some(1200), None)
    );
    (net, h)
}

const HE28A_OVERFLOW: u64 = u64::MAX - 599_999;

#[test]
fn device_hints_admitted_overflow_status() {
    let n = HE28A_OVERFLOW;
    let (net, h) = he28a(n);
    let to_b = net.endpoint_of(true);
    let before = net.status(true);
    let emitted = net.owner(true, |o| o.emitted.len());
    let errors = net.counters(true).controller_errors;
    net.report(true, vec![errqueue::ptb_record(to_b, 1128, &h[..64])], n);
    // Admitted: classified Matched 1100 and accounted once, then the row's
    // checked bound expiry (n + 600000 = MAX + 1) fails closed.
    let (v, g) = validated(&net.outcomes(true)[0]);
    assert_eq!(v, 1100);
    assert!(matches!(g, HintGrade::Matched(m) if m.size.get() == 1200));
    let hc = net.owner(true, |o| o.hint_counters());
    assert_eq!((hc.applied(), hc.ignored_total()), (1, 0));
    let s = net.status(true);
    assert_eq!(s.state, crate::pmtu::State::Error);
    assert_eq!((s.operational, s.confirmed), (None, None));
    assert_eq!(s.reason, before.reason, "the existing reason");
    assert_eq!(s.search_bound, None, "no partial bound");
    assert_eq!(s.search_bound_expiry, None);
    assert_eq!(s.retry_deadline, None);
    assert_eq!(
        s.os_hint.map(|o| (o.value.get(), o.age_ms)),
        Some((1100, 0))
    );
    assert_eq!(net.counters(true).controller_errors, errors + 1);
    // The fully Sent h is retired; nothing new was produced or sent.
    assert_eq!(net.owner(true, |o| o.output_ids()[0]), None);
    assert_eq!(net.owner(true, |o| o.emitted.len()), emitted);
    let l = net.lines(true, n);
    assert_eq!(l["pmtu_operational_u"], "none");
    assert_eq!(l["pmtu_reason"], reason_name(before.reason));
    assert_eq!(l["pmtu_state"], "error");
    assert_eq!(l["pmtu_search_bound_u"], "none");
    assert_eq!(l["pmtu_os_hint_u"], "1100");
}

#[test]
fn device_hints_post_overflow_x1() {
    // The actual HE-28a.overflow poststate, then a distinct short report on
    // the same attached Error owner at the same n: X1 (contract §11.6).
    let n = HE28A_OVERFLOW;
    let (net, h) = he28a(n);
    let to_b = net.endpoint_of(true);
    let reason = net.status(true).reason;
    net.report(true, vec![errqueue::ptb_record(to_b, 1128, &h[..64])], n);
    net.outcomes(true);
    let initiations = net.owner(true, |o| o.initiations());
    let pre = net.owner(true, |o| o.hint_counters());
    net.report(true, vec![errqueue::ptb_record(to_b, 1100, &[])], n);
    let (v, g) = validated(&net.outcomes(true)[0]);
    assert_eq!((v, g), (1072, HintGrade::FlowOnly(IdentityLimit::Short)));
    let hc = net.owner(true, |o| o.hint_counters());
    assert_eq!(hc.applied(), pre.applied() + 1);
    assert_eq!(hc.ignored_total(), pre.ignored_total());
    assert_eq!(
        hc.identity(IdentityLimit::Short),
        pre.identity(IdentityLimit::Short) + 1
    );
    assert_eq!(
        (
            hc.identity(IdentityLimit::Insufficient),
            hc.identity(IdentityLimit::Ambiguous),
            hc.below_min()
        ),
        (0, 0, 0)
    );
    let s = net.status(true);
    assert_eq!(s.state, crate::pmtu::State::Error);
    assert_eq!(s.reason, reason);
    assert_eq!(
        (s.operational, s.confirmed, s.search_bound, s.retry_deadline),
        (None, None, None, None)
    );
    assert_eq!(
        s.os_hint.map(|o| (o.value.get(), o.age_ms)),
        Some((1072, 0))
    );
    assert_eq!(
        net.owner(true, |o| o.initiations()),
        initiations,
        "no new work"
    );
    assert_eq!(net.owner(true, |o| o.output_ids()), [None, None, None]);
    let l = net.lines(true, n);
    assert_eq!(l["pmtu_os_hint_grade"], "flow_only");
    assert_eq!(l["pmtu_os_hint_identity"], "short");
}

#[test]
fn device_hints_post_overflow_x1_keeps_live_old_triple() {
    // HE-28a.keep-on-error: a live 1101/1096/MAX-1 triple from another
    // ordinary entry at n-2; the tightening Base report at n fails closed
    // with the whole old triple kept, and the X1 report keeps it too.
    let n = HE28A_OVERFLOW;
    let (net, h) = he28a(n);
    let to_b = net.endpoint_of(true);
    let d = ordinary(&net, 1088, n - 500);
    assert_eq!(d.len(), 1120);
    net.report(
        true,
        vec![errqueue::ptb_record(to_b, 1129, &d[..64])],
        n - 2,
    );
    assert!(matches!(
        validated(&net.outcomes(true)[0]).1,
        HintGrade::Matched(_)
    ));
    let triple = (Some(1096), Some(MonotonicMillis(u64::MAX - 1)));
    let s = net.status(true);
    assert_eq!(
        (s.search_bound.map(|u| u.get()), s.search_bound_expiry),
        triple
    );
    assert_eq!(s.state, crate::pmtu::State::Base, "B2 keeps the live Base");
    net.report(true, vec![errqueue::ptb_record(to_b, 1128, &h[..64])], n);
    net.outcomes(true);
    let s = net.status(true);
    assert_eq!(s.state, crate::pmtu::State::Error);
    assert_eq!(
        (s.search_bound.map(|u| u.get()), s.search_bound_expiry),
        triple
    );
    net.report(true, vec![errqueue::ptb_record(to_b, 1100, &[])], n);
    assert_eq!(
        validated(&net.outcomes(true)[0]).1,
        HintGrade::FlowOnly(IdentityLimit::Short)
    );
    let s = net.status(true);
    assert_eq!(
        (s.search_bound.map(|u| u.get()), s.search_bound_expiry),
        triple
    );
    assert_eq!(net.lines(true, n)["pmtu_search_bound_u"], "1096");
}

#[test]
fn device_hints_x1_retry_present_and_m0() {
    // HE-17: a floor failed by actual timeouts -> attached Error with a
    // retry; a short report is X1 and keeps that retry. A below-floor short
    // report on the same owner is M0 (observation only, below_min +1).
    let net = Net::new(Some(Policy::Preferred), Some(Policy::Preferred));
    net.hint_owner(true, hint_settings(Policy::Preferred), true, None);
    connect_hinted(&net, true, true);
    bring_up(&net, 1_000, 1_040);
    let mut now = 1_040;
    let mut s = net.status(true);
    while now < 400_000 && !(s.state == crate::pmtu::State::Error && s.retry_deadline.is_some()) {
        now += 250;
        net.service(true, now);
        // Every PROBE is lost (a black hole with no ICMP); nothing answers.
        net.take(false);
        s = net.status(true);
    }
    assert_eq!(s.state, crate::pmtu::State::Error, "{:?}", s);
    let retry = s.retry_deadline.expect("a retry");
    let to_b = net.endpoint_of(true);
    let pre = net.owner(true, |o| o.hint_counters());
    net.report(true, vec![errqueue::ptb_record(to_b, 928, &[])], now + 1);
    assert_eq!(
        validated(&net.outcomes(true)[0]),
        (900, HintGrade::FlowOnly(IdentityLimit::Short))
    );
    let s = net.status(true);
    assert_eq!(
        (s.state, s.retry_deadline, s.operational),
        (crate::pmtu::State::Error, Some(retry), None)
    );
    let hc = net.owner(true, |o| o.hint_counters());
    assert_eq!(
        (
            hc.applied(),
            hc.ignored_total(),
            hc.identity(IdentityLimit::Short)
        ),
        (
            pre.applied() + 1,
            pre.ignored_total(),
            pre.identity(IdentityLimit::Short) + 1
        )
    );
    net.report(true, vec![errqueue::ptb_record(to_b, 575, &[])], now + 2);
    assert_eq!(validated(&net.outcomes(true)[0]).0, 547);
    let hc2 = net.owner(true, |o| o.hint_counters());
    assert_eq!(hc2.below_min(), hc.below_min() + 1);
    assert_eq!(net.status(true).retry_deadline, Some(retry));
}

#[test]
fn device_hints_stopped_d1() {
    // A latched-stopped owner presented to classification: Rejected
    // `inactive` (D1 -> R0), counted, no observation, nothing else.
    let (net, t) = hint_pair(true, true);
    let to_b = net.endpoint_of(true);
    net.owner(true, |o| o.fail_closed(MonotonicMillis(t), "test_stop"));
    let before = net.status(true);
    net.report(true, vec![errqueue::ptb_record(to_b, 1300, &[])], t + 10);
    assert_eq!(
        rejected(&net.outcomes(true)[0]),
        HintRejectionReason::Inactive
    );
    let hc = net.owner(true, |o| o.hint_counters());
    assert_eq!(
        (hc.applied(), hc.ignored(HintRejectionReason::Inactive)),
        (0, 1)
    );
    let s = net.status(true);
    assert_eq!(
        (s.os_hint, s.search_bound, s.state),
        (None, before.search_bound, before.state)
    );
    assert!(
        !wants_hints(&net.a.peer.lock()),
        "a stopped owner asks no option"
    );
}

#[test]
fn device_hints_entry_fault_no_accounting() {
    // A fresh entry fault: the PROBE's acceptance time (the clock read after
    // the send) is ahead of the next entry's time, so the report's entry
    // regresses the controller clock and is refused before classification:
    // no applied, ignored or identity accounting at all.
    let net = Net::new(Some(Policy::Preferred), Some(Policy::Preferred));
    net.hint_owner(true, hint_settings(Policy::Preferred), true, None);
    connect_hinted(&net, true, true);
    bring_up(&net, 1_000, 1_040);
    net.take(false);
    {
        let end = &net.a;
        let at = net.at(2_000);
        let clock = || MonotonicMillis(2_060);
        let env = net.env(end, &clock);
        service(&mut end.peer.lock(), &env, at);
    }
    assert!(net.owner(true, |o| o.output_accepted(Class::Initiated)));
    let to_b = net.endpoint_of(true);
    net.report(true, vec![errqueue::ptb_record(to_b, 1100, &[])], 2_010);
    assert_eq!(net.outcomes(true), vec![None]);
    assert_eq!(net.counters(true).hint_entry_faults, 1);
    assert_eq!(net.owner(true, |o| o.hint_counters()), Default::default());
    assert_eq!(net.status(true).os_hint, None);
}

#[test]
fn pmtu_kernel_cached_pmtu_diagnostic_only() {
    // The kernel's cached path MTU is reported as a diagnostic and sizes
    // nothing: the local ceiling comes from the route's link MTU, and caps
    // and evidence are the controller's alone.
    let (net, t) = hint_pair(true, true);
    let cached = {
        let p = net.a.peer.lock();
        let ep = p.endpoint();
        let v = pmtu_socket::cached_path_mtu(ep.conn.as_ref().unwrap(), false).unwrap();
        v
    };
    let l = net.lines(true, t);
    assert_eq!(l["pmtu_kernel_cached_mtu"], cached.to_string());
    let s = net.status(true);
    let op = s.operational.unwrap().get();
    assert_ne!(op, cached - 28, "the cache is not the cap");
    assert!(op <= 1472);
    // A route whose link is narrower than the cache bounds the host cap;
    // the cache (larger) never raises it.
    let to_b = net.endpoint_of(true);
    test_routes::script(
        to_b,
        Some(pmtu_socket::RouteFacts {
            local: IpAddr::V4(Ipv4Addr::LOCALHOST),
            ifindex: 1,
            if_mtu: 1400,
        }),
    );
    net.a.peer.lock().shutdown_endpoint();
    connect_hinted(&net, true, true);
    net.service(true, t + 10);
    let (host, route) = net.owner(true, |o| o.host_cap());
    assert_eq!(route.map(|r| r.if_mtu), Some(1400));
    assert_eq!(host, 1400 - 28);
    let cached2 = {
        let p = net.a.peer.lock();
        let ep = p.endpoint();
        let v = pmtu_socket::cached_path_mtu(ep.conn.as_ref().unwrap(), false).unwrap();
        v
    };
    assert!(cached2 > 1400, "loopback cache {}", cached2);
}

// ---------------------------------------------------------------- effects (§11.3 rows)

#[test]
fn task7_l_matched_black_hole_recovers() {
    // HE-1 (S1): a matched report below C recovers to the base with a bound;
    // the ordinary scheduler re-earns delivery at or below the bound, with
    // no contradiction and no PROBE above it.
    let (net, t) = hint_pair(true, true);
    let to_b = net.endpoint_of(true);
    assert!(net.status(true).confirmed.unwrap().get() > 1300);
    let d = ordinary(&net, 1264, t);
    let probes = net.owner(true, |o| o.emitted.len());
    net.report(
        true,
        vec![errqueue::ptb_record(to_b, 1300, &d[..64])],
        t + 10,
    );
    let s = net.status(true);
    assert_eq!(
        (s.state, s.confirmed),
        (crate::pmtu::State::Base, None),
        "{:?}",
        s
    );
    assert_eq!(s.operational.map(|u| u.get()), Some(1200));
    assert_eq!(s.search_bound.map(|u| u.get()), Some(1272));
    assert_eq!(s.reason, crate::pmtu::Reason::OsHint);
    let mut now = t + 10;
    while now < t + 60_000 {
        now += 250;
        {
            net.write(true, &ipv4(208, true), now);
        }
        net.tick(now);
    }
    let s = net.status(true);
    let c = s
        .confirmed
        .unwrap_or_else(|| panic!("delivery not re-earned: {:?} {:?}", s, net.counters(true)))
        .get();
    assert!((1200..=1272).contains(&c), "{}", c);
    assert_eq!(s.hint_contradicted, 0);
    assert_eq!(s.search_bound.map(|u| u.get()), Some(1272));
    net.owner(true, |o| {
        assert!(
            o.emitted[probes..]
                .iter()
                .all(|(k, len)| *k != Kind::Probe || *len <= 1272),
            "{:?}",
            &o.emitted[probes..]
        );
    });
}

/// Drive A until its upward candidate of U 1472 is fully Sent, dropping it
/// (so it stays pending); its bytes and the time reached.
fn candidate_pending(net: &Net, from: u64) -> (Vec<u8>, u64) {
    let mut now = from;
    let mut captured = None;
    while captured.is_none() && now < from + 60_000 {
        now += 250;
        {
            net.write(true, &ipv4(208, true), now);
        }
        step_with(net, now, &mut |to_a, data, _| {
            if !to_a && data.len() == 1472 {
                captured = Some(data.clone());
                return false;
            }
            true
        });
    }
    let c = captured.expect("an upward candidate");
    assert!(net.owner(true, |o| o.output_accepted(Class::Initiated)));
    (c, now)
}

#[test]
fn task7_l_matched_candidate_bound() {
    // HE-2 (S2): a matched report on the live candidate below its size
    // cancels it locally and bounds the search; the next candidate is at or
    // below the bound and its delivery at the bound is no contradiction.
    let net = Net::new(Some(Policy::Preferred), Some(Policy::Preferred));
    net.hint_owner(true, hint_settings(Policy::Preferred), true, None);
    connect_hinted(&net, true, true);
    net.write(true, &ipv4(208, true), 0);
    let (cand, now) = candidate_pending(&net, 0);
    let c = net.status(true).confirmed.expect("C").get();
    assert!(c < 1440, "{}", c);
    let to_b = net.endpoint_of(true);
    let timeouts = net.status(true).network_timeouts;
    let probes = net.owner(true, |o| o.emitted.len());
    net.report(
        true,
        vec![errqueue::ptb_record(to_b, 1468, &cand[..64])],
        now + 1,
    );
    let (v, g) = validated(&net.outcomes(true)[0]);
    assert!(matches!(g, HintGrade::Matched(m) if m.size.get() == 1472));
    assert_eq!(v, 1440);
    let s = net.status(true);
    assert_eq!(s.search_bound.map(|u| u.get()), Some(1440));
    assert_eq!(s.confirmed.map(|u| u.get()), Some(c), "C kept");
    assert_eq!(
        s.network_timeouts, timeouts,
        "a local cancel, not a failure"
    );
    let mut t = now + 1;
    while t < now + 60_000 && net.status(true).confirmed.map(|u| u.get()) != Some(1440) {
        t += 250;
        {
            net.write(true, &ipv4(208, true), t);
        }
        net.tick(t);
    }
    let s = net.status(true);
    assert_eq!(s.confirmed.map(|u| u.get()), Some(1440), "{:?}", s);
    assert_eq!(s.hint_contradicted, 0);
    net.owner(true, |o| {
        assert!(o.emitted[probes..]
            .iter()
            .all(|(k, len)| *k != Kind::Probe || *len <= 1440));
    });
}

#[test]
fn task7_l_below_min_observation_only() {
    // HE-4 (M0): a matched report below the family floor is observation
    // only: below_min +1, C/op kept, no bound; its entry is consumed.
    let (net, t) = hint_pair(true, true);
    let to_b = net.endpoint_of(true);
    let before = net.status(true);
    let d = ordinary(&net, 1264, t);
    net.report(
        true,
        vec![errqueue::ptb_record(to_b, 520, &d[..64])],
        t + 10,
    );
    assert_eq!(validated(&net.outcomes(true)[0]).0, 492);
    let s = net.status(true);
    assert_eq!(
        (s.confirmed, s.operational, s.search_bound),
        (before.confirmed, before.operational, None)
    );
    assert_eq!(net.owner(true, |o| o.hint_counters().below_min()), 1);
    net.report(
        true,
        vec![errqueue::ptb_record(to_b, 520, &d[..64])],
        t + 11,
    );
    assert_eq!(
        rejected(&net.outcomes(true)[0]),
        HintRejectionReason::Duplicate
    );
}

#[test]
fn task7_l_shaped_prefix_short_quote_flow_only() {
    // HE-27 (B3): with a 64-byte S4 prefix the 64 prefix bytes alone cover
    // no window: FlowOnly `insufficient`, observation only, Base kept; an
    // empty quote is FlowOnly `short`, likewise.
    let net = Net::with(
        Some(Policy::Preferred),
        Some(Policy::Preferred),
        AmneziaConfig::new(0, 0, 0, 64),
        false,
    );
    net.hint_owner(true, hint_settings(Policy::Preferred), true, None);
    connect_hinted(&net, true, true);
    bring_up(&net, 1_000, 1_040);
    let base = sent_probe(&net, 2_000, 1200);
    let to_b = net.endpoint_of(true);
    let handle = net.owner(true, |o| o.output_internal(Class::Initiated));
    net.report(
        true,
        vec![errqueue::ptb_record(to_b, 576, &base[..64])],
        2_010,
    );
    assert_eq!(
        validated(&net.outcomes(true)[0]),
        (548, HintGrade::FlowOnly(IdentityLimit::Insufficient))
    );
    net.report(true, vec![errqueue::ptb_record(to_b, 576, &[])], 2_020);
    assert_eq!(
        validated(&net.outcomes(true)[0]),
        (548, HintGrade::FlowOnly(IdentityLimit::Short))
    );
    let s = net.status(true);
    assert_eq!((s.state, s.search_bound), (crate::pmtu::State::Base, None));
    assert_eq!(
        net.owner(true, |o| o.output_internal(Class::Initiated)),
        handle,
        "Base kept"
    );
    assert!(net.owner(true, |o| o.output_accepted(Class::Initiated)));
    // The full window (W + 32 = 96 bytes) does match the same Base.
    net.report(
        true,
        vec![errqueue::ptb_record(to_b, 1128, &base[..96])],
        2_030,
    );
    assert!(matches!(
        validated(&net.outcomes(true)[0]).1,
        HintGrade::Matched(m) if m.size.get() == 1200
    ));
}

#[test]
fn task7_l_flow_only_schedules_once() {
    // HE-6/HE-21 (S3): a short report below C pulls the confirmation due to
    // now, once per lease; a second report observes only; one confirmation
    // is issued through the ordinary scheduler.
    let (net, t) = hint_pair(true, true);
    let to_b = net.endpoint_of(true);
    let s = net.status(true);
    let c = s.confirmed.unwrap().get();
    let due = s.confirmation_due.unwrap().0;
    let expiry = s.evidence_expiry;
    assert!(due > t + 10);
    net.take(false);
    let before = net.owner(true, |o| o.initiations());
    net.report(true, vec![errqueue::ptb_record(to_b, 1300, &[])], t + 10);
    let s = net.status(true);
    assert_eq!(
        s.confirmation_due,
        Some(MonotonicMillis(t + 10)),
        "pulled once"
    );
    assert_eq!(
        (s.evidence_expiry, s.confirmed.map(|u| u.get())),
        (expiry, Some(c))
    );
    net.report(true, vec![errqueue::ptb_record(to_b, 1328, &[])], t + 110);
    let s = net.status(true);
    assert_eq!(
        s.confirmation_due,
        Some(MonotonicMillis(t + 10)),
        "no second pull"
    );
    assert_eq!(
        s.os_hint.map(|o| (o.value.get(), o.age_ms)),
        Some((1300, 0))
    );
    for now in (t + 200..=t + 3_000).step_by(100) {
        net.service(true, now);
        net.take(false);
    }
    assert_eq!(
        net.owner(true, |o| o.initiations()),
        before + 1,
        "one confirmation"
    );
    assert_eq!(
        net.status(true).evidence_expiry,
        expiry,
        "no refresh from a report"
    );
}

#[test]
fn task7_l_sent_candidate_allows_due_pull_without_new_request() {
    // HE-6.candidate (contract §11.6, D12-R1) on one qualified connected
    // IPv4 E owner, at the trace's absolute times, with zero lease jitter.
    let net = Net::new(Some(Policy::Preferred), Some(Policy::Preferred));
    net.hint_owner(
        true,
        hint_settings(Policy::Preferred),
        true,
        Some(zero_jitter_nonce()),
    );
    connect_hinted(&net, true, true);
    // Demand and CAP at 188950, its ACK at 189000.
    bring_up(&net, 188_950, 189_000);
    // The real Base 1200 offer at 189950, fully Sent, matched ACK at 190000.
    net.take(false);
    let before = net.owner(true, |o| o.initiations());
    net.service(true, 189_950);
    assert_eq!(net.owner(true, |o| o.initiations()), before + 1);
    assert_eq!(
        net.owner(true, |o| o.emitted.last().copied()),
        Some((Kind::Probe, 1200))
    );
    assert_eq!(
        net.owner(true, |o| o.initiated_network_deadline()),
        Some(205_950)
    );
    net.deliver(false, 189_950);
    net.service(false, 189_950);
    net.deliver(true, 190_000);
    let s = net.status(true);
    assert_eq!(s.state, crate::pmtu::State::Search, "{:?}", s);
    assert_eq!(
        (s.confirmed.map(|u| u.get()), s.operational.map(|u| u.get())),
        (Some(1200), Some(1200))
    );
    assert_eq!(s.evidence_age_ms, Some(0), "success 190000");
    assert_eq!(s.confirmation_due, Some(MonotonicMillis(220_000)));
    assert_eq!(s.evidence_expiry, Some(MonotonicMillis(268_000)));
    assert_eq!(s.readiness_deadline, Some(MonotonicMillis(206_000)));
    // Ordinary traffic at 199000; the upward candidate 1472 fully Sent.
    net.take(false);
    net.write(true, &ipv4(208, true), 199_000);
    let s = net.status(true);
    assert_eq!(s.idle_deadline, Some(MonotonicMillis(229_000)));
    assert_eq!(s.readiness_deadline, None);
    assert_eq!(
        net.owner(true, |o| o.emitted.last().copied()),
        Some((Kind::Probe, 1472))
    );
    assert_eq!(
        net.owner(true, |o| o.initiated_network_deadline()),
        Some(215_000)
    );
    let hu = net.owner(true, |o| o.output_internal(Class::Initiated));
    let initiations = net.owner(true, |o| o.initiations());
    net.take(false);
    let snapshot = |net: &Net, now: u64| {
        let s = net.status(true);
        assert_eq!(
            (s.confirmed.map(|u| u.get()), s.operational.map(|u| u.get())),
            (Some(1200), Some(1200))
        );
        assert_eq!(s.evidence_age_ms, Some(now - 190_000), "success 190000");
        assert_eq!(s.evidence_expiry, Some(MonotonicMillis(268_000)));
        assert_eq!(s.raise_deadline, None);
        assert_eq!(
            net.owner(true, |o| o.output_internal(Class::Initiated)),
            hu,
            "the same hU"
        );
        assert_eq!(
            net.owner(true, |o| o.initiated_network_deadline()),
            Some(215_000)
        );
        assert_eq!(
            net.owner(true, |o| o.initiations()),
            initiations,
            "no new initiation"
        );
        s
    };
    let to_b = net.endpoint_of(true);
    // 200000: short report MTU 1100 -> FlowOnly 1072, S3 pulls due once.
    net.report(true, vec![errqueue::ptb_record(to_b, 1100, &[])], 200_000);
    assert_eq!(
        validated(&net.outcomes(true)[0]),
        (1072, HintGrade::FlowOnly(IdentityLimit::Short))
    );
    let s = snapshot(&net, 200_000);
    assert_eq!(s.confirmation_due, Some(MonotonicMillis(200_000)));
    // 200100: MTU 1128 -> FlowOnly 1100, observation only.
    net.report(true, vec![errqueue::ptb_record(to_b, 1128, &[])], 200_100);
    assert_eq!(
        validated(&net.outcomes(true)[0]),
        (1100, HintGrade::FlowOnly(IdentityLimit::Short))
    );
    let s = snapshot(&net, 200_100);
    assert_eq!(s.confirmation_due, Some(MonotonicMillis(200_000)));
    assert_eq!(
        s.os_hint.map(|o| (o.value.get(), o.age_ms)),
        Some((1100, 0))
    );
    assert_eq!(net.take(false).len(), 0, "nothing sent by either report");
}

#[test]
fn task7_l_hints_never_confirm() {
    // No report confirms, refreshes evidence, counts an attempt or raises:
    // from a pending Base (no C) every grade leaves C absent and the
    // attempts as they were; from Complete, expiry and C never move up.
    let net = Net::new(Some(Policy::Preferred), Some(Policy::Preferred));
    net.hint_owner(true, hint_settings(Policy::Preferred), true, None);
    connect_hinted(&net, true, true);
    bring_up(&net, 1_000, 1_040);
    let base = sent_probe(&net, 2_000, 1200);
    let to_b = net.endpoint_of(true);
    let s0 = net.status(true);
    for (i, quote) in [&base[..0], &base[..31], &base[..64]]
        .into_iter()
        .enumerate()
    {
        net.report(
            true,
            vec![errqueue::ptb_record(to_b, 1500, quote)],
            2_010 + i as u64,
        );
        let s = net.status(true);
        assert_eq!(
            (s.confirmed, s.evidence_age_ms, s.accepted_attempts),
            (None, None, s0.accepted_attempts)
        );
    }
    drop(net);
    let (net, t) = hint_pair(true, true);
    let s0 = net.status(true);
    let d = ordinary(&net, 1264, t);
    let to_b = net.endpoint_of(true);
    for (i, &(mtu, quote)) in [(1328u32, &d[..0]), (1500, &d[..0]), (1310, &d[..64])]
        .into_iter()
        .enumerate()
    {
        net.report(
            true,
            vec![errqueue::ptb_record(to_b, mtu, quote)],
            t + 10 + i as u64,
        );
        let s = net.status(true);
        assert!(s.confirmed <= s0.confirmed);
        assert!(s.evidence_expiry <= s0.evidence_expiry);
        assert!(s.operational <= s0.operational);
    }
}

// ---------------------------------------------------------------- stage 7.I echo

mod echo_device {
    //! The tier-I echo adapter through the production owner entry points:
    //! A has a configured echo toward an unchanged (legacy) B, which never
    //! answers E. B's "host" is this test: it reads B's TUN and returns each
    //! echo request as a real host does (addresses swapped, type 0, checksums
    //! recomputed, payload unchanged), through B's own tunnel. Nothing here
    //! constructs evidence: a confirmation is A's matcher accepting a reply.

    use super::*;
    use crate::device::pmtu::errqueue;
    use crate::pmtu::echo::{ClaimFilter, Unmatched};
    use crate::pmtu::{Event, Reason, SecondaryOutcome, SecondaryScope, State, Tier};

    const TARGET: Ipv4Addr = Ipv4Addr::new(10, 9, 0, 2);
    const TARGET2: Ipv4Addr = Ipv4Addr::new(10, 9, 0, 3);

    fn echo(target: Ipv4Addr) -> SecondarySettings {
        SecondarySettings {
            target: target.into(),
            scope: SecondaryScope::TunnelHost,
            responder: None,
        }
    }

    fn echo_settings(fallback: Option<u32>) -> PmtuSettings {
        PmtuSettings {
            policy: Policy::Preferred,
            fallback_u: fallback,
            secondary: Some(echo(TARGET)),
            ..PmtuSettings::default()
        }
    }

    /// A with an echo toward legacy B.
    fn echo_net(fallback: Option<u32>) -> Net {
        let net = Net::new(Some(Policy::Preferred), None);
        net.hint_owner(true, echo_settings(fallback), false, None);
        net
    }

    fn csum(b: &[u8]) -> u16 {
        let mut s: u32 = b
            .chunks(2)
            .map(|w| u32::from(u16::from_be_bytes([w[0], *w.get(1).unwrap_or(&0)])))
            .sum();
        while s >> 16 != 0 {
            s = (s & 0xffff) + (s >> 16);
        }
        !(s as u16)
    }

    /// The target host's echo of an IPv4 request.
    fn host_reply(request: &[u8]) -> Vec<u8> {
        let mut r = request.to_vec();
        let (s, d) = (r[12..16].to_vec(), r[16..20].to_vec());
        r[12..16].copy_from_slice(&d);
        r[16..20].copy_from_slice(&s);
        refresh(&mut r);
        r[20] = 0;
        r[22..24].copy_from_slice(&[0, 0]);
        let c = csum(&r[20..]);
        r[22..24].copy_from_slice(&c.to_be_bytes());
        r
    }

    fn refresh(r: &mut [u8]) {
        r[10..12].copy_from_slice(&[0, 0]);
        let c = csum(&r[..20]);
        r[10..12].copy_from_slice(&c.to_be_bytes());
    }

    /// Echo requests that reached B's TUN since the last call.
    fn requests(net: &Net) -> Vec<Vec<u8>> {
        net.b
            .sink
            .v4
            .borrow_mut()
            .drain(..)
            .filter(|p| p.len() >= 28 && p[9] == 1 && p[20] == 8)
            .collect()
    }

    /// B's host sends `packet` back toward A through B's tunnel; A receives
    /// it at `now`.
    fn host_send(net: &Net, packet: &[u8], now: u64) {
        net.write(false, packet, now);
        net.deliver(true, now);
    }

    fn state(
        net: &Net,
    ) -> (
        Option<usize>,
        bool,
        bool,
        Option<&'static str>,
        EchoCounters,
    ) {
        net.owner(true, |o| {
            o.echo_state()
                .map(|(e, s, p, st, c)| (Some(e), s, p, st, c))
                .unwrap()
        })
    }

    fn counters(net: &Net) -> EchoCounters {
        state(net).4
    }

    /// Run A (with application traffic) and B until B's TUN sees A's first
    /// echo request; (time it was sent, request).
    fn first_request(net: &Net, from: u64) -> (u64, Vec<u8>) {
        let mut now = from;
        loop {
            assert!(
                now < from + 200_000,
                "no echo request: {:?}",
                net.status(true)
            );
            now += 250;
            net.write(true, &ipv4(208, true), now);
            net.tick(now);
            if let Some(r) = requests(net).into_iter().next() {
                return (now, r);
            }
        }
    }

    /// Run with B's host answering every request, until `done`.
    fn run_answering(net: &Net, from: u64, limit: u64, done: impl Fn(&Net) -> bool) -> u64 {
        let mut now = from;
        while !done(net) {
            assert!(
                now < from + limit,
                "{:?} {:?}",
                net.status(true),
                counters(net)
            );
            now += 250;
            net.write(true, &ipv4(208, true), now);
            net.tick(now);
            for r in requests(net) {
                host_send(net, &host_reply(&r), now);
            }
        }
        now
    }

    fn identifier(r: &[u8]) -> u16 {
        u16::from_be_bytes([r[24], r[25]])
    }

    // ------------------------------------------- held requests and facts

    /// How the TUN facts change while a sealed request is held.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Change {
        /// Unchanged: the control.
        Valid,
        /// The attached interface could not be read.
        Unknown,
        /// The target is now a directed broadcast of a TUN prefix.
        Broadcast,
        /// The target is now a local address.
        Local,
        /// The TUN source moved to another address.
        Source,
    }

    const MOVED: Ipv4Addr = Ipv4Addr::new(10, 9, 0, 5);

    fn change(net: &mut Net, c: Change) {
        match c {
            Change::Valid => {}
            Change::Unknown => net.tun = TunFacts::default(),
            Change::Broadcast => net.tun.ipv4_broadcasts.push(TARGET),
            Change::Local => net.tun.all.push(TARGET.into()),
            Change::Source => net.tun.ipv4 = Some(MOVED),
        }
    }

    fn inner_source(r: &[u8]) -> Ipv4Addr {
        Ipv4Addr::new(r[12], r[13], r[14], r[15])
    }

    /// Drive A until a tier-I request of `kind` is sealed and held on
    /// EAGAIN: the readiness request (with application traffic for its
    /// demand), or -- once readiness was answered -- a Base/probe request.
    /// Returns the time reached and the held ciphertext.
    fn hold(net: &Net, from: u64, kind: Kind) -> (u64, Vec<u8>) {
        let mut now = from;
        loop {
            now += 250;
            assert!(now < from + 200_000, "no held {:?}", kind);
            net.diag.plan(vec![]);
            if kind == Kind::EchoReadiness {
                net.write(true, &ipv4(208, true), now);
            }
            // Pinned sends block only on a tick where the initiated class is
            // free or its accepted request reaches its network deadline: the
            // next request sealed there is the one held.
            let frees = net.owner(true, |o| {
                o.output_ids()[0].is_none()
                    || o.initiated_network_deadline().is_some_and(|d| d <= now)
            });
            if frees {
                fail_sends(
                    net,
                    Site::PmtuShared,
                    (0..4).map(|_| Step::Fail(libc::EAGAIN)).collect(),
                );
            }
            net.tick(now);
            net.diag.plan(vec![]);
            let (blocked, kind_now) = net.owner(true, |o| {
                (
                    o.output_blocked(Class::Initiated),
                    o.output_ids()[0].map(|(_, k)| k),
                )
            });
            if blocked && kind_now == Some(kind) {
                assert!(requests(net).is_empty(), "nothing of it left yet");
                let held = net.owner(true, |o| o.output_bytes(Class::Initiated).unwrap().to_vec());
                return (now, held);
            }
            // Anything else blocked on the way (a capability request, data)
            // is let go at once.
            if blocked || net.owner(true, |o| o.output_blocked(Class::Ordinary)) {
                net.writable(true, now);
                net.tick(now);
            }
        }
    }

    /// One held request, one change of facts, and the same socket's
    /// writable event a millisecond later. A request whose sealed flow the
    /// facts no longer give never leaves: it is released once, locally --
    /// codec slot, tracked request, controller (a local refusal: no Sent,
    /// no loss, no confirmation) and writable wait -- and nothing of it
    /// reaches B. With unchanged facts the same bytes leave exactly once.
    fn held_case(kind: Kind, c: Change) -> (Net, u64) {
        let mut net = echo_net(Some(1200));
        let t = net.establish(&ipv4(200, true));
        let now = if kind == Kind::EchoReadiness {
            t
        } else {
            let (sent, req) = first_request(&net, t);
            host_send(&net, &host_reply(&req), sent + 40);
            assert_eq!(net.status(true).secondary, SecondaryOutcome::Ready);
            sent + 50
        };
        let (now, held) = hold(&net, now, kind);
        let handle = net.owner(true, |o| o.output_internal(Class::Initiated).unwrap());
        assert_eq!(
            net.owner(true, |o| o.codec().initiated_handle()),
            Some(handle)
        );
        assert_eq!(net.owner(true, |o| o.echo_track()), Some((handle, false)));
        let before = (net.counters(true), net.status(true));
        change(&mut net, c);
        let f = net.writable(true, now + 1);
        let wire: Vec<Vec<u8>> = net.take(false).into_iter().map(|(d, _, _)| d).collect();
        let resent = wire.iter().filter(|d| **d == held).count();
        let source = net.owner(true, |o| o.echo_source_now());
        let (counters, status) = (net.counters(true), net.status(true));
        if c == Change::Valid {
            assert_eq!(resent, 1, "the held bytes leave once");
            assert_eq!(source, Some(IpAddr::V4(Ipv4Addr::new(10, 9, 0, 1))));
            assert_eq!(counters.sent, before.0.sent + 1);
            assert_eq!(counters.canceled, before.0.canceled);
        } else {
            assert_eq!(resent, 0, "{c:?}: the held bytes never leave");
            assert_ne!(
                net.owner(true, |o| o.output_internal(Class::Initiated)),
                Some(handle),
                "{c:?}: the output is gone"
            );
            let cancel = net.owner(true, |o| o.last_cancel()).unwrap();
            assert_eq!(
                (cancel.class, cancel.reason),
                (Class::Initiated, Cause::EchoFlowChanged),
                "{c:?}"
            );
            assert_eq!(counters.canceled, before.0.canceled + 1, "{c:?}: once");
            assert_eq!(counters.sent, before.0.sent, "{c:?}: no Sent receipt");
            assert_ne!(
                net.owner(true, |o| o.codec().initiated_handle()),
                Some(handle),
                "{c:?}: the codec slot is released"
            );
            assert_eq!(
                net.owner(true, |o| o.echo_track())
                    .map(|(h, r)| (h == handle, r)),
                Some((true, true)),
                "{c:?}: the tracked request is retired"
            );
            assert!(f.unwait.is_some(), "{:?}: the writable wait is given up", c);
            assert_eq!(status.network_timeouts, before.1.network_timeouts, "{c:?}");
            assert_eq!(
                status.candidate_failures, before.1.candidate_failures,
                "{c:?}"
            );
            assert_eq!(
                status.confirmed, before.1.confirmed,
                "{c:?}: no confirmation"
            );
            assert_eq!(status.reason, Reason::ConfirmationDeferred, "{c:?}");
            match c {
                Change::Source => {
                    assert_eq!(source, Some(IpAddr::V4(MOVED)));
                }
                _ => assert_eq!(source, None, "{c:?}"),
            }
        }
        assert!(f.arm_writable.is_none(), "{:?}: nothing is left blocked", c);
        for d in &wire {
            net.ingress(false, d, net.a.addr, false, now + 2);
        }
        let delivered = requests(&net);
        match c {
            Change::Valid => {
                assert_eq!(delivered.len(), 1);
                assert_eq!(delivered[0].len(), held.len() - 32, "L = U - 32");
                assert_eq!(inner_source(&delivered[0]), Ipv4Addr::new(10, 9, 0, 1));
            }
            Change::Source => {
                // A fresh request may follow under the new facts; nothing
                // sealed for the old source arrives.
                assert!(
                    delivered.iter().all(|r| inner_source(r) == MOVED),
                    "{:?}",
                    c
                );
            }
            _ => assert!(delivered.is_empty(), "{:?}: B received {:?}", c, delivered),
        }
        (net, now + 2)
    }

    #[test]
    fn secondary_held_readiness_follows_the_facts() {
        for c in [
            Change::Valid,
            Change::Unknown,
            Change::Broadcast,
            Change::Local,
            Change::Source,
        ] {
            held_case(Kind::EchoReadiness, c);
        }
    }

    #[test]
    fn secondary_held_probe_follows_the_facts() {
        for c in [
            Change::Valid,
            Change::Unknown,
            Change::Broadcast,
            Change::Local,
            Change::Source,
        ] {
            held_case(Kind::EchoProbe, c);
        }
    }

    /// The coordinator's PR #129 reproducer, ported: a Base/probe request at
    /// U1200 held on EAGAIN, the facts changed, the same socket woken a
    /// millisecond later. Only the valid case may deliver L1168 to B.
    #[test]
    fn secondary_held_echo_facts() {
        let mut leaked = Vec::new();
        for case in ["valid", "unknown", "broadcast"] {
            let mut net = echo_net(Some(1200));
            let t = net.establish(&ipv4(200, true));
            let (sent, req) = first_request(&net, t);
            host_send(&net, &host_reply(&req), sent + 40);
            assert_eq!(net.status(true).secondary, SecondaryOutcome::Ready);
            let mut now = sent + 50;
            loop {
                now += 250;
                assert!(now < sent + 16000, "no held probe");
                fail_sends(&net, Site::PmtuShared, vec![Step::Fail(libc::EAGAIN)]);
                net.tick(now);
                if net.owner(true, |o| o.output_blocked(Class::Initiated)) {
                    break;
                }
            }
            let held = net.owner(true, |o| o.output_bytes(Class::Initiated).unwrap().to_vec());
            assert_eq!(held.len(), 1200);
            assert!(requests(&net).is_empty());
            net.diag.plan(vec![]);
            match case {
                "unknown" => net.tun = TunFacts::default(),
                "broadcast" => net.tun.ipv4_broadcasts.push(TARGET),
                _ => {}
            }
            net.writable(true, now + 1);
            let source = net.owner(true, |o| o.echo_source_now());
            net.deliver(false, now + 2);
            let delivered: Vec<usize> = requests(&net).iter().map(Vec::len).collect();
            if case == "valid" {
                assert_eq!(delivered, vec![1168]);
            } else {
                assert_eq!(source, None);
                if !delivered.is_empty() {
                    leaked.push(case);
                }
            }
        }
        assert!(leaked.is_empty(), "sent held echo in {:?}", leaked);
    }

    /// After a held request was released for unknown facts, good facts
    /// bring the adapter back on the same owner: a fresh request (new bytes)
    /// under the attached source, answered and verified.
    #[test]
    fn secondary_held_release_recovers_with_good_facts() {
        for kind in [Kind::EchoReadiness, Kind::EchoProbe] {
            let (mut net, now) = held_case(kind, Change::Unknown);
            let verified = counters(&net).verified;
            net.tun = truthful_tun();
            let (sent, req) = first_request(&net, now);
            assert_eq!(inner_source(&req), Ipv4Addr::new(10, 9, 0, 1), "{kind:?}");
            host_send(&net, &host_reply(&req), sent + 40);
            assert_eq!(counters(&net).verified, verified + 1, "{kind:?}");
        }
    }

    /// RX-7: a valid reply arriving exactly at `accepted_at + T` is claimed
    /// and late (deadlines are processed first); one millisecond earlier it
    /// is evidence and readiness completes.
    #[test]
    fn secondary_rx7_deadline_equality() {
        for (offset, evidence) in [(16_000u64, false), (15_999, true)] {
            let net = echo_net(Some(1200));
            let t = net.establish(&ipv4(200, true));
            let (sent, req) = first_request(&net, t);
            assert_eq!(req.len(), 64, "readiness L at U 96");
            host_send(&net, &host_reply(&req), sent + offset);
            let c = counters(&net);
            assert_eq!(c.claimed, 1);
            assert_eq!(c.unmatched(Unmatched::Late), u64::from(!evidence));
            assert_eq!(c.verified, u64::from(evidence));
            assert_eq!(
                net.status(true).secondary == SecondaryOutcome::Ready,
                evidence,
                "{:?}",
                net.status(true)
            );
            assert!(
                net.a.sink.v4.borrow().iter().all(|p| p[9] != 1),
                "a claimed reply never reaches A's TUN"
            );
        }
    }

    /// RX-8: a valid reply whose read also adopts a new endpoint: the
    /// adoption retires the request first, so the reply is `stale_path`.
    #[test]
    fn secondary_rx8_adoption_cancels_first() {
        let net = echo_net(Some(1200));
        let t = net.establish(&ipv4(200, true));
        let (sent, req) = first_request(&net, t);
        net.write(false, &host_reply(&req), sent + 10);
        let datagram = net
            .take(true)
            .into_iter()
            .map(|(d, _, _)| d)
            .find(|d| d.len() == 96)
            .expect("the reply datagram");
        let roamed: SocketAddr = "127.0.0.1:9".parse().unwrap();
        net.ingress(true, &datagram, roamed, false, sent + 10);
        assert_eq!(net.endpoint_of(true), roamed, "the endpoint moved");
        let c = counters(&net);
        assert_eq!((c.claimed, c.verified), (1, 0));
        assert_eq!(c.unmatched(Unmatched::StalePath), 1);
        assert_ne!(net.status(true).secondary, SecondaryOutcome::Ready);
    }

    /// RX-9: a claimed reply whose source the peer no longer owns is
    /// dropped and counted, and the adapter stops (`target_not_routed`)
    /// without raising the cap; nothing is claimed afterwards.
    #[test]
    fn secondary_rx9_unowned_dropped() {
        let net = echo_net(Some(1200));
        let t = net.establish(&ipv4(200, true));
        let (sent, req) = first_request(&net, t);
        let before = net.status(true).operational;
        net.disowned.set(Some(TARGET.into()));
        host_send(&net, &host_reply(&req), sent + 20);
        let (_, _, _, stopped, c) = state(&net);
        assert_eq!((c.claimed, c.unowned, c.verified), (1, 1, 0));
        assert_eq!(stopped, Some("target_not_routed"));
        let s = net.status(true);
        assert_eq!(s.reason, Reason::TargetNotRouted);
        assert_eq!(s.tier, Tier::E);
        assert!(s.operational <= before.or(s.operational));
        assert!(net.owner(true, |o| o.claim_filter()).is_none());
        assert_eq!(
            net.lines(true, sent + 20)["pmtu_secondary_state"],
            "stopped"
        );
        // A later identical reply is ordinary traffic (and AllowedIPs-gated).
        host_send(&net, &host_reply(&req), sent + 30);
        assert_eq!(counters(&net).claimed, 1);
    }

    /// C-3: a user's packet that collides with the reserved discriminator
    /// (the target's echo reply to our source with the current identifier
    /// and the magic) is consumed and counted, never delivered.
    #[test]
    fn echo_claim_collision_documented() {
        let net = echo_net(Some(1200));
        let t = net.establish(&ipv4(200, true));
        let (sent, req) = first_request(&net, t);
        let mut user = host_reply(&req);
        user[26..28].copy_from_slice(&0x7777u16.to_be_bytes());
        user[60] ^= 0xff;
        user[22..24].copy_from_slice(&[0, 0]);
        let c = csum(&user[20..]);
        user[22..24].copy_from_slice(&c.to_be_bytes());
        assert_eq!(identifier(&user), identifier(&req));
        let delivered = net.a.sink.v4.borrow().len();
        host_send(&net, &user, sent + 10);
        let c = counters(&net);
        assert_eq!((c.claimed, c.verified), (1, 0));
        assert_eq!(c.unmatched.iter().sum::<u64>(), 1, "{:?}", c);
        assert_eq!(net.a.sink.v4.borrow().len(), delivered, "consumed");
        let line = net.lines(true, sent + 10)["pmtu_claimed_unmatched"].clone();
        assert!(line.contains("late:1"), "{}", line);
    }

    /// Section 6.3: a reply with no live request -- after its request's
    /// network deadline, or to an earlier attempt -- is consumed as `late`
    /// and changes nothing.
    #[test]
    fn echo_late_reply_without_pending() {
        let net = echo_net(Some(1200));
        let t = net.establish(&ipv4(200, true));
        let (sent, first) = first_request(&net, t);
        // The second attempt is sent after the first's deadline.
        let mut now = sent;
        let second = loop {
            now += 250;
            net.write(true, &ipv4(208, true), now);
            net.tick(now);
            if let Some(r) = requests(&net).into_iter().next() {
                break r;
            }
            assert!(now < sent + 40_000);
        };
        assert_ne!(first[26..28], second[26..28], "another sequence");
        let state_before = net.status(true);
        host_send(&net, &host_reply(&first), now + 10);
        let c = counters(&net);
        assert_eq!(c.unmatched(Unmatched::Late), 1);
        assert_eq!(c.verified, 0);
        assert_eq!(net.status(true).state, state_before.state);
        assert_eq!(net.status(true).secondary, state_before.secondary);
    }

    /// One reply, then the identical reply again: evidence once, then
    /// `duplicate`.
    #[test]
    fn echo_duplicate_reply() {
        let net = echo_net(Some(1200));
        let t = net.establish(&ipv4(200, true));
        let (sent, req) = first_request(&net, t);
        let reply = host_reply(&req);
        host_send(&net, &reply, sent + 10);
        host_send(&net, &reply, sent + 20);
        let c = counters(&net);
        assert_eq!((c.claimed, c.verified), (2, 1));
        assert_eq!(c.unmatched(Unmatched::Duplicate), 1);
        assert_eq!(net.status(true).secondary, SecondaryOutcome::Ready);
    }

    /// AllowedIPs drift detected by the owner: the adapter stops with
    /// `target_not_routed`, the controller keeps a non-increasing cap and no
    /// echo request is sent afterwards (the UAPI form is in the Device
    /// integration tests).
    #[test]
    fn echo_allowed_ips_drift_stops() {
        let net = echo_net(Some(1200));
        let t = net.establish(&ipv4(200, true));
        let (sent, req) = first_request(&net, t);
        host_send(&net, &host_reply(&req), sent + 10);
        assert_eq!(net.status(true).secondary, SecondaryOutcome::Ready);
        let before = net.status(true).operational;
        net.owner(true, |o| o.echo_not_routed(sent + 20));
        let s = net.status(true);
        assert_eq!(s.reason, Reason::TargetNotRouted);
        assert!(s.operational.zip(before).map_or(true, |(a, b)| a <= b));
        let (_, _, pending, stopped, _) = state(&net);
        assert_eq!((pending, stopped), (false, Some("target_not_routed")));
        let mut now = sent + 20;
        while now < sent + 200_000 {
            now += 250;
            net.write(true, &ipv4(208, true), now);
            net.tick(now);
            assert!(requests(&net).is_empty(), "a stopped adapter sends nothing");
        }
        assert_eq!(counters(&net).requests, 1);
    }

    /// An unqualified transport never tries the secondary
    /// (`transport_not_qualified`): no echo request and no evidence, while
    /// the configured echo keeps its discriminator reserved.
    #[test]
    fn echo_unqualified_transport_disabled() {
        let mut net = echo_net(Some(1200));
        net.a.shared.readback.probe = false;
        let mut now = net.establish(&ipv4(200, true));
        while now < 200_000 {
            now += 250;
            net.write(true, &ipv4(208, true), now);
            net.tick(now);
            assert!(requests(&net).is_empty());
        }
        let s = net.status(true);
        assert_eq!(s.reason, Reason::TransportNotQualified, "{:?}", s);
        assert_eq!(counters(&net).requests, 0);
        // The configured secondary still reserves its current discriminator
        // (contract section 6.1); it is never used, and nothing is evidence.
        let f = net.owner(true, |o| o.claim_filter()).expect("reserved");
        assert!(f.reserved[0].is_some_and(|r| r.expires.is_none()));
        assert_eq!(counters(&net).verified, 0);
    }

    /// A probe through to Search confirms with secondary-receipt provenance
    /// and echo scope; the forward size is the probe's U.
    #[test]
    fn echo_device_confirms_with_echo_scope() {
        let net = echo_net(None);
        let t = net.establish(&ipv4(200, true));
        run_answering(&net, t, 600_000, |n| {
            n.status(true).state == State::Complete
        });
        let s = net.status(true);
        assert_eq!(s.tier, Tier::I);
        assert_eq!(s.scope, crate::pmtu::Scope::EchoTunnelHost);
        assert!(s.confirmed.is_some());
        let lines = net.lines(true, 0);
        assert_eq!(lines["pmtu_tier"], "i");
        assert_eq!(lines["pmtu_scope"], "echo_tunnel_host");
        assert_eq!(lines["pmtu_secondary_state"], "ready");
    }

    /// The initiated output slot (class index 0): the live initiated
    /// output's identity.
    fn initiated_slot(net: &Net) -> Option<(u64, Kind)> {
        net.owner(true, |o| o.output_ids()[0])
    }

    /// Recompute the ICMP checksum of an IPv4 echo packet.
    fn fix_icmp(r: &mut [u8]) {
        r[22..24].copy_from_slice(&[0, 0]);
        let c = csum(&r[20..]);
        r[22..24].copy_from_slice(&c.to_be_bytes());
    }

    /// PR #129 P1 (S1-D13 TR-1, Device and Noise send path): a matched
    /// reply ends its request at once, so the accepted output no longer
    /// occupies the initiated slot until the old network deadline; the Base
    /// probe goes out at its own pacing slot, about a second after
    /// readiness, not at `sent + T`. An invalid reply, a duplicate and a
    /// reply to an earlier attempt release nothing of another request.
    #[test]
    fn echo_matched_reply_frees_initiated_slot() {
        let net = echo_net(Some(1200));
        let t = net.establish(&ipv4(200, true));
        let (sent, req) = first_request(&net, t);
        assert_eq!(req.len(), 64, "readiness");
        let readiness = initiated_slot(&net).expect("the accepted readiness output");
        // Invalid: one payload byte changed (checksums valid). Claimed,
        // unmatched; the request and its slot stay.
        let mut bad = host_reply(&req);
        bad[60] ^= 0xff;
        fix_icmp(&mut bad);
        host_send(&net, &bad, sent + 20);
        let c = counters(&net);
        assert_eq!((c.claimed, c.verified), (1, 0));
        assert_eq!(initiated_slot(&net), Some(readiness));
        assert_ne!(net.status(true).secondary, SecondaryOutcome::Ready);
        // The matched reply releases the slot at once.
        host_send(&net, &host_reply(&req), sent + 40);
        assert_eq!(net.status(true).secondary, SecondaryOutcome::Ready);
        assert_eq!(counters(&net).verified, 1);
        assert_eq!(initiated_slot(&net), None, "released by the reply");
        // A duplicate of it before the next request: nothing to release.
        host_send(&net, &host_reply(&req), sent + 50);
        assert_eq!(counters(&net).verified, 1);
        // The Base probe at its pacing slot, long before sent + 16 s.
        let mut now = sent + 50;
        let base = loop {
            now += 250;
            net.write(true, &ipv4(208, true), now);
            net.tick(now);
            if let Some(r) = requests(&net).into_iter().next() {
                break r;
            }
            assert!(
                now < sent + 16_000,
                "the Base probe waited for the readiness request's network deadline: {:?}",
                net.status(true)
            );
        };
        assert_eq!(base.len(), 1168, "Base U 1200");
        assert!(
            now <= sent + 2_000,
            "Base {} ms after readiness",
            now - sent
        );
        let probe = initiated_slot(&net).expect("the accepted Base output");
        assert_ne!(probe, readiness);
        // Neither another copy of the readiness reply nor a reply to an
        // earlier sequence releases the Base request.
        host_send(&net, &host_reply(&req), now + 10);
        let mut stale = host_reply(&base);
        stale[26..28].copy_from_slice(&1u16.to_be_bytes());
        fix_icmp(&mut stale);
        host_send(&net, &stale, now + 20);
        let c = counters(&net);
        assert_eq!(c.verified, 1);
        assert_eq!(initiated_slot(&net), Some(probe));
        // Its own reply releases it and confirms the Base size.
        host_send(&net, &host_reply(&base), now + 40);
        assert_eq!(counters(&net).verified, 2);
        assert_eq!(initiated_slot(&net), None);
        assert_eq!(
            net.status(true).confirmed.map(|u| u.get()),
            Some(1200),
            "{:?}",
            net.status(true)
        );
    }

    /// The target's echo of `req` as two IPv4 fragments under `id`: the
    /// first (MF set, the ICMP header and 16 payload bytes) and the rest
    /// (offset 3). `tag` varies the second one's last byte.
    fn reply_fragments(req: &[u8], id: u16, tag: u8) -> (Vec<u8>, Vec<u8>) {
        let whole = host_reply(req);
        let cut = 24;
        let frag = |body: &[u8], offset: u16, more: bool| {
            let mut f = whole[..20].to_vec();
            f.extend_from_slice(body);
            let len = f.len() as u16;
            f[2..4].copy_from_slice(&len.to_be_bytes());
            f[4..6].copy_from_slice(&id.to_be_bytes());
            let flags = offset | if more { 0x2000 } else { 0 };
            f[6..8].copy_from_slice(&flags.to_be_bytes());
            refresh(&mut f);
            f
        };
        let first = frag(&whole[20..20 + cut], 0, true);
        let mut rest = whole[20 + cut..].to_vec();
        *rest.last_mut().unwrap() ^= tag;
        (first, frag(&rest, (cut / 8) as u16, false))
    }

    fn sink_expiry(net: &Net) -> Option<u64> {
        net.owner(true, |o| {
            o.claim_filter().and_then(|f| f.sink).map(|s| s.expires)
        })
    }

    /// PR #129 P2 (section 6.4): a claimed first fragment's sink lives to
    /// the pending request's network deadline, or `arrival + T_start` when no
    /// request is pending -- never to the deadline of a request that was
    /// answered or has expired. A following fragment is consumed and counted
    /// before the expiry and delivered as ordinary data at it.
    #[test]
    fn echo_fragment_sink_lifetime() {
        const T_START: u64 = 16_000;
        // A live accepted request: its network deadline (accepted at `sent`).
        let net = echo_net(Some(1200));
        let t = net.establish(&ipv4(200, true));
        let (sent, req) = first_request(&net, t);
        let (first, rest) = reply_fragments(&req, 0x1111, 1);
        host_send(&net, &first, sent + 10);
        assert_eq!(sink_expiry(&net), Some(sent + 16_000));
        let delivered = net.a.sink.v4.borrow().len();
        host_send(&net, &rest, sent + 20);
        assert_eq!(counters(&net).unmatched(Unmatched::Fragment), 2);
        assert_eq!(net.a.sink.v4.borrow().len(), delivered, "consumed");
        drop(net);

        // Answered: the tracked request is over; arrival + T_start.
        let net = echo_net(Some(1200));
        let t = net.establish(&ipv4(200, true));
        let (sent, req) = first_request(&net, t);
        host_send(&net, &host_reply(&req), sent + 20);
        assert_eq!(counters(&net).verified, 1);
        let (first, _) = reply_fragments(&req, 0x2222, 1);
        host_send(&net, &first, sent + 30);
        assert_eq!(sink_expiry(&net), Some(sent + 30 + T_START));
        drop(net);

        // Expired: past the tracked request's network deadline, nothing
        // sent since. The sink lives on; its boundary is exact.
        let net = echo_net(Some(1200));
        let t = net.establish(&ipv4(200, true));
        let (sent, req) = first_request(&net, t);
        let late = sent + 16_500;
        let (first, rest) = reply_fragments(&req, 0x3333, 1);
        host_send(&net, &first, late);
        let expires = sink_expiry(&net).expect("a sink");
        assert!(
            expires > late + 1_000,
            "expired at once: {} <= {}",
            expires,
            late
        );
        let before = counters(&net).unmatched(Unmatched::Fragment);
        let delivered = net.a.sink.v4.borrow().len();
        host_send(&net, &rest, expires - 1);
        assert_eq!(counters(&net).unmatched(Unmatched::Fragment), before + 1);
        assert_eq!(
            net.a.sink.v4.borrow().len(),
            delivered,
            "consumed before expiry"
        );
        let (_, rest2) = reply_fragments(&req, 0x3333, 2);
        host_send(&net, &rest2, expires);
        assert_eq!(counters(&net).unmatched(Unmatched::Fragment), before + 1);
        assert_eq!(
            net.a.sink.v4.borrow().len(),
            delivered + 1,
            "ordinary data at the expiry"
        );
    }

    // ------------------------------------------------ UAPI plan, Device form

    fn echo_update(lines: &[(&str, &str)]) -> PmtuUpdate {
        let mut u = PmtuUpdate::default();
        for (k, v) in lines {
            assert_eq!(u.parse(k, v), Some(Ok(())), "{}={}", k, v);
        }
        u
    }

    /// Apply a section through the Device's UAPI plan path (validation,
    /// preparation, commit) at `now`.
    fn apply(net: &Net, update: &PmtuUpdate, now: u64) -> Result<(), ConfigRefusal> {
        apply_routed(net, update, now, true)
    }

    /// [`apply`], with the targets routed to this peer or not.
    fn apply_routed(
        net: &Net,
        update: &PmtuUpdate,
        now: u64,
        routed: bool,
    ) -> Result<(), ConfigRefusal> {
        let tun = net.tun.clone();
        let routed = |a: IpAddr| routed && (a == IpAddr::V4(TARGET) || a == IpAddr::V4(TARGET2));
        let check = EchoCheck {
            tun: &tun,
            routed: &routed,
        };
        let plan = {
            let p = net.a.peer.lock();
            prepare_with(
                &net.process,
                p.pmtu.as_deref(),
                None,
                &check,
                update,
                &net.amnezia,
                None,
                false,
                &mut || Ok(()),
            )?
        };
        let mut p = net.a.peer.lock();
        match plan {
            Plan::Update(prepared, _) => p
                .pmtu
                .as_mut()
                .unwrap()
                .commit_profile(*prepared, MonotonicMillis(now)),
            Plan::Keep => {}
            other => panic!("unexpected plan {}", plan_name(&other)),
        }
        Ok(())
    }

    fn plan_name(p: &Plan) -> &'static str {
        match p {
            Plan::Keep => "keep",
            Plan::Attach(..) => "attach",
            Plan::Update(..) => "update",
            Plan::Live(..) => "live",
            Plan::Disable => "disable",
            Plan::Activate => "activate",
            Plan::Hints(..) => "hints",
            Plan::Inert(_) => "inert",
            Plan::DisableInert(_) => "disable_inert",
        }
    }

    /// SU-1/SU-3/SU-5 (Device form): enabling, changing or disabling the
    /// echo restarts E (`Capability`, never `Readiness`), retires the
    /// pending request and raises nothing; the secondary returns only after
    /// E's next terminal failure, toward the resulting target.
    #[test]
    fn uapi_echo_update_follows_e_first() {
        // SU-1: E search on an E-capable peer, then enable the echo.
        let net = Net::new(Some(Policy::Preferred), Some(Policy::Preferred));
        let t = net.establish(&ipv4(200, true));
        let t = super::drive_complete(&net, t);
        let before = net.status(true);
        apply(
            &net,
            &echo_update(&[
                ("pmtu_secondary", "echo"),
                ("pmtu_secondary_target", "10.9.0.2"),
            ]),
            t + 10,
        )
        .unwrap();
        let s = net.status(true);
        assert_eq!((s.state, s.tier), (State::Capability, Tier::E));
        assert_eq!(s.reason, Reason::TargetChanged);
        assert_eq!(s.confirmed, None);
        assert!(s.operational.unwrap() <= before.operational.unwrap());
        assert_eq!(s.secondary_generation, before.secondary_generation + 1);
        // E answers: E completes again; no echo request is ever sent.
        let t2 = super::drive_complete(&net, t + 10);
        assert!(requests(&net).is_empty());
        assert_eq!(net.status(true).tier, Tier::E);
        // SU-5: disable while E is selected: the secondary is removed.
        apply(&net, &echo_update(&[("pmtu_secondary", "none")]), t2 + 10).unwrap();
        assert_eq!(net.status(true).reason, Reason::Config);
        assert!(net.owner(true, |o| o.echo_state()).is_none());
        assert!(net.owner(true, |o| o.claim_filter()).is_none());

        // SU-3: I selected with readiness pending, then a target change. One
        // fixture at a time: each holds the diagnostics test lock.
        drop(net);
        let net = echo_net(Some(1200));
        let t = net.establish(&ipv4(200, true));
        let (sent, req) = first_request(&net, t);
        assert_eq!(&req[16..20], &TARGET.octets());
        let before = net.status(true);
        assert_eq!(before.tier, Tier::I);
        apply(
            &net,
            &echo_update(&[("pmtu_secondary_target", "10.9.0.3")]),
            sent + 30,
        )
        .unwrap();
        let s = net.status(true);
        assert_eq!((s.state, s.tier), (State::Capability, Tier::E));
        assert_eq!(s.reason, Reason::TargetChanged);
        assert!(s.operational <= before.operational.or(s.operational));
        // The old reply is claim-only now: never evidence.
        host_send(&net, &host_reply(&req), sent + 40);
        assert_eq!(counters(&net).verified, 0);
        // E first: CAP_REQs, then (E failing) readiness to the new target.
        // Every datagram A sends from here on is seen on its way to B.
        let mut now = sent + 40;
        let mut caps = 0usize;
        let next = loop {
            now += 250;
            net.write(true, &ipv4(208, true), now);
            let mut log = |to_a: bool, d: &mut Vec<u8>, _: &mut SocketAddr| {
                if !to_a && d.len() == CAP_REQ_U {
                    caps += 1;
                }
                true
            };
            step_with(&net, now, &mut log);
            if let Some(r) = requests(&net).into_iter().next() {
                break r;
            }
            assert!(now < sent + 300_000, "{:?}", net.status(true));
        };
        assert!(caps >= 1, "E restarted before the secondary");
        assert_eq!(&next[16..20], &TARGET2.octets(), "the resulting target");
        assert_eq!(next.len(), 64, "readiness again");

        // S1-D8 CT-2/CT-3: from an L1-reduced L state, an update restarts E
        // without raising the reported operational size, and a second
        // update keeps it.
        drop(net);
        let net = Net::new(Some(Policy::Preferred), None);
        let t = l1_state(&net);
        apply(
            &net,
            &echo_update(&[("pmtu_secondary_target", "10.9.0.3")]),
            t + 1000,
        )
        .unwrap();
        let lines = net.lines(true, t + 1000);
        assert_eq!(lines["pmtu_state"], "capability");
        assert_eq!(lines["pmtu_operational_u"], "1096", "{:?}", lines);
        apply(
            &net,
            &echo_update(&[("pmtu_secondary_target", "10.9.0.2")]),
            t + 2000,
        )
        .unwrap();
        assert_eq!(net.lines(true, t + 2000)["pmtu_operational_u"], "1096");
        assert_eq!(net.owner(true, |o| o.test_recovery_cap()), 1096);
    }

    /// A reply the target could send for epoch `identifier`: IPv4 echo reply
    /// from `from` to `to`, code 0, sequence 1, the I magic and a payload no
    /// request ever carried.
    fn reserved_reply(from: Ipv4Addr, to: Ipv4Addr, identifier: u16) -> Vec<u8> {
        let mut r = vec![0u8; 60];
        r[0] = 0x45;
        r[2..4].copy_from_slice(&60u16.to_be_bytes());
        r[8] = 64;
        r[9] = 1;
        r[12..16].copy_from_slice(&from.octets());
        r[16..20].copy_from_slice(&to.octets());
        refresh(&mut r);
        r[24..26].copy_from_slice(&identifier.to_be_bytes());
        r[26..28].copy_from_slice(&1u16.to_be_bytes());
        r[28..36].copy_from_slice(b"BTPMTUI1");
        let c = csum(&r[20..]);
        r[22..24].copy_from_slice(&c.to_be_bytes());
        r
    }

    /// The owner's epochs as (generation, identifier) and the claim filter.
    fn epochs_and_filter(net: &Net) -> (Vec<(u64, u16)>, Option<ClaimFilter>) {
        net.owner(true, |o| (o.echo_epochs().unwrap().0, o.claim_filter()))
    }

    /// Section 9.4b A.4 with sections 6.2/6.3 (Device form). A committed
    /// update draws the new adapter epoch at the transition: its
    /// discriminator is reserved at once, while E is selected and before any
    /// tier-I request exists. A reply matching it with no pending request is
    /// consumed as `late`: no evidence, no state change, nothing on A's TUN,
    /// and no echo request goes out. An update that cannot draw its epoch
    /// (ordinary failure, or a partial one: identifier drawn, key not) is
    /// refused before anything changes, the retained previous epoch
    /// included. A disable removes both reservations and the sink at once.
    #[test]
    fn task7_i_update_reserves_new_epoch_before_any_request() {
        // SU-A: E complete on an E-capable peer, then enable the echo.
        let net = Net::new(Some(Policy::Preferred), Some(Policy::Preferred));
        let t = net.establish(&ipv4(200, true));
        let t = super::drive_complete(&net, t);
        let source = net.tun.ipv4.expect("the TUN source");
        apply(
            &net,
            &echo_update(&[
                ("pmtu_secondary", "echo"),
                ("pmtu_secondary_target", "10.9.0.2"),
            ]),
            t + 10,
        )
        .unwrap();
        let s = net.status(true);
        assert_eq!((s.state, s.tier), (State::Capability, Tier::E));
        let (epochs, filter) = epochs_and_filter(&net);
        assert_eq!(epochs.len(), 1);
        assert_eq!(
            epochs[0].0, s.binding.evidence,
            "the new generation's epoch"
        );
        let r = filter.expect("reserved at the commit").reserved[0].unwrap();
        assert_eq!(
            (r.flow.source(), r.flow.target(), r.identifier, r.expires),
            (source.into(), TARGET.into(), epochs[0].1, None)
        );
        assert_eq!(counters(&net).requests, 0, "no tier-I request exists");
        let delivered = net.a.sink.v4.borrow().len();
        host_send(&net, &reserved_reply(TARGET, source, r.identifier), t + 20);
        let c = counters(&net);
        assert_eq!((c.claimed, c.verified, c.requests), (1, 0, 0));
        assert_eq!(c.unmatched(Unmatched::Late), 1, "{:?}", c);
        assert_eq!(net.a.sink.v4.borrow().len(), delivered, "consumed");
        let after = net.status(true);
        assert_eq!(
            (after.state, after.tier, after.confirmed, after.secondary),
            (s.state, s.tier, s.confirmed, s.secondary)
        );
        assert!(requests(&net).is_empty(), "nothing reached B's TUN");

        // SU-C: I selected with a request in flight, then a target change.
        drop(net);
        let net = echo_net(Some(1200));
        let t = net.establish(&ipv4(200, true));
        let (sent, req) = first_request(&net, t);
        let old = identifier(&req);
        let (epochs, _) = epochs_and_filter(&net);
        assert_eq!(epochs.last().unwrap().1, old);
        apply(
            &net,
            &echo_update(&[("pmtu_secondary_target", "10.9.0.3")]),
            sent + 30,
        )
        .unwrap();
        let s = net.status(true);
        assert_eq!((s.state, s.tier), (State::Capability, Tier::E));
        let (epochs, filter) = epochs_and_filter(&net);
        let new = epochs.last().unwrap().1;
        assert_eq!(epochs.last().unwrap().0, s.binding.evidence);
        assert_ne!(new, old);
        let f = filter.unwrap();
        let current = f.reserved[0].unwrap();
        let retained = f.reserved[1].expect("the previous epoch, claim-only");
        assert_eq!((current.identifier, current.expires), (new, None));
        assert_eq!(current.flow.target(), IpAddr::V4(TARGET2));
        assert_eq!(retained.identifier, old);
        // Bounded: min(request deadline, change + 16 s).
        assert!(retained.expires.unwrap() <= sent + 30 + 16_000);
        let requests_before = counters(&net).requests;
        host_send(
            &net,
            &reserved_reply(TARGET2, source_of(&req), new),
            sent + 40,
        );
        let c = counters(&net);
        assert_eq!(c.verified, 0);
        assert_eq!(c.unmatched(Unmatched::Late), 1, "{:?}", c);
        assert_eq!(c.requests, requests_before, "no new tier-I request");
        assert_eq!(net.status(true).tier, Tier::E);

        // Rejected updates: no fresh nonce (budget 0), no identifier (1), or
        // an identifier but no key (2). Nothing changes, the retained epoch
        // included.
        let status = net.status(true);
        for budget in [0usize, 1, 2] {
            net.owner(true, |o| o.test_entropy().set_budget(Some(budget)));
            assert_eq!(
                apply(
                    &net,
                    &echo_update(&[("pmtu_secondary_target", "10.9.0.2")]),
                    sent + 50,
                ),
                Err(ConfigRefusal::Entropy),
                "budget {}",
                budget
            );
            assert_eq!(epochs_and_filter(&net), (epochs.clone(), Some(f)));
            assert_eq!(net.status(true), status);
        }
        net.owner(true, |o| o.test_entropy().set_budget(None));

        // An explicit disable (mask 4): both reservations and the sink go at
        // once; a later reply is ordinary traffic.
        apply(&net, &echo_update(&[("pmtu_secondary", "none")]), sent + 60).unwrap();
        assert!(net.owner(true, |o| o.echo_state()).is_none());
        assert!(net.owner(true, |o| o.claim_filter()).is_none());
        let delivered = net.a.sink.v4.borrow().len();
        host_send(&net, &host_reply(&req), sent + 70);
        assert_eq!(net.a.sink.v4.borrow().len(), delivered + 1, "delivered");
    }

    /// The inner source of an IPv4 request.
    fn source_of(r: &[u8]) -> Ipv4Addr {
        Ipv4Addr::new(r[12], r[13], r[14], r[15])
    }

    /// Drive A (echo toward a silent B, fallback 1300) to L; L1 from a
    /// matched OS report lowers L to 1096 (op = rc). Returns the time.
    fn l1_state(net: &Net) -> u64 {
        l1_state_with(net, echo_settings(Some(1300)))
    }

    fn l1_state_with(net: &Net, settings: PmtuSettings) -> u64 {
        net.hint_owner(true, settings, true, None);
        connect_hinted(net, true, true);
        let mut now = net.establish(&ipv4(200, true));
        while net.status(true).state != State::LocalFallback {
            now += 250;
            net.write(true, &ipv4(208, true), now);
            net.tick(now);
            requests(net);
            assert!(now < 400_000, "{:?}", net.status(true));
        }
        let s = net.status(true);
        assert_eq!(s.operational.map(|u| u.get()), Some(1200), "{:?}", s);
        assert_eq!(s.secondary, SecondaryOutcome::Unreachable);
        let to_b = net.endpoint_of(true);
        let d = ordinary(net, 1152, now);
        net.report(
            true,
            vec![errqueue::ptb_record(to_b, 1128, &d[..64])],
            now + 10,
        );
        let s = net.status(true);
        assert_eq!(s.operational.map(|u| u.get()), Some(1096), "L1: {:?}", s);
        assert_eq!(net.owner(true, |o| o.test_recovery_cap()), 1096);
        now + 10
    }

    /// CT-7a'/7b' (Device form): L1, then a local bound of 1000 (the Device
    /// has no LocalBound producer at this base; the controller event is
    /// injected), then a valid update: the reported operational size stays
    /// 1000. With a bound of 500 the profile is unsupportable: no operational
    /// size, `bootstrap_profile_too_large`, and the carried 500 retained.
    #[test]
    fn uapi_echo_update_retains_local_bound() {
        for (bound, op, reason) in [
            (1000u32, "1000", "target_changed"),
            (500, "none", "bootstrap_profile_too_large"),
        ] {
            let net = Net::new(Some(Policy::Preferred), None);
            let t = l1_state(&net);
            let binding = net.status(true).binding;
            net.owner(true, |o| {
                o.test_event(
                    t + 100,
                    Event::LocalBound {
                        binding,
                        maximum: crate::pmtu::UdpPayloadBytes::new(bound).unwrap(),
                    },
                )
            });
            apply(
                &net,
                &echo_update(&[("pmtu_secondary_target", "10.9.0.3")]),
                t + 1000,
            )
            .unwrap();
            let lines = net.lines(true, t + 1000);
            assert_eq!(lines["pmtu_operational_u"], op, "{}: {:?}", bound, lines);
            assert_eq!(lines["pmtu_reason"], reason, "{}", bound);
            assert_eq!(net.owner(true, |o| o.test_recovery_cap()), bound);
        }
    }

    // ------------------------------------------------ Device behavior (T7-I)

    /// B's host: which target it answers for, an inner segment ceiling
    /// beyond the peer (larger DF requests are dropped), and whether it
    /// answers at all.
    struct Host {
        target: [u8; 4],
        inner_max: Option<usize>,
        answer: bool,
        answered: Vec<usize>,
    }

    impl Host {
        fn tunnel(target: Ipv4Addr) -> Host {
            Host {
                target: target.octets(),
                inner_max: None,
                answer: true,
                answered: Vec::new(),
            }
        }
    }

    /// One step: A's application packet, both ends serviced, every datagram
    /// delivered through per-direction ceilings (U; larger ones vanish with
    /// no ICMP), B's host answering, and the replies delivered the same way.
    fn step_paths(net: &Net, now: u64, fwd: usize, rev: usize, host: &mut Host) {
        net.write(true, &ipv4(208, true), now);
        let mut through = |to_a: bool, d: &mut Vec<u8>, _: &mut SocketAddr| {
            d.len() <= if to_a { rev } else { fwd }
        };
        step_with(net, now, &mut through);
        for r in requests(net) {
            if !host.answer
                || r[16..20] != host.target
                || host.inner_max.is_some_and(|m| r.len() > m)
            {
                continue;
            }
            host.answered.push(r.len());
            net.write(false, &host_reply(&r), now);
        }
        step_with(net, now, &mut through);
    }

    fn run_paths(
        net: &Net,
        from: u64,
        limit: u64,
        fwd: usize,
        rev: usize,
        host: &mut Host,
        done: impl Fn(&Net) -> bool,
    ) -> u64 {
        let mut now = from;
        while !done(net) {
            assert!(
                now < from + limit,
                "{:?} {:?}",
                net.status(true),
                counters(net)
            );
            now += 250;
            step_paths(net, now, fwd, rev, host);
        }
        now
    }

    fn complete(n: &Net) -> bool {
        n.status(true).state == State::Complete
    }

    /// Asymmetry counterexample 1 (contract section 7.4): forward 1500,
    /// reverse 1280. The confirmed U is limited by the reverse direction
    /// (the reply must come back) and is not a forward ceiling; larger
    /// probes' failures set `rr_upper` only.
    #[test]
    fn task7_i_forward_1500_reverse_1280() {
        let (fwd, rev) = (1472usize, 1252usize);
        let net = echo_net(None);
        let t = net.establish(&ipv4(200, true));
        let mut host = Host::tunnel(TARGET);
        run_paths(&net, t, 3_600_000, fwd, rev, &mut host, complete);
        let s = net.status(true);
        let c = s.confirmed.unwrap().get() as usize;
        assert!((1200..=rev).contains(&c), "C {} above the reverse limit", c);
        assert_eq!(s.tier, Tier::I);
        assert_eq!(s.scope, crate::pmtu::Scope::EchoTunnelHost);
        let rr = s.rr_upper.expect("failures above the reverse limit").get() as usize;
        assert!(rr >= c && rr < fwd, "rr_upper {} C {}", rr, c);
        assert_eq!(
            s.upper, None,
            "request/response failures never set the forward upper"
        );
        let lines = net.lines(true, 0);
        assert!(lines["pmtu_reverse_envelope_u"].parse::<usize>().unwrap() <= rev);
    }

    /// Asymmetry counterexample 2: forward 1280, reverse 1500. The search
    /// tracks the forward limit; failures above it set `rr_upper` only.
    #[test]
    fn task7_i_forward_1280_reverse_1500() {
        let (fwd, rev) = (1252usize, 1472usize);
        let net = echo_net(None);
        let t = net.establish(&ipv4(200, true));
        let mut host = Host::tunnel(TARGET);
        run_paths(&net, t, 3_600_000, fwd, rev, &mut host, complete);
        let s = net.status(true);
        let c = s.confirmed.unwrap().get() as usize;
        assert!(c <= fwd && fwd - c <= 8, "C {} vs forward {}", c, fwd);
        assert!(s.rr_upper.is_some());
        assert_eq!(s.upper, None);
    }

    /// Counterexample 3: echo blocked (and every outer ICMP absent): the
    /// secondary is unreachable and preferred falls back to its configured
    /// L; nothing is ever confirmed.
    #[test]
    fn task7_i_echo_blocked_unreachable_falls_back_l() {
        let net = echo_net(Some(1300));
        let t = net.establish(&ipv4(200, true));
        let mut host = Host::tunnel(TARGET);
        host.answer = false;
        run_paths(&net, t, 600_000, 1472, 1472, &mut host, |n| {
            n.status(true).state == State::LocalFallback
        });
        let s = net.status(true);
        assert_eq!(s.secondary, SecondaryOutcome::Unreachable);
        assert_eq!(s.tier, Tier::L);
        assert_eq!(s.confirmed, None);
        assert_eq!(
            s.operational.map(|u| u.get()),
            Some(1200),
            "min(base, 1300)"
        );
        let lines = net.lines(true, 0);
        assert_eq!(lines["pmtu_secondary_state"], "unreachable");
        assert_eq!(counters(&net).requests, 3, "three readiness attempts");
    }

    /// Counterexample 4: outer PTB blocked, echo allowed: I confirms with
    /// no ICMP at all on a 1420 path.
    #[test]
    fn task7_i_outer_ptb_blocked_echo_allowed() {
        let ceiling = 1392usize;
        let net = echo_net(None);
        let t = net.establish(&ipv4(200, true));
        let mut host = Host::tunnel(TARGET);
        run_paths(&net, t, 3_600_000, ceiling, ceiling, &mut host, complete);
        let s = net.status(true);
        let c = s.confirmed.unwrap().get() as usize;
        assert!(c <= ceiling && ceiling - c <= 16, "C {}", c);
        assert_eq!(s.tier, Tier::I);
        assert_eq!(
            s.capability,
            CapabilityOutcome::Unconfirmed,
            "E was unavailable"
        );
    }

    /// Counterexample 5: a target beyond the peer behind an inner segment of
    /// MTU 1000 (larger DF requests dropped there): base 1200 fails, the
    /// floor confirms, and the confirmed U fits the inner segment, scope
    /// `echo_tunnel_plus_path`.
    #[test]
    fn task7_i_beyond_peer_inner_segment_drop() {
        let beyond = Ipv4Addr::new(10, 9, 1, 10);
        let net = Net::new(Some(Policy::Preferred), None);
        net.hint_owner(
            true,
            PmtuSettings {
                secondary: Some(SecondarySettings {
                    target: beyond.into(),
                    scope: SecondaryScope::BeyondPeer,
                    responder: None,
                }),
                ..echo_settings(None)
            },
            false,
            None,
        );
        let t = net.establish(&ipv4(200, true));
        let mut host = Host::tunnel(beyond);
        host.inner_max = Some(1000);
        run_paths(&net, t, 3_600_000, 1472, 1472, &mut host, complete);
        let s = net.status(true);
        let c = s.confirmed.unwrap().get() as usize;
        assert!(c <= 1000 + 32 && c >= 548, "C {}", c);
        assert_eq!(s.scope, crate::pmtu::Scope::EchoTunnelPlusPath);
        assert!(host.answered.iter().all(|l| *l <= 1000));
    }

    /// E first: toward an unchanged peer the three CAP_REQs go out and time
    /// out before any echo request; toward an E-capable peer E confirms and
    /// no echo request is ever sent.
    #[test]
    fn task7_i_e_preferred_then_secondary() {
        let net = echo_net(Some(1200));
        // The first packet brings the session up; every datagram from A is
        // observed from the start.
        net.write(true, &ipv4(200, true), 0);
        let mut now = 0;
        let mut caps = Vec::new();
        let first = loop {
            now += 250;
            net.write(true, &ipv4(208, true), now);
            let mut log = |to_a: bool, d: &mut Vec<u8>, _: &mut SocketAddr| {
                if !to_a && d.len() == CAP_REQ_U {
                    caps.push(now);
                }
                true
            };
            step_with(&net, now, &mut log);
            if !requests(&net).is_empty() {
                break now;
            }
            assert!(now < 200_000);
        };
        assert_eq!(caps.len(), 3, "three CAP_REQs: {:?}", caps);
        assert!(
            first >= caps[2] + 16_000,
            "readiness only after E's terminal failure"
        );
        // E-capable peer: no echo request ever.
        drop(net);
        let net = Net::new(Some(Policy::Preferred), Some(Policy::Preferred));
        net.hint_owner(true, echo_settings(None), false, None);
        let t = net.establish(&ipv4(200, true));
        let mut host = Host::tunnel(TARGET);
        run_paths(&net, t, 600_000, 1472, 1472, &mut host, complete);
        assert_eq!(net.status(true).tier, Tier::E);
        assert!(host.answered.is_empty());
        assert_eq!(counters(&net).requests, 0);
    }

    /// Required is E-only: a secondary is refused at owner creation and by
    /// a section on an existing required owner; nothing changes.
    #[test]
    fn task7_i_required_refuses_secondary() {
        let net = Net::new(Some(Policy::Required), None);
        let to = net.b.addr;
        let required = PmtuSettings {
            policy: Policy::Required,
            ..echo_settings(None)
        };
        assert!(matches!(
            PeerPmtu::new(&net.process, required, &net.amnezia, Some(to)),
            Err(ConfigRefusal::Invalid)
        ));
        let before = net.status(true);
        let r = apply(
            &net,
            &echo_update(&[
                ("pmtu_secondary", "echo"),
                ("pmtu_secondary_target", "10.9.0.2"),
            ]),
            10,
        );
        assert_eq!(r, Err(ConfigRefusal::Invalid));
        assert_eq!(net.status(true), before);
        assert!(net.owner(true, |o| o.echo_state()).is_none());
    }

    /// No downgrade raises a cap: after I completes at C, the path shrinks;
    /// the operational size never exceeds C again and the new confirmation
    /// fits the new path. A secondary update meanwhile raises nothing.
    #[test]
    fn task7_i_downgrade_no_cap_increase() {
        let net = echo_net(None);
        let t = net.establish(&ipv4(200, true));
        let mut host = Host::tunnel(TARGET);
        let t = run_paths(&net, t, 3_600_000, 1472, 1472, &mut host, complete);
        let c = net.status(true).confirmed.unwrap();
        let mut now = t;
        let mut seen_lower = false;
        while now < t + 3_600_000 {
            now += 250;
            step_paths(&net, now, 1252, 1252, &mut host);
            let s = net.status(true);
            assert!(s.operational.map_or(true, |o| o <= c), "{:?}", s);
            if s.confirmed.is_some_and(|x| x.get() <= 1252) && s.state == State::Complete {
                seen_lower = true;
                break;
            }
        }
        assert!(seen_lower, "{:?}", net.status(true));
        let before = net.status(true).operational;
        apply(
            &net,
            &echo_update(&[("pmtu_secondary_scope", "beyond_peer")]),
            now + 10,
        )
        .unwrap();
        assert!(net.status(true).operational <= before);
    }

    /// Branch R (REKEY-R): a rekey while I is selected restarts E with
    /// nothing raised and a new adapter epoch for the new evidence
    /// generation; after E fails again the echo is reselected with a new
    /// demand and readiness repeated.
    #[test]
    #[cfg(feature = "mock-instant")]
    fn task7_i_rekey_branch_r() {
        use mock_instant::thread_local::MockClock;
        let net = echo_net(Some(1200));
        let t = net.establish(&ipv4(200, true));
        let mut host = Host::tunnel(TARGET);
        let t = run_paths(&net, t, 600_000, 1472, 1472, &mut host, |n| {
            n.status(true).secondary == SecondaryOutcome::Ready
        });
        let before = net.status(true);
        assert_eq!(before.tier, Tier::I);
        let readiness_before = host.answered.iter().filter(|l| **l == 64).count();
        MockClock::advance(std::time::Duration::from_secs(125));
        let mut now = t;
        let mut restarted = false;
        loop {
            now += 250;
            step_paths(&net, now, 1472, 1472, &mut host);
            let s = net.status(true);
            if s.binding.session > before.binding.session && !restarted {
                restarted = true;
                assert_eq!(s.tier, Tier::E, "{:?}", s);
                assert!(s.operational <= before.operational);
                // Section 6.2: the new evidence generation has its own epoch
                // and discriminator at once, while E runs; the previous
                // epoch is at most claim-only.
                let (epochs, filter) = epochs_and_filter(&net);
                let (g, id) = *epochs.last().unwrap();
                assert_eq!(g, s.binding.evidence, "{:?}", epochs);
                assert!(epochs.iter().all(|(o, i)| *o == g || *i != id));
                let f = filter.expect("reserved");
                assert_eq!(
                    (
                        f.reserved[0].unwrap().identifier,
                        f.reserved[0].unwrap().expires
                    ),
                    (id, None)
                );
                assert!(f.reserved[1].map_or(true, |r| r.expires.is_some()));
            }
            if restarted && host.answered.iter().filter(|l| **l == 64).count() > readiness_before {
                break;
            }
            assert!(now < t + 300_000, "{:?} {:?}", s, counters(&net));
        }
        assert!(restarted);
    }

    /// Many echo peers share the process initiation authority: in every
    /// one-second window at most the burst plus one second of grants go out
    /// across all owners, and each owner keeps its own pacing.
    #[test]
    fn task7_i_many_peers_share_initiation_budget() {
        let primary = echo_net(Some(1200));
        let mut nets = vec![];
        for _ in 0..11 {
            let n = primary.sibling(Some(Policy::Preferred), None);
            n.hint_owner(true, echo_settings(Some(1200)), false, None);
            nets.push(n);
        }
        let all: Vec<&Net> = std::iter::once(&primary).chain(nets.iter()).collect();
        for n in &all {
            n.write(true, &ipv4(200, true), 0);
        }
        let mut grants: Vec<(u64, usize)> = Vec::new();
        let mut last = vec![0usize; all.len()];
        let mut now = 0;
        while now < 400_000 {
            now += 250;
            for (i, n) in all.iter().enumerate() {
                n.write(true, &ipv4(208, true), now);
                n.tick(now);
                requests(n);
                let k = n.owner(true, |o| o.initiations());
                for _ in last[i]..k {
                    grants.push((now, i));
                }
                last[i] = k;
            }
        }
        assert!(
            all.iter().all(|n| counters(n).requests > 0),
            "every owner reached its echo readiness"
        );
        let worst = grants
            .iter()
            .map(|&(t, _)| grants.iter().filter(|x| x.0 >= t && x.0 < t + 1000).count())
            .max()
            .unwrap();
        assert!(worst <= 20, "{} grants in one second", worst);
        for i in 0..all.len() {
            let times: Vec<u64> = grants.iter().filter(|g| g.1 == i).map(|g| g.0).collect();
            assert!(
                times.windows(2).all(|w| w[1] - w[0] >= 1000),
                "{}: {:?}",
                i,
                times
            );
        }
    }

    /// Retained echo state stays bounded under a flood of claimed packets:
    /// at most two epochs, one sink record and one tracked request; no
    /// retained inner bytes.
    #[test]
    fn task7_i_retained_state_bounded() {
        let net = echo_net(Some(1200));
        let t = net.establish(&ipv4(200, true));
        let (sent, req) = first_request(&net, t);
        let pool = net.process.pool_used();
        let reply = host_reply(&req);
        for i in 0..300u16 {
            let mut junk = reply.clone();
            junk[40 + usize::from(i % 20)] ^= 1;
            junk[22..24].copy_from_slice(&[0, 0]);
            let c = csum(&junk[20..]);
            junk[22..24].copy_from_slice(&c.to_be_bytes());
            host_send(&net, &junk, sent + 1);
            let mut frag = reply[..48].to_vec();
            frag[2..4].copy_from_slice(&48u16.to_be_bytes());
            frag[4..6].copy_from_slice(&i.to_be_bytes());
            frag[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
            refresh(&mut frag);
            host_send(&net, &frag, sent + 1);
            host_send(&net, &reply, sent + 2);
        }
        let (epochs, _, pending, _, c) = state(&net);
        assert!(epochs.unwrap() <= 2);
        assert!(pending);
        assert_eq!(c.claimed, 900);
        assert_eq!(c.verified, 1);
        assert_eq!(net.process.pool_used(), pool);
        assert_eq!(net.owner(true, |o| o.retained_bytes()), 0);
        let f = net.owner(true, |o| o.claim_filter()).unwrap();
        assert_eq!(f.reserved.iter().flatten().count(), 1);
    }

    /// With no secondary configured, primary E is unchanged: the search
    /// completes on the open path, no echo request or claim exists, and the
    /// only echo status line is `pmtu_secondary=none`.
    #[test]
    fn task7_i_e_regression_unchanged() {
        let net = Net::new(Some(Policy::Preferred), Some(Policy::Preferred));
        let t = net.establish(&ipv4(200, true));
        super::drive_complete(&net, t);
        let s = net.status(true);
        assert_eq!((s.tier, s.secondary_generation), (Tier::E, 0));
        assert!(requests(&net).is_empty());
        assert!(net.owner(true, |o| o.echo_state()).is_none());
        assert!(net.owner(true, |o| o.claim_filter()).is_none());
        let lines = net.lines(true, t);
        let echo: Vec<_> = lines
            .keys()
            .filter(|k| k.contains("secondary") || k.contains("claimed") || k.contains("rr_upper"))
            .collect();
        assert_eq!(echo, vec!["pmtu_secondary"], "{:?}", echo);
        assert_eq!(lines["pmtu_secondary"], "none");
    }
    // ------------------------------------------------ stage 7.R, responder

    mod responder {
        //! The tier-R adapter through the same owner entry points. A has a
        //! configured responder toward a legacy B; the service behind B's
        //! TUN is `pmtu::responder::tests::Service`, written from section 8
        //! alone. It verifies a request before it answers, and its ACK
        //! returns through B's own tunnel. A confirmation is A's matcher
        //! accepting that ACK, never the service having accepted a request.

        use super::*;
        use crate::pmtu::responder::tests::{udp_packet, Service};
        use std::convert::TryInto;
        use std::io::Write;

        const PORT: u16 = 4797;
        /// Disposable test credentials: (key identifier, secret).
        const OLD: (u32, [u8; 32]) = (7, [0x21; 32]);
        const NEW: (u32, [u8; 32]) = (8, [0x43; 32]);

        fn hex(b: &[u8]) -> String {
            b.iter().map(|x| format!("{:02x}", x)).collect()
        }

        fn service(c: (u32, [u8; 32])) -> Service {
            Service::new(c.0, &c.1)
        }

        /// The section lines naming a responder credential, plus `more`.
        fn update(c: Option<(u32, [u8; 32])>, more: &[(&str, &str)]) -> PmtuUpdate {
            let mut u = echo_update(more);
            if let Some((id, secret)) = c {
                for (k, v) in [
                    ("pmtu_secondary_key_id", id.to_string()),
                    ("pmtu_secondary_secret", hex(&secret)),
                ] {
                    assert_eq!(u.parse(k, &v), Some(Ok(())), "{}", k);
                }
            }
            u
        }

        /// Settings with a responder at `target`, as the UAPI builds them.
        fn responder_settings(
            target: Ipv4Addr,
            scope: &str,
            fallback: Option<u32>,
        ) -> PmtuSettings {
            update(
                Some(OLD),
                &[
                    ("pmtu_secondary", "responder"),
                    ("pmtu_secondary_target", &target.to_string()),
                    ("pmtu_secondary_port", "4797"),
                    ("pmtu_secondary_scope", scope),
                ],
            )
            .apply(PmtuSettings {
                policy: Policy::Preferred,
                fallback_u: fallback,
                ..PmtuSettings::default()
            })
            .unwrap()
        }

        /// A with a responder at B's TUN address toward legacy B.
        fn responder_net(fallback: Option<u32>) -> Net {
            let net = Net::new(Some(Policy::Preferred), None);
            net.hint_owner(
                true,
                responder_settings(TARGET, "tunnel_host", fallback),
                false,
                None,
            );
            net
        }

        /// Responder requests that reached B's TUN since the last call.
        fn probes(net: &Net) -> Vec<Vec<u8>> {
            net.b
                .sink
                .v4
                .borrow_mut()
                .drain(..)
                .filter(|p| p.len() >= 172 && p[9] == 17 && p[28..36] == *b"BTPMTUR1")
                .collect()
        }

        fn key_id(r: &[u8]) -> u32 {
            u32::from_le_bytes(r[40..44].try_into().unwrap())
        }

        fn sequence(r: &[u8]) -> u64 {
            u64::from_le_bytes(r[76..84].try_into().unwrap())
        }

        fn client_port(r: &[u8]) -> u16 {
            u16::from_be_bytes([r[20], r[21]])
        }

        /// Run A with application traffic until B's TUN sees a request.
        fn first_probe(net: &Net, from: u64) -> (u64, Vec<u8>) {
            let mut now = from;
            loop {
                assert!(
                    now < from + 300_000,
                    "no responder request: {:?}",
                    net.status(true)
                );
                now += 250;
                net.write(true, &ipv4(208, true), now);
                net.tick(now);
                if let Some(r) = probes(net).into_iter().next() {
                    return (now, r);
                }
            }
        }

        /// The service host behind B: its credentials, its address, and what
        /// it saw. `reverse` logs every datagram toward A while an ACK is on
        /// its way, dropped ones included.
        struct Host {
            services: Vec<Service>,
            target: [u8; 4],
            inner_max: Option<usize>,
            requests: Vec<usize>,
            answered: Vec<(usize, u32)>,
            reverse: Vec<usize>,
        }

        impl Host {
            fn new(target: Ipv4Addr, services: Vec<Service>) -> Host {
                Host {
                    services,
                    target: target.octets(),
                    inner_max: None,
                    requests: Vec::new(),
                    answered: Vec::new(),
                    reverse: Vec::new(),
                }
            }
        }

        fn step(net: &Net, now: u64, fwd: usize, rev: usize, host: &mut Host) {
            net.write(true, &ipv4(208, true), now);
            let mut through = |to_a: bool, d: &mut Vec<u8>, _: &mut SocketAddr| {
                d.len() <= if to_a { rev } else { fwd }
            };
            step_with(net, now, &mut through);
            let mut sent = false;
            for r in probes(net) {
                if host.inner_max.is_some_and(|m| r.len() > m) {
                    continue;
                }
                host.requests.push(r.len());
                assert_eq!(r[16..20], host.target);
                assert_eq!([r[22], r[23]], PORT.to_be_bytes());
                if let Some(ack) = host.services.iter().find_map(|s| s.reply(&r)) {
                    host.answered.push((r.len(), key_id(&r)));
                    assert_eq!(ack.len(), 172, "one 144-byte ACK");
                    net.write(false, &ack, now);
                    sent = true;
                }
            }
            let reverse = &mut host.reverse;
            let mut through = |to_a: bool, d: &mut Vec<u8>, _: &mut SocketAddr| {
                if to_a && sent {
                    reverse.push(d.len());
                }
                d.len() <= if to_a { rev } else { fwd }
            };
            step_with(net, now, &mut through);
        }

        fn run(
            net: &Net,
            from: u64,
            limit: u64,
            fwd: usize,
            rev: usize,
            host: &mut Host,
            done: impl Fn(&Net) -> bool,
        ) -> u64 {
            let mut now = from;
            while !done(net) {
                assert!(
                    now < from + limit,
                    "{:?} {:?}",
                    net.status(true),
                    counters(net)
                );
                now += 250;
                step(net, now, fwd, rev, host);
            }
            now
        }

        /// Asymmetry 1 (contract section 7.4 for R): forward 1500, reverse
        /// 1280. The 144-byte ACK fits the reverse path, so the confirmation
        /// follows the forward limit.
        #[test]
        fn task7_r_forward_1500_reverse_1280() {
            let (fwd, rev) = (1472usize, 1252usize);
            let net = responder_net(None);
            let t = net.establish(&ipv4(200, true));
            let mut host = Host::new(TARGET, vec![service(OLD)]);
            run(&net, t, 3_600_000, fwd, rev, &mut host, complete);
            let s = net.status(true);
            let c = s.confirmed.unwrap().get() as usize;
            assert!(c <= fwd && c > rev && fwd - c <= 8, "C {}", c);
            assert_eq!(s.tier, Tier::R);
            assert_eq!(s.scope, crate::pmtu::Scope::ResponderTunnelHost);
            assert_eq!(s.upper, None);
            assert_eq!(host.reverse.iter().max(), Some(&208), "172 padded, sealed");
            let lines = net.lines(true, 0);
            assert_eq!(lines["pmtu_tier"], "r");
            assert_eq!(lines["pmtu_scope"], "responder_tunnel_host");
            assert_eq!(lines["pmtu_observed_u"], "none", "never `observed`");
        }

        /// Asymmetry 2: forward 1280, reverse 1500. The search ends at the
        /// forward limit; failures above it set `rr_upper` only.
        #[test]
        fn task7_r_forward_1280_reverse_1500() {
            let (fwd, rev) = (1252usize, 1472usize);
            let net = responder_net(None);
            let t = net.establish(&ipv4(200, true));
            let mut host = Host::new(TARGET, vec![service(OLD)]);
            run(&net, t, 3_600_000, fwd, rev, &mut host, complete);
            let s = net.status(true);
            let c = s.confirmed.unwrap().get() as usize;
            assert!(c <= fwd && fwd - c <= 8, "C {} vs forward {}", c, fwd);
            assert!(s.rr_upper.is_some_and(|u| u.get() as usize > c));
            assert_eq!(s.upper, None);
        }

        /// No service, or one that holds another secret under the same key
        /// identifier: three readiness attempts, `unreachable`, the
        /// configured L. Requests reaching the host confirm nothing.
        #[test]
        fn task7_r_no_service_unconfirmed() {
            for services in [
                vec![],
                vec![service((OLD.0, NEW.1))],
                vec![service((NEW.0, OLD.1))],
            ] {
                let net = responder_net(Some(1300));
                let t = net.establish(&ipv4(200, true));
                let mut host = Host::new(TARGET, services);
                run(&net, t, 600_000, 1472, 1472, &mut host, |n| {
                    n.status(true).state == State::LocalFallback
                });
                let s = net.status(true);
                assert_eq!(s.secondary, SecondaryOutcome::Unreachable);
                assert_eq!((s.tier, s.confirmed), (Tier::L, None));
                assert_eq!(s.operational.map(|u| u.get()), Some(1200));
                assert_eq!(net.lines(true, 0)["pmtu_secondary_state"], "unreachable");
                assert_eq!(counters(&net).requests, 3);
                assert_eq!(host.requests, vec![176; 3], "L of U 208, delivered");
                assert!(host.answered.is_empty());
                assert_eq!(counters(&net).claimed, 0);
            }
        }

        /// A service beyond the peer behind an inner segment of MTU 1000:
        /// base 1200 fails, the floor confirms, and the confirmed size fits
        /// the segment; scope `responder_tunnel_plus_path`.
        #[test]
        fn task7_r_beyond_peer_scope() {
            let beyond = Ipv4Addr::new(10, 9, 1, 10);
            let net = Net::new(Some(Policy::Preferred), None);
            let set = responder_settings(beyond, "beyond_peer", None);
            net.hint_owner(true, set, false, None);
            let t = net.establish(&ipv4(200, true));
            let mut host = Host::new(beyond, vec![service(OLD)]);
            host.inner_max = Some(1000);
            run(&net, t, 3_600_000, 1472, 1472, &mut host, complete);
            let s = net.status(true);
            let c = s.confirmed.unwrap().get();
            assert!((548..=1032).contains(&c), "C {}", c);
            assert_eq!(s.scope, crate::pmtu::Scope::ResponderTunnelPlusPath);
        }

        /// Section 8.7 rotation: the service learns the new key, the client
        /// switches (one transition, reason 24, no raise, E first), the
        /// service forgets the old one. The old request's ACK, valid under
        /// the old key, is no evidence after the switch.
        #[test]
        fn task7_r_rotation() {
            let net = responder_net(Some(1200));
            let t = net.establish(&ipv4(200, true));
            let mut host = Host::new(TARGET, vec![service(OLD)]);
            let ready = |n: &Net| n.status(true).confirmed.is_some();
            let t = run(&net, t, 600_000, 1472, 1472, &mut host, ready);
            assert!(host.answered.iter().all(|(_, k)| *k == OLD.0));
            // One more request of the old credential, not answered yet.
            let (t, req) = first_probe(&net, t);
            let before = net.status(true);
            host.services.push(service(NEW));
            apply(&net, &update(Some(NEW), &[]), t + 10).unwrap();
            let s = net.status(true);
            assert_eq!(s.reason, Reason::CredentialChanged);
            assert_eq!((s.state, s.tier), (State::Capability, Tier::E));
            assert_eq!(s.secondary_generation, before.secondary_generation + 1);
            assert_eq!(s.binding.evidence, before.binding.evidence + 1);
            assert_eq!(s.confirmed, None);
            assert!(s.operational.unwrap() <= before.operational.unwrap());
            assert_eq!(net.lines(true, t + 10)["pmtu_secondary_key_id"], "8");
            let verified = counters(&net).verified;
            host_send(&net, &service(OLD).reply(&req).unwrap(), t + 20);
            let c = counters(&net);
            assert_eq!(c.verified, verified, "the old credential's ACK");
            assert_eq!(net.status(true).confirmed, None);
            // The old key is removed at the service; the new one confirms.
            host.services.remove(0);
            host.answered.clear();
            run(&net, t + 20, 900_000, 1472, 1472, &mut host, ready);
            assert_eq!(net.status(true).tier, Tier::R);
            assert_eq!(host.answered[0], (176, NEW.0), "readiness again");
            assert!(host.answered.iter().all(|(_, k)| *k == NEW.0));
        }

        /// A configured responder changes nothing for an E-capable peer: E
        /// completes as without one and no responder request exists.
        #[test]
        fn task7_r_e_regression_unchanged() {
            let outcome = |with: bool| {
                let net = Net::new(Some(Policy::Preferred), Some(Policy::Preferred));
                let set = match with {
                    true => responder_settings(TARGET, "tunnel_host", None),
                    false => PmtuSettings {
                        policy: Policy::Preferred,
                        ..PmtuSettings::default()
                    },
                };
                net.hint_owner(true, set, false, None);
                let t = net.establish(&ipv4(200, true));
                let mut host = Host::new(TARGET, vec![service(OLD)]);
                run(&net, t, 600_000, 1392, 1392, &mut host, complete);
                assert!(host.requests.is_empty());
                if with {
                    assert_eq!(counters(&net).requests, 0);
                }
                let s = net.status(true);
                (s.tier, s.confirmed, s.operational, s.upper, s.scope)
            };
            let with = outcome(true);
            assert_eq!(with.0, Tier::E);
            assert_eq!(with, outcome(false));
        }

        /// Required is E-only for a responder too.
        #[test]
        fn task7_r_required_refuses_secondary() {
            let net = Net::new(Some(Policy::Required), None);
            let required = PmtuSettings {
                policy: Policy::Required,
                ..responder_settings(TARGET, "tunnel_host", None)
            };
            assert!(matches!(
                PeerPmtu::new(&net.process, required, &net.amnezia, Some(net.b.addr)),
                Err(ConfigRefusal::Invalid)
            ));
            let before = net.status(true);
            let r = apply(&net, &enable(OLD, TARGET), 10);
            assert_eq!(r, Err(ConfigRefusal::Invalid));
            assert_eq!(net.status(true), before);
            assert!(net.owner(true, |o| o.echo_state()).is_none());
        }

        /// A section that enables a responder at `target`.
        fn enable(c: (u32, [u8; 32]), target: Ipv4Addr) -> PmtuUpdate {
            update(
                Some(c),
                &[
                    ("pmtu_secondary", "responder"),
                    ("pmtu_secondary_target", &target.to_string()),
                    ("pmtu_secondary_port", "4797"),
                    ("pmtu_secondary_scope", "tunnel_host"),
                ],
            )
        }

        /// SU-2, SU-3R and SU-4 (Device form), the CT-4 no-raise value and
        /// CT-7a'/7b' with a responder: every update restarts E once with its
        /// own reason, and raises nothing.
        #[test]
        fn uapi_responder_update_follows_e_first() {
            // SU-2: E complete, the responder configured and not selected.
            for (c, more, reason) in [
                (NEW, vec![], Reason::CredentialChanged),
                (
                    NEW,
                    vec![("pmtu_secondary_target", "10.9.0.3")],
                    Reason::TargetChanged,
                ),
            ] {
                let net = Net::new(Some(Policy::Preferred), Some(Policy::Preferred));
                net.hint_owner(
                    true,
                    responder_settings(TARGET, "tunnel_host", None),
                    false,
                    None,
                );
                let t = net.establish(&ipv4(200, true));
                let t = super::super::drive_complete(&net, t);
                let before = net.status(true);
                apply(&net, &update(Some(c), &more), t + 10).unwrap();
                let s = net.status(true);
                assert_eq!((s.state, s.tier), (State::Capability, Tier::E));
                assert_eq!(s.reason, reason);
                assert_eq!(s.secondary_generation, before.secondary_generation + 1);
                assert_eq!(s.binding.evidence, before.binding.evidence + 1);
                assert!(s.operational <= before.operational);
                super::super::drive_complete(&net, t + 10);
                assert_eq!(net.status(true).tier, Tier::E);
                assert_eq!(counters(&net).requests, 0, "never a selection");
            }

            // SU-3R: readiness pending; target and credential change together.
            let net = responder_net(Some(1200));
            let t = net.establish(&ipv4(200, true));
            let (sent, req) = first_probe(&net, t);
            assert_eq!((req.len(), key_id(&req)), (176, OLD.0));
            let before = net.status(true);
            assert_eq!(before.tier, Tier::R);
            // Without a new credential the target stays (section 8.7), and
            // the credential in use, named again, is not a new one.
            for c in [None, Some(OLD)] {
                assert_eq!(
                    apply(
                        &net,
                        &update(c, &[("pmtu_secondary_target", "10.9.0.3")]),
                        sent + 20
                    ),
                    Err(ConfigRefusal::Invalid)
                );
                assert_eq!(net.status(true), before);
            }
            apply(
                &net,
                &update(Some(NEW), &[("pmtu_secondary_target", "10.9.0.3")]),
                sent + 30,
            )
            .unwrap();
            let s = net.status(true);
            assert_eq!((s.state, s.tier), (State::Capability, Tier::E));
            assert_eq!(s.reason, Reason::TargetChanged, "23, once");
            assert_eq!(s.secondary_generation, before.secondary_generation + 1);
            assert_eq!(s.binding.evidence, before.binding.evidence + 1);
            host_send(&net, &service(OLD).reply(&req).unwrap(), sent + 40);
            assert_eq!(counters(&net).verified, 0);
            let mut caps = 0;
            let mut now = sent + 40;
            let next = loop {
                now += 250;
                net.write(true, &ipv4(208, true), now);
                let mut log = |to_a: bool, d: &mut Vec<u8>, _: &mut SocketAddr| {
                    caps += usize::from(!to_a && d.len() == CAP_REQ_U);
                    true
                };
                step_with(&net, now, &mut log);
                if let Some(r) = probes(&net).into_iter().next() {
                    break r;
                }
                assert!(now < sent + 300_000, "{:?}", net.status(true));
            };
            assert!(caps >= 1, "E restarted first");
            assert_eq!(next[16..20], TARGET2.octets());
            assert_eq!((next.len(), key_id(&next)), (176, NEW.0));
            drop(net);

            // SU-4: a probe pending, then disable. Everything the responder
            // reserved is gone at once; the ACK is ordinary traffic.
            let net = responder_net(None);
            let t = net.establish(&ipv4(200, true));
            let mut host = Host::new(TARGET, vec![service(OLD)]);
            let t = run(&net, t, 600_000, 1472, 1472, &mut host, |n| {
                n.status(true).confirmed.is_some()
            });
            let (sent, req) = first_probe(&net, t);
            let before = net.status(true);
            apply(&net, &echo_update(&[("pmtu_secondary", "none")]), sent + 10).unwrap();
            let s = net.status(true);
            assert_eq!((s.state, s.tier), (State::Capability, Tier::E));
            assert_eq!(s.reason, Reason::Config);
            assert!(s.operational.unwrap() <= before.operational.unwrap());
            assert!(net.owner(true, |o| o.echo_state()).is_none());
            assert!(net.owner(true, |o| o.claim_filter()).is_none());
            let delivered = net.a.sink.v4.borrow().len();
            host_send(&net, &service(OLD).reply(&req).unwrap(), sent + 20);
            assert_eq!(net.a.sink.v4.borrow().len(), delivered + 1);
            drop(net);

            // CT-4, CT-7a', CT-7b': from the L1-lowered 1096, and a local
            // bound of 1000 or 500, each update keeps the reported size.
            for (bound, op) in [(None, "1096"), (Some(1000), "1000"), (Some(500), "none")] {
                for u in [
                    enable(NEW, TARGET),
                    enable(NEW, TARGET2),
                    echo_update(&[("pmtu_secondary", "none")]),
                ] {
                    let net = Net::new(Some(Policy::Preferred), None);
                    let t = l1_state(&net);
                    if let Some(b) = bound {
                        let binding = net.status(true).binding;
                        net.owner(true, |o| {
                            o.test_event(
                                t + 100,
                                Event::LocalBound {
                                    binding,
                                    maximum: crate::pmtu::UdpPayloadBytes::new(b).unwrap(),
                                },
                            )
                        });
                    }
                    apply(&net, &u, t + 1000).unwrap();
                    let lines = net.lines(true, t + 1000);
                    assert_eq!(lines["pmtu_operational_u"], op, "{:?}", lines);
                    if bound == Some(500) {
                        assert_eq!(lines["pmtu_reason"], "bootstrap_profile_too_large");
                    }
                    assert_eq!(
                        net.owner(true, |o| o.test_recovery_cap()),
                        bound.unwrap_or(1096)
                    );
                }
            }
        }

        /// CT-7a'/7b' with the responder itself configured before L1 and a
        /// credential-only, then a target-and-credential update.
        #[test]
        fn uapi_responder_update_retains_local_bound() {
            for (bound, op, reason) in [
                (1000u32, "1000", None),
                (500, "none", Some("bootstrap_profile_too_large")),
            ] {
                for (more, own) in [
                    (vec![], "credential_changed"),
                    (
                        vec![("pmtu_secondary_target", "10.9.0.3")],
                        "target_changed",
                    ),
                ] {
                    let net = Net::new(Some(Policy::Preferred), None);
                    let t =
                        l1_state_with(&net, responder_settings(TARGET, "tunnel_host", Some(1300)));
                    let binding = net.status(true).binding;
                    net.owner(true, |o| {
                        o.test_event(
                            t + 100,
                            Event::LocalBound {
                                binding,
                                maximum: crate::pmtu::UdpPayloadBytes::new(bound).unwrap(),
                            },
                        )
                    });
                    apply(&net, &update(Some(NEW), &more), t + 1000).unwrap();
                    let lines = net.lines(true, t + 1000);
                    assert_eq!(lines["pmtu_operational_u"], op, "{:?}", lines);
                    assert_eq!(lines["pmtu_reason"], reason.unwrap_or(own));
                    assert_eq!(net.owner(true, |o| o.test_recovery_cap()), bound);
                }
            }
        }

        /// I to R and back, with a request in flight each way: one restart
        /// of E, no raise, the other tier's request is claim-only until its
        /// bound, and the new tier runs after E's terminal failure.
        #[test]
        fn task7_r_switches_with_echo_both_ways() {
            // I in flight -> R.
            let net = echo_net(Some(1200));
            let t = net.establish(&ipv4(200, true));
            let (sent, req) = first_request(&net, t);
            let before = net.status(true);
            apply(&net, &enable(OLD, TARGET), sent + 10).unwrap();
            let s = net.status(true);
            assert_eq!((s.state, s.tier), (State::Capability, Tier::E));
            assert_eq!(s.reason, Reason::TargetChanged);
            assert_eq!(s.secondary_generation, before.secondary_generation + 1);
            assert!(s.operational.unwrap() <= before.operational.unwrap());
            let f = net.owner(true, |o| o.claim_filter()).unwrap();
            assert!(f.acks[0].is_some() && f.acks[1].is_none());
            let old = f.reserved[1].expect("the echo epoch, claim-only");
            assert_eq!(old.identifier, identifier(&req));
            assert_eq!(f.reserved[0], None);
            let until = old.expires.unwrap();
            assert!(until <= sent + 10 + 16_000 && until > sent + 10);
            let delivered = net.a.sink.v4.borrow().len();
            host_send(&net, &host_reply(&req), sent + 20);
            assert_eq!(net.a.sink.v4.borrow().len(), delivered, "claimed");
            assert_eq!(counters(&net).verified, 0);
            let (t, req) = first_probe(&net, sent + 20);
            assert_eq!(req.len(), 176, "readiness of the new tier");
            assert!(net.owner(true, |o| o.claim_filter()).unwrap().reserved[1].is_none());
            host_send(&net, &service(OLD).reply(&req).unwrap(), t + 10);
            assert_eq!(net.status(true).secondary, SecondaryOutcome::Ready);

            // R with a probe in flight -> I. A tier change names its target.
            let (sent, req) = first_probe(&net, t + 10);
            assert_eq!(
                apply(&net, &echo_update(&[("pmtu_secondary", "echo")]), sent + 5),
                Err(ConfigRefusal::Invalid)
            );
            let port = client_port(&req);
            apply(
                &net,
                &echo_update(&[
                    ("pmtu_secondary", "echo"),
                    ("pmtu_secondary_target", "10.9.0.2"),
                ]),
                sent + 10,
            )
            .unwrap();
            let lines = net.lines(true, sent + 10);
            assert_eq!(lines["pmtu_secondary"], "echo");
            assert_eq!(
                lines["pmtu_secondary_scope"], "beyond_peer",
                "not inherited"
            );
            assert!(!lines.contains_key("pmtu_secondary_key_id"));
            let f = net.owner(true, |o| o.claim_filter()).unwrap();
            assert!(f.reserved[0].is_some());
            assert_eq!(f.acks[1].unwrap().client_port, port);
            let verified = counters(&net).verified;
            host_send(&net, &service(OLD).reply(&req).unwrap(), sent + 20);
            assert_eq!(counters(&net).verified, verified);
            let (t, req) = first_request(&net, sent + 20);
            host_send(&net, &host_reply(&req), t + 10);
            assert_eq!(net.status(true).secondary, SecondaryOutcome::Ready);
        }

        /// Section 9.4b A.4 for a responder: the new epoch's port is
        /// reserved at the commit, before any request; an unsolicited ACK to
        /// it is consumed as `late`; an update that cannot draw its epoch
        /// changes nothing.
        #[test]
        fn task7_r_update_reserves_new_epoch_before_any_request() {
            let net = Net::new(Some(Policy::Preferred), Some(Policy::Preferred));
            let t = net.establish(&ipv4(200, true));
            let t = super::super::drive_complete(&net, t);
            apply(&net, &enable(OLD, TARGET), t + 10).unwrap();
            let s = net.status(true);
            let (epochs, filter) = epochs_and_filter(&net);
            assert_eq!(epochs.len(), 1);
            assert_eq!(epochs[0].0, s.binding.evidence);
            let r = filter.unwrap().acks[0].unwrap();
            assert_eq!((r.client_port, r.expires), (epochs[0].1, None));
            assert!(r.client_port >= 49152);
            let mut ack = vec![0u8; 144];
            ack[..8].copy_from_slice(b"BTPMTUR1");
            ack[8..12].copy_from_slice(&[1, 2, 80, 0]);
            let mut like = ipv4(20, true);
            like[12..16].copy_from_slice(&TARGET.octets());
            like[16..20].copy_from_slice(&[10, 9, 0, 1]);
            let delivered = net.a.sink.v4.borrow().len();
            let forged = udp_packet(&like, false, PORT, r.client_port, &ack);
            host_send(&net, &forged, t + 20);
            let c = counters(&net);
            assert_eq!((c.claimed, c.verified, c.requests), (1, 0, 0));
            assert_eq!(c.unmatched(Unmatched::Late), 1);
            assert_eq!(net.a.sink.v4.borrow().len(), delivered);
            // Any other UDP packet from the service host is the user's.
            let user = udp_packet(&like, false, PORT, r.client_port, b"hello");
            host_send(&net, &user, t + 25);
            assert_eq!(net.a.sink.v4.borrow().len(), delivered + 1);
            assert_eq!(counters(&net).claimed, 1);
            let status = net.status(true);
            // No nonce; no port; a port and no client epoch.
            for budget in [0usize, 1, 2] {
                net.owner(true, |o| o.test_entropy().set_budget(Some(budget)));
                assert_eq!(
                    apply(&net, &update(Some(NEW), &[]), t + 30),
                    Err(ConfigRefusal::Entropy)
                );
                assert_eq!(epochs_and_filter(&net), (epochs.clone(), filter));
                assert_eq!(net.status(true), status);
            }
            net.owner(true, |o| o.test_entropy().set_budget(None));
        }

        /// Matching at the Device: a repeated ACK is `duplicate`, one at the
        /// deadline is `late`, one for an earlier attempt is `late`, a
        /// wrongly tagged one is `ack_tag`. The status line names only the
        /// reasons of its tier.
        #[test]
        fn responder_duplicate_ack() {
            let net = responder_net(Some(1200));
            let t = net.establish(&ipv4(200, true));
            let (sent, req) = first_probe(&net, t);
            let ack = service(OLD).reply(&req).unwrap();
            let mut bad = ack[28..].to_vec();
            bad[143] ^= 1;
            let bad = udp_packet(&ack, false, PORT, client_port(&req), &bad);
            host_send(&net, &bad, sent + 5);
            assert_eq!(counters(&net).unmatched(Unmatched::AckTag), 1);
            assert_eq!(counters(&net).verified, 0);
            host_send(&net, &ack, sent + 10);
            host_send(&net, &ack, sent + 20);
            let c = counters(&net);
            assert_eq!((c.claimed, c.verified), (3, 1));
            assert_eq!(c.unmatched(Unmatched::Duplicate), 1);
            assert_eq!(net.status(true).secondary, SecondaryOutcome::Ready);
            assert!(net
                .a
                .sink
                .v4
                .borrow()
                .iter()
                .all(|p| p[20..22] != [0x12, 0xbd]));
            let line = net.lines(true, sent + 20)["pmtu_claimed_unmatched"].clone();
            assert!(line.contains("ack_tag:1") && line.contains("duplicate:1"));
            assert!(
                !line.contains("filler") && !line.contains("icmp"),
                "{}",
                line
            );
            drop(net);

            for (offset, evidence) in [(16_000u64, false), (15_999, true)] {
                let net = responder_net(Some(1200));
                let t = net.establish(&ipv4(200, true));
                let (sent, req) = first_probe(&net, t);
                host_send(&net, &service(OLD).reply(&req).unwrap(), sent + offset);
                let c = counters(&net);
                assert_eq!(c.verified, u64::from(evidence));
                assert_eq!(c.unmatched(Unmatched::Late), u64::from(!evidence));
            }

            let net = responder_net(Some(1200));
            let t = net.establish(&ipv4(200, true));
            let (sent, first) = first_probe(&net, t);
            let (now, second) = first_probe(&net, sent);
            assert!(sequence(&second) > sequence(&first));
            assert_ne!(first[60..76], second[60..76], "a fresh nonce");
            host_send(&net, &service(OLD).reply(&first).unwrap(), now + 10);
            assert_eq!(counters(&net).unmatched(Unmatched::Late), 1);
            assert_eq!(counters(&net).verified, 0);
            host_send(&net, &service(OLD).reply(&second).unwrap(), now + 20);
            assert_eq!(counters(&net).verified, 1);
        }

        /// A UDP packet too short for the ACK discriminator reaches the TUN,
        /// whatever its IP packet holds behind it, and so does every part of
        /// a fragmented one: nothing is claimed and no sink appears. With the
        /// discriminator declared both are consumed, a sink follows the first
        /// fragment, and the request keeps waiting for its real ACK.
        #[test]
        fn responder_short_udp_reaches_the_tun() {
            let net = responder_net(Some(1200));
            let t = net.establish(&ipv4(200, true));
            let (sent, req) = first_probe(&net, t);
            let ack = service(OLD).reply(&req).unwrap();
            let sink = || state(&net).1;
            let delivered = || net.a.sink.v4.borrow().len();
            let declaring = |len: u16| {
                let mut x = ack.clone();
                x[24..26].copy_from_slice(&len.to_be_bytes());
                x[26..28].copy_from_slice(&[0, 0]);
                x
            };
            let part = |len: u16, from: usize, to: usize, id: u16| {
                let x = declaring(len);
                let mut f = x[..20].to_vec();
                f.extend_from_slice(&x[20 + from..20 + to]);
                let more = if to < 152 { 0x2000 } else { 0 };
                let at = (from / 8) as u16 | more;
                f[2..4].copy_from_slice(&((20 + to - from) as u16).to_be_bytes());
                f[4..6].copy_from_slice(&id.to_be_bytes());
                f[6..8].copy_from_slice(&at.to_be_bytes());
                f[10..12].copy_from_slice(&[0, 0]);
                let c = checksum(&f[..20]);
                f[10..12].copy_from_slice(&c.to_be_bytes());
                f
            };
            let n = delivered();
            for (i, len) in [8u16, 16, 17].iter().copied().enumerate() {
                let x = declaring(len);
                host_send(&net, &x, sent + 1);
                assert_eq!(net.a.sink.v4.borrow().last(), Some(&x), "declared {}", len);
                let id = 0x100 + i as u16;
                for f in [part(len, 0, 24, id), part(len, 24, 152, id)] {
                    host_send(&net, &f, sent + 2);
                    assert_eq!(net.a.sink.v4.borrow().last(), Some(&f), "part of {}", len);
                    assert!(!sink(), "no sink for {}", len);
                }
            }
            assert_eq!(delivered(), n + 9);
            assert_eq!((counters(&net).claimed, counters(&net).verified), (0, 0));

            host_send(&net, &declaring(18), sent + 3);
            assert_eq!(counters(&net).unmatched(Unmatched::Udp), 1);
            assert!(!sink());
            host_send(&net, &part(152, 0, 24, 0x200), sent + 4);
            assert!(sink(), "a complete discriminator of a longer datagram");
            host_send(&net, &part(152, 24, 152, 0x200), sent + 5);
            let c = counters(&net);
            assert_eq!((c.claimed, c.verified), (3, 0));
            assert_eq!(c.unmatched(Unmatched::Fragment), 2);
            assert_eq!(delivered(), n + 9);

            host_send(&net, &ack, sent + 6);
            let c = counters(&net);
            assert_eq!((c.claimed, c.verified), (4, 1));
            assert_eq!(delivered(), n + 9);
        }

        /// A claimed ACK from an address the peer no longer owns stops the
        /// adapter (`target_not_routed`); naming the responder again once
        /// it is routed restarts it, with the credential it already has.
        #[test]
        fn task7_r_drift_stops_and_reentry() {
            let net = responder_net(Some(1200));
            let t = net.establish(&ipv4(200, true));
            let (sent, req) = first_probe(&net, t);
            let before = net.status(true).operational;
            net.disowned.set(Some(TARGET.into()));
            host_send(&net, &service(OLD).reply(&req).unwrap(), sent + 20);
            let (_, _, _, stopped, c) = state(&net);
            assert_eq!((c.claimed, c.unowned, c.verified), (1, 1, 0));
            assert_eq!(stopped, Some("target_not_routed"));
            assert_eq!(net.status(true).reason, Reason::TargetNotRouted);
            assert!(net.status(true).operational.unwrap() <= before.unwrap());
            assert!(net.owner(true, |o| o.claim_filter()).is_none());
            let lines = net.lines(true, sent + 20);
            assert_eq!(lines["pmtu_secondary_state"], "stopped");
            assert_eq!(lines["pmtu_secondary"], "responder");
            let mut now = sent + 20;
            while now < sent + 120_000 {
                now += 250;
                net.write(true, &ipv4(208, true), now);
                net.tick(now);
                assert!(probes(&net).is_empty(), "a stopped adapter is silent");
            }
            net.disowned.set(None);
            apply(
                &net,
                &echo_update(&[("pmtu_secondary", "responder")]),
                now + 10,
            )
            .unwrap();
            let (sent, req) = first_probe(&net, now + 10);
            host_send(&net, &service(OLD).reply(&req).unwrap(), sent + 10);
            assert_eq!(net.status(true).secondary, SecondaryOutcome::Ready);
        }

        // ------------------------- a stopped secondary on a running owner

        /// Why a configured secondary has stopped while its owner goes on.
        /// (A stopped *owner* is another thing: it refuses every section but
        /// a disable.)
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        enum Stop {
            /// AllowedIPs drift (section 7.1).
            Route,
            /// A live device-wide profile its readiness does not fit
            /// (section 4.4).
            Profile,
        }

        impl Stop {
            fn name(self) -> &'static str {
                match self {
                    Stop::Route => "target_not_routed",
                    Stop::Profile => "secondary_unsupported_profile",
                }
            }
        }

        /// AWG framing E still runs with (bootstrap 1200) and no secondary's
        /// readiness fits.
        fn wide() -> AmneziaConfig {
            AmneziaConfig::new(0, 0, 0, 500)
        }

        fn kind(is_r: bool) -> &'static str {
            if is_r {
                "responder"
            } else {
                "echo"
            }
        }

        /// Both kinds of secondary, stopped in both ways.
        fn every_stop() -> impl Iterator<Item = (bool, Stop)> {
            [false, true]
                .iter()
                .flat_map(|&r| [Stop::Route, Stop::Profile].iter().map(move |&s| (r, s)))
        }

        fn first_of(net: &Net, is_r: bool, from: u64) -> (u64, Vec<u8>) {
            if is_r {
                first_probe(net, from)
            } else {
                first_request(net, from)
            }
        }

        fn answer(is_r: bool, request: &[u8]) -> Vec<u8> {
            if is_r {
                service(OLD).reply(request).unwrap()
            } else {
                host_reply(request)
            }
        }

        /// A, whose secondary has stopped, and what stopped it is over: the
        /// route is back, the framing restored. Neither restarts it. Toward a
        /// legacy B it had asked its first question, returned here; toward an
        /// E-capable one it was never selected.
        fn stopped_net(is_r: bool, stop: Stop, b: Option<Policy>) -> (Net, u64, Option<Vec<u8>>) {
            let net = Net::new(Some(Policy::Preferred), b);
            let settings = if is_r {
                responder_settings(TARGET, "tunnel_host", Some(1200))
            } else {
                echo_settings(Some(1200))
            };
            let settings = PmtuSettings {
                bootstrap_u: Some(1200),
                ..settings
            };
            net.hint_owner(true, settings, false, None);
            let t = net.establish(&ipv4(200, true));
            let (t, request) = match b {
                None => {
                    let (t, r) = first_of(&net, is_r, t);
                    (t, Some(r))
                }
                Some(_) => (t, None),
            };
            match stop {
                Stop::Route => net.owner(true, |o| o.echo_not_routed(t + 10)),
                Stop::Profile => {
                    let live = |a: &AmneziaConfig, now| {
                        live_profile(&mut net.a.peer.lock(), a, MonotonicMillis(now))
                    };
                    live(&wide(), t + 10);
                    live(&net.amnezia, t + 15);
                }
            }
            is_stopped(&net, stop, t + 20);
            assert_eq!(net.counters(true).controller_errors, 0);
            (net, t + 20, request)
        }

        fn is_stopped(net: &Net, stop: Stop, now: u64) {
            let lines = net.lines(true, now);
            assert_eq!(lines["pmtu_secondary_state"], "stopped");
            assert_eq!(lines["pmtu_secondary_stop"], stop.name());
            assert_eq!(lines["pmtu_stopped"], "none", "the owner goes on");
            assert!(net.owner(true, |o| o.claim_filter()).is_none());
        }

        /// Everything a refused section must leave as it was: settings,
        /// state, generations, deadlines, counters, the adapter, and the
        /// work each output class holds.
        fn frozen(net: &Net, now: u64) -> Vec<String> {
            let mut lines: Vec<String> = net
                .lines(true, now)
                .into_iter()
                .map(|(k, v)| format!("{}={}", k, v))
                .collect();
            lines.sort();
            lines.push(format!("{:?} {:?}", net.status(true), net.counters(true)));
            net.owner(true, |o| {
                lines.push(format!(
                    "{:?} {:?} {:?} {:?} {:?} {} {:?}",
                    o.echo_state(),
                    o.echo_epochs(),
                    o.output_ids(),
                    o.codec().initiated_handle(),
                    o.initiated_network_deadline(),
                    o.test_recovery_cap(),
                    o.last_cancel().map(|c| c.reason),
                ))
            });
            lines
        }

        /// Section 9.4a, UAPI row "required | I or R": a section that leaves
        /// a secondary configured under `endpoint_required` is refused, also
        /// while that secondary has stopped, and nothing of it is applied.
        /// Its removal in the same section makes it valid.
        #[test]
        fn task7_r_stopped_secondary_refuses_required() {
            const REQUIRED: (&str, &str) = ("pmtu_policy", "endpoint_required");
            for (is_r, stop) in every_stop() {
                let (net, t, _) = stopped_net(is_r, stop, None);
                let again = ("pmtu_secondary", kind(is_r));
                let before = frozen(&net, t + 10);
                for more in [
                    vec![],
                    vec![("pmtu_fallback_u", "none")],
                    vec![("pmtu_max_outer", "1400")],
                    vec![again],
                    vec![again, ("pmtu_fallback_u", "none")],
                ] {
                    let mut keys = vec![REQUIRED];
                    keys.extend(more);
                    assert_eq!(
                        apply(&net, &echo_update(&keys), t + 10),
                        Err(ConfigRefusal::Invalid),
                        "{} {:?} {:?}",
                        kind(is_r),
                        stop,
                        keys
                    );
                    assert_eq!(frozen(&net, t + 10), before, "{:?}", keys);
                }
                let s = net.status(true);
                apply(
                    &net,
                    &echo_update(&[REQUIRED, ("pmtu_secondary", "none")]),
                    t + 10,
                )
                .unwrap();
                let lines = net.lines(true, t + 10);
                assert_eq!(lines["pmtu_policy"], "endpoint_required");
                assert_eq!(lines["pmtu_secondary"], "none");
                removed_once(&net, &s, Reason::ProfileChanged, 1);
            }
        }

        /// One committed removal (section 9.4b A and row SU-E): one new
        /// secondary and one new evidence generation, E restarted at no
        /// higher size, nothing of the secondary left, no controller error.
        fn removed_once(net: &Net, before: &Status, reason: Reason, profiles: u64) {
            let s = net.status(true);
            assert_eq!(net.counters(true).controller_errors, 0);
            assert_eq!(s.secondary_generation, before.secondary_generation + 1);
            assert_eq!(s.binding.evidence, before.binding.evidence + 1);
            assert_eq!(s.binding.profile, before.binding.profile + profiles);
            assert_eq!((s.state, s.tier), (State::Capability, Tier::E));
            assert_eq!((s.reason, s.confirmed), (reason, None));
            assert!(s.operational.unwrap() <= before.operational.unwrap());
            assert_eq!(s.secondary, SecondaryOutcome::None);
            net.owner(true, |o| {
                assert!(o.echo_state().is_none(), "no adapter, epoch, sink or slot");
                assert!(o.claim_filter().is_none());
            });
        }

        /// Row SU-E for a secondary that had already stopped. E's request is
        /// outstanding -- accepted, or held on EAGAIN -- when it is removed:
        /// the one transition retires it, its answer or its bytes count for
        /// nothing afterwards, and E goes on to its own result.
        #[test]
        fn task7_r_stopped_secondary_removed_once() {
            let none = echo_update(&[("pmtu_secondary", "none")]);
            for (is_r, stop) in every_stop() {
                // An E-capable B, whose CAP_ACK is delayed past the removal.
                let (net, t, _) = stopped_net(is_r, stop, Some(Policy::Preferred));
                let mut now = t;
                let mut late = None;
                while late.is_none() {
                    now += 250;
                    assert!(now < t + 60_000, "{:?}", net.status(true));
                    step_with(&net, now, &mut |to_a, d, _| {
                        let ack = to_a && d.len() == ACK_U;
                        if ack {
                            late = Some(d.clone());
                        }
                        !ack
                    });
                }
                let before = net.status(true);
                assert_eq!(before.state, State::Capability);
                assert_eq!(before.pending_count, 1, "outstanding");
                apply(&net, &none, now + 10).unwrap();
                removed_once(&net, &before, Reason::Config, 0);
                let lines = net.lines(true, now + 10);
                assert_eq!(lines["pmtu_secondary"], "none");
                assert_eq!(lines["pmtu_reason"], "config");
                net.ingress(true, &late.unwrap(), net.b.addr, false, now + 20);
                let s = net.status(true);
                assert_ne!(s.capability, crate::pmtu::CapabilityOutcome::Confirmed);
                assert_eq!((s.state, s.confirmed), (State::Capability, None));
                // Removing what is absent is no change at all.
                let gone = frozen(&net, now + 30);
                apply(&net, &none, now + 30).unwrap();
                assert_eq!(frozen(&net, now + 30), gone);
                let end = super::super::drive_complete(&net, now + 30);
                assert_eq!(net.status(true).tier, Tier::E);
                assert!(requests(&net).is_empty() && probes(&net).is_empty());
                assert_eq!(net.lines(true, end)["pmtu_secondary"], "none");
                assert_eq!(net.counters(true).controller_errors, 0);
                drop(net);

                // A legacy B, and E's next request held unsent.
                let (net, t, _) = stopped_net(is_r, stop, None);
                let (now, held) = hold(&net, t, Kind::CapReq);
                let (before, sent) = (net.status(true), net.counters(true));
                apply(&net, &none, now + 1).unwrap();
                removed_once(&net, &before, Reason::Config, 0);
                assert_eq!(net.counters(true).canceled, sent.canceled + 1);
                net.writable(true, now + 2);
                assert!(net.take(false).iter().all(|(d, _, _)| *d != held));
                // E's own terminal failure then ends at the configured L.
                let mut now = now + 2;
                let mut caps = 0;
                while net.status(true).state != State::LocalFallback {
                    now += 250;
                    assert!(now < t + 300_000, "{:?}", net.status(true));
                    net.write(true, &ipv4(208, true), now);
                    step_with(&net, now, &mut |to_a, d, _| {
                        caps += usize::from(!to_a && d.len() == CAP_REQ_U);
                        true
                    });
                    assert!(requests(&net).is_empty() && probes(&net).is_empty());
                }
                assert!(caps >= 3, "E's demand went on: {} CAP_REQs", caps);
                assert_eq!(net.counters(true).controller_errors, 0);
            }
        }

        /// Naming a stopped secondary again restarts it, alone or together
        /// with a profile change: one transition, both applied, E first. The
        /// other change alone leaves it stopped, and a section that names it
        /// while its route or profile is still unfit changes nothing.
        #[test]
        fn task7_r_stopped_secondary_restarts_with_profile() {
            for (is_r, stop) in every_stop() {
                for profile in [false, true] {
                    let (mut net, t, old) = stopped_net(is_r, stop, None);
                    let old = answer(is_r, &old.unwrap());
                    let mut keys = vec![("pmtu_secondary", kind(is_r))];
                    if profile {
                        keys.push(("pmtu_fallback_u", "none"));
                    }
                    let section = echo_update(&keys);

                    // An unrelated change alone: applied, still stopped.
                    let before = net.status(true);
                    apply(&net, &echo_update(&[("pmtu_max_outer", "1400")]), t + 1).unwrap();
                    assert_eq!(net.lines(true, t + 1)["pmtu_max_outer"], "1400");
                    is_stopped(&net, stop, t + 1);
                    let s = net.status(true);
                    assert_eq!(s.secondary_generation, before.secondary_generation);
                    assert_eq!(s.binding.profile, before.binding.profile + 1);

                    // Still unrouted, then a profile it still does not fit.
                    let before = frozen(&net, t + 2);
                    assert_eq!(
                        apply_routed(&net, &section, t + 2, false),
                        Err(ConfigRefusal::Invalid)
                    );
                    assert_eq!(frozen(&net, t + 2), before);
                    let narrow = std::mem::replace(&mut net.amnezia, wide());
                    assert_eq!(apply(&net, &section, t + 2), Err(ConfigRefusal::Invalid));
                    net.amnezia = narrow;
                    assert_eq!(frozen(&net, t + 2), before);

                    let before = net.status(true);
                    apply(&net, &section, t + 3).unwrap();
                    let s = net.status(true);
                    let lines = net.lines(true, t + 3);
                    assert_eq!(lines["pmtu_secondary_state"], "configured", "{:?}", lines);
                    assert_eq!(lines["pmtu_secondary_stop"], "none");
                    assert_eq!(lines["pmtu_max_outer"], "1400");
                    let (fallback, reason) = match profile {
                        true => ("none", Reason::ProfileChanged),
                        false => ("1200", Reason::TargetChanged),
                    };
                    assert_eq!(lines["pmtu_fallback_u"], fallback);
                    assert_eq!(s.reason, reason);
                    assert_eq!(net.counters(true).controller_errors, 0);
                    assert_eq!(s.secondary_generation, before.secondary_generation + 1);
                    assert_eq!(s.binding.evidence, before.binding.evidence + 1);
                    let profiles = before.binding.profile + u64::from(profile);
                    assert_eq!(s.binding.profile, profiles);
                    assert_eq!((s.state, s.tier), (State::Capability, Tier::E));
                    assert_eq!((s.secondary, s.confirmed), (SecondaryOutcome::None, None));
                    assert!(s.operational.unwrap() <= before.operational.unwrap());
                    // The restarted adapter's own epoch, reserved at once.
                    let (epochs, filter) = epochs_and_filter(&net);
                    assert_eq!(epochs.last().unwrap().0, s.binding.evidence);
                    assert!(filter.is_some());
                    // The answer from before the stop earns nothing now.
                    host_send(&net, &old, t + 4);
                    assert_eq!(counters(&net).verified, 0);
                    assert_ne!(net.status(true).secondary, SecondaryOutcome::Ready);

                    // E first, then a readiness that counts.
                    let mut now = t + 4;
                    let mut caps = 0;
                    let request = loop {
                        now += 250;
                        assert!(now < t + 300_000, "{:?}", net.status(true));
                        net.write(true, &ipv4(208, true), now);
                        step_with(&net, now, &mut |to_a, d, _| {
                            caps += usize::from(!to_a && d.len() == CAP_REQ_U);
                            true
                        });
                        let asked = if is_r { probes(&net) } else { requests(&net) };
                        if let Some(r) = asked.into_iter().next() {
                            break r;
                        }
                    };
                    assert!(caps >= 3, "E failed first: {} CAP_REQs", caps);
                    host_send(&net, &answer(is_r, &request), now + 10);
                    assert_eq!(counters(&net).verified, 1);
                    assert_eq!(net.status(true).secondary, SecondaryOutcome::Ready);
                    assert_eq!(net.counters(true).controller_errors, 0);
                }
            }
        }

        /// A sealed request held on EAGAIN leaves only while its flow still
        /// holds (contract section 7.1, PR #129's rule for the echo).
        #[test]
        fn task7_r_held_request_follows_the_facts() {
            for kind in [Kind::EchoReadiness, Kind::EchoProbe] {
                for c in [
                    Change::Valid,
                    Change::Unknown,
                    Change::Broadcast,
                    Change::Local,
                    Change::Source,
                ] {
                    let mut net = responder_net(Some(1200));
                    let mut t = net.establish(&ipv4(200, true));
                    if kind == Kind::EchoProbe {
                        let (sent, req) = first_probe(&net, t);
                        host_send(&net, &service(OLD).reply(&req).unwrap(), sent + 40);
                        assert_eq!(net.status(true).secondary, SecondaryOutcome::Ready);
                        t = sent + 50;
                    }
                    let (now, held) = hold(&net, t, kind);
                    let before = (net.counters(true), net.status(true));
                    change(&mut net, c);
                    net.writable(true, now + 1);
                    let wire = net.take(false);
                    let resent = wire.iter().filter(|(d, _, _)| *d == held).count();
                    let after = net.counters(true);
                    if c == Change::Valid {
                        assert_eq!(resent, 1);
                        assert_eq!(after.sent, before.0.sent + 1);
                        continue;
                    }
                    assert_eq!(resent, 0, "{:?} {:?}", kind, c);
                    assert_eq!(after.sent, before.0.sent);
                    assert_eq!(after.canceled, before.0.canceled + 1);
                    let cancel = net.owner(true, |o| o.last_cancel()).unwrap();
                    assert_eq!(cancel.reason, Cause::EchoFlowChanged);
                    let s = net.status(true);
                    assert_eq!(s.network_timeouts, before.1.network_timeouts);
                    assert_eq!(s.confirmed, before.1.confirmed);
                }
            }
        }

        /// Branch R: a rekey while R is selected restarts E, raises nothing,
        /// draws a new port and client epoch, and R returns with readiness.
        #[test]
        #[cfg(feature = "mock-instant")]
        fn task7_r_rekey_branch_r() {
            use mock_instant::thread_local::MockClock;
            let net = responder_net(Some(1200));
            let t = net.establish(&ipv4(200, true));
            let mut host = Host::new(TARGET, vec![service(OLD)]);
            let t = run(&net, t, 600_000, 1472, 1472, &mut host, |n| {
                n.status(true).secondary == SecondaryOutcome::Ready
            });
            let before = net.status(true);
            assert_eq!(before.tier, Tier::R);
            let (old, _) = epochs_and_filter(&net);
            let readiness = |h: &Host| h.answered.iter().filter(|a| a.0 == 176).count();
            let had = readiness(&host);
            MockClock::advance(std::time::Duration::from_secs(125));
            let mut now = t;
            let mut restarted = false;
            while !restarted || readiness(&host) == had {
                now += 250;
                assert!(now < t + 300_000, "{:?}", net.status(true));
                step(&net, now, 1472, 1472, &mut host);
                let s = net.status(true);
                if s.binding.session > before.binding.session && !restarted {
                    restarted = true;
                    assert_eq!(s.tier, Tier::E);
                    assert!(s.operational <= before.operational);
                    let (epochs, filter) = epochs_and_filter(&net);
                    let (g, port) = *epochs.last().unwrap();
                    assert_eq!(g, s.binding.evidence);
                    assert_ne!(Some(&(g, port)), old.last());
                    let f = filter.unwrap();
                    assert_eq!(f.acks[0].unwrap().client_port, port);
                    assert!(f.acks[1].map_or(true, |r| r.expires.is_some()));
                }
            }
        }

        /// AWG 3.1 receive-window growth: the service's ACK is always 144
        /// bytes, and B's tunnel pads its carrier up to the largest datagram
        /// it has seen, so the reverse datagrams grow with the probes.
        ///
        /// - Large ones that arrive are ordinary receipts of the *request*
        ///   size, also below a forward limit, whose silence sets `rr_upper`
        ///   only.
        /// - Ones the reverse path drops are silence. The window never
        ///   shrinks, so the lower-size reconfirmation is silent too: R ends
        ///   unconfirmed, and no forward ceiling is ever claimed for sizes
        ///   the service did receive.
        #[test]
        fn small_service_ack_can_have_large_awg_envelope() {
            let amnezia = AmneziaConfig::new(0, 0, 0, 64)
                .with_random_trailers(true)
                .with_content_padding_addition(1400, 1400, 1420);
            let start = |fwd: usize, rev: usize, done: fn(&Net) -> bool| {
                let net = Net::with(Some(Policy::Preferred), None, amnezia.clone(), false);
                let set = responder_settings(TARGET, "tunnel_host", None);
                net.hint_owner(true, set, false, None);
                let t = net.establish(&ipv4(200, true));
                let mut host = Host::new(TARGET, vec![service(OLD)]);
                let t = run(&net, t, 3_600_000, fwd, rev, &mut host, done);
                (net, t, host)
            };
            for fwd in [1472usize, 1352] {
                let (net, _, host) = start(fwd, 1472, complete);
                let s = net.status(true);
                let c = s.confirmed.unwrap().get() as usize;
                assert!(c <= fwd && fwd - c <= 8, "C {}", c);
                assert_eq!((s.tier, s.upper), (Tier::R, None));
                assert_eq!(s.rr_upper.is_some(), fwd < 1472, "{:?}", s.rr_upper);
                let largest = *host.reverse.iter().max().unwrap();
                assert!(largest > 1300, "reverse envelope {}", largest);
                let line = net.lines(true, 0)["pmtu_reverse_envelope_u"].clone();
                assert!(line.parse::<usize>().unwrap() > 1000, "{}", line);
            }

            // The reverse path drops more than 1250.
            let confirmed = |n: &Net| n.status(true).confirmed.is_some();
            let (net, t, mut host) = start(1472, 1250, confirmed);
            let s = net.status(true);
            assert_eq!(s.confirmed.map(|u| u.get()), Some(1200));
            assert!(host.reverse.iter().all(|l| *l <= 1250));
            run(&net, t, 3_600_000, 1472, 1250, &mut host, |n| {
                let s = n.status(true);
                assert_eq!((s.upper, s.rr_upper), (None, None));
                assert!(s.confirmed.map_or(true, |c| c.get() == 1200));
                assert!(s.operational.map_or(true, |o| o.get() <= 1200));
                s.confirmed.is_none()
            });
            assert!(host.reverse.iter().any(|l| *l > 1250), "ACKs dropped");
            assert!(
                host.answered.iter().any(|(l, _)| l + 32 + 64 > 1250),
                "the service accepted a size the client never confirms"
            );
        }

        /// The status lines of a responder: its key identifier, never its
        /// secret or a derived key, in any formatting the Device has.
        #[test]
        fn task7_r_status_and_debug_never_show_the_secret() {
            let net = responder_net(None);
            let mut out = Vec::new();
            write_status(&mut net.a.peer.lock(), MonotonicMillis(1), &mut out);
            let set = net.owner(true, |o| o.settings());
            let _ = writeln!(out, "{:?} {:?}", set, update(Some(OLD), &[]));
            let text = String::from_utf8(out).unwrap().to_lowercase();
            for l in [
                "pmtu_secondary=responder",
                "pmtu_secondary_target=10.9.0.2",
                "pmtu_secondary_port=4797",
                "pmtu_secondary_key_id=7",
                "pmtu_secondary_scope=tunnel_host",
            ] {
                assert!(text.lines().any(|x| x == l), "{}: {}", l, text);
            }
            assert!(!text.contains("pmtu_secondary_secret"));
            assert!(!text.contains("212121") && !text.contains("33, 33, 33"));
        }

        /// Section 9.4a for an owner whose E has stopped: a disable validates
        /// the secondary it names as for a running owner, and stores the
        /// resulting one inert. A plain disable, the way out of the stop,
        /// never fails, even where the profile no longer carries the kept
        /// secondary.
        #[test]
        fn uapi_responder_stopped_owner_disables_inert() {
            let off = |c, more: &[(&str, &str)]| {
                let mut lines = vec![("pmtu_policy", "disabled")];
                lines.extend_from_slice(more);
                update(c, &lines)
            };
            let full = |target: &'static str| {
                [
                    ("pmtu_secondary", "responder"),
                    ("pmtu_secondary_target", target),
                    ("pmtu_secondary_port", "4797"),
                ]
            };
            for stopped in [false, true] {
                let net = responder_net(Some(1200));
                let t = net.establish(&ipv4(200, true));
                if stopped {
                    net.owner(true, |o| o.fail_closed(MonotonicMillis(t), "test_stop"));
                }
                let tun = net.tun.clone();
                let routed = |a: IpAddr| a == IpAddr::V4(TARGET) || a == IpAddr::V4(TARGET2);
                let check = EchoCheck {
                    tun: &tun,
                    routed: &routed,
                };
                let plan = |u: &PmtuUpdate, amnezia: &AmneziaConfig| {
                    let p = net.a.peer.lock();
                    prepare_with(
                        &net.process,
                        p.pmtu.as_deref(),
                        None,
                        &check,
                        u,
                        amnezia,
                        None,
                        false,
                        &mut || Ok(()),
                    )
                };
                let inert = |u: &PmtuUpdate| match plan(u, &net.amnezia) {
                    Ok(Plan::DisableInert(e)) => e,
                    Ok(p) => panic!("stopped {}: {}", stopped, plan_name(&p)),
                    Err(e) => panic!("stopped {}: {:?}", stopped, e),
                };
                let held = net.owner(true, |o| o.settings().secondary).unwrap();
                // Kept, and moved to another valid target under a new key.
                assert_eq!(inert(&off(None, &[])), held);
                assert_eq!(
                    inert(&off(Some(NEW), &full("10.9.0.3"))).target,
                    IpAddr::V4(TARGET2)
                );
                assert!(matches!(
                    plan(&off(None, &[("pmtu_secondary", "none")]), &net.amnezia),
                    Ok(Plan::Disable)
                ));
                // Loopback, and a target routed to no peer.
                for bad in ["127.0.0.1", "10.9.0.77"] {
                    assert!(
                        matches!(
                            plan(&off(Some(NEW), &full(bad)), &net.amnezia),
                            Err(ConfigRefusal::Invalid)
                        ),
                        "stopped {}: {}",
                        stopped,
                        bad
                    );
                }
                // S4 1064 no longer carries the readiness request.
                let wide = AmneziaConfig::new(0, 0, 0, 1064);
                let named = off(Some(NEW), &full("10.9.0.3"));
                assert!(plan(&named, &wide).is_err(), "stopped {}", stopped);
                if stopped {
                    let kept = plan(&off(None, &[]), &wide);
                    assert!(matches!(kept, Ok(Plan::DisableInert(e)) if e == held));
                }
            }
        }

        /// The section rules of the responder keys, over every base.
        #[test]
        fn uapi_responder_section_rules() {
            let base = |b: &PmtuSettings, u: &PmtuUpdate| u.apply(b.clone()).map(|s| s.secondary);
            let none = PmtuSettings::default();
            let echo = echo_settings(None);
            let resp = responder_settings(TARGET, "tunnel_host", None);
            let id = |v: &str| echo_update(&[("pmtu_secondary_key_id", v)]);
            let full = enable(OLD, TARGET);
            assert_eq!(base(&none, &full), Ok(resp.secondary.clone()));
            assert_eq!(base(&echo, &full), Ok(resp.secondary.clone()));
            // Each missing part of a first responder.
            for missing in 0..4 {
                let mut u = full.clone();
                match missing {
                    0 => u.secondary_target = None,
                    1 => u.secondary_port = None,
                    2 => u.secondary_key_id = None,
                    _ => u.secondary_secret = None,
                }
                assert_eq!(base(&none, &u), Err(()), "missing {}", missing);
                assert_eq!(base(&echo, &u), Err(()), "echo, missing {}", missing);
            }
            // A responder key without a responder, or with an echo or none.
            for b in [&none, &echo] {
                assert_eq!(base(b, &id("7")), Err(()));
                assert_eq!(base(b, &update(Some(OLD), &[])), Err(()));
            }
            for kind in ["echo", "none"] {
                for u in [
                    update(Some(NEW), &[("pmtu_secondary", kind)]),
                    update(
                        None,
                        &[("pmtu_secondary", kind), ("pmtu_secondary_port", "4797")],
                    ),
                ] {
                    assert_eq!(base(&resp, &u), Err(()));
                }
            }
            // Over the same responder: half a credential, a moved port.
            assert_eq!(base(&resp, &id("7")), Err(()));
            let port = |c| update(c, &[("pmtu_secondary_port", "4798")]);
            assert_eq!(base(&resp, &port(None)), Err(()));
            assert_eq!(base(&resp, &port(Some(OLD))), Err(()));
            assert!(base(&resp, &port(Some(NEW))).is_ok());
            // Unchanged values are no change, and keep the credential object.
            let same = base(&resp, &full).unwrap().unwrap();
            let held = resp.secondary.as_ref().unwrap();
            assert_eq!(&same, held);
            assert!(Arc::ptr_eq(
                &same.responder.unwrap().credential,
                &held.responder.as_ref().unwrap().credential
            ));
            // A scope alone moves without a credential.
            let u = echo_update(&[("pmtu_secondary_scope", "beyond_peer")]);
            assert!(base(&resp, &u).is_ok());
            // Values that never parse.
            let mut u = PmtuUpdate::default();
            for (k, v) in [
                ("pmtu_secondary_port", "0"),
                ("pmtu_secondary_port", "65536"),
                ("pmtu_secondary_port", "-1"),
                ("pmtu_secondary_port", ""),
                ("pmtu_secondary_key_id", "0"),
                ("pmtu_secondary_key_id", "4294967296"),
                ("pmtu_secondary_key_id", "x"),
                ("pmtu_secondary_secret", ""),
                ("pmtu_secondary_secret", "00"),
                (
                    "pmtu_secondary_secret",
                    "0000000000000000000000000000000000000000000000000000000000000000",
                ),
                ("pmtu_secondary", "Responder"),
                ("pmtu_secondary_target", "10.9.0.2:4797"),
            ] {
                assert_eq!(u.parse(k, v), Some(Err(())), "{}", k);
            }
            assert_eq!(u, PmtuUpdate::default());
        }
    }
}
