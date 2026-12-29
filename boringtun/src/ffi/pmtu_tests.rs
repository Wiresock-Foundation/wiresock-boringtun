// Copyright (c) 2026 Vadim Smirnov (doing business as WireSock). All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

//! The DPLPMTUD C ABI (`wireguard_pmtu_*_v1`) observed through the exported
//! functions themselves: two real tunnels, real records in caller memory,
//! and the host's obligations played by the harness -- it retains every
//! returned ciphertext, reports each send with an event and routes by the
//! result's path token. Crate-internal reads are limited to what the C API
//! cannot show (the tunnel's attachment, the owner's handle draws and the
//! pool), and never construct evidence.
//!
//! Each test that creates contexts installs its own accounting instance
//! (`pmtu::TEST_ACCOUNTING`) with a manual accounting clock that follows the
//! host clock, so tests running in parallel never share a process budget;
//! the global instance is checked separately.

use super::pmtu::*;
use super::*;
use crate::noise::errors::WireGuardError;
use crate::pmtu::shared::Accounting;
use std::mem::size_of;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

// ------------------------------------------------------------------ records

fn hdr_of(size: usize) -> wgp_hdr {
    wgp_hdr {
        struct_size: size as u32,
        abi_version: 1,
        flags: 0,
        reserved: 0,
    }
}

fn config(policy: u32) -> wgp_config_v1 {
    wgp_config_v1 {
        hdr: hdr_of(size_of::<wgp_config_v1>()),
        policy,
        family: 4,
        host_features: 7,
        profile_id: 1,
        ..Default::default()
    }
}

fn path(generation: u64, profile: u64, hard_u: u32) -> wgp_path_v1 {
    wgp_path_v1 {
        hdr: hdr_of(size_of::<wgp_path_v1>()),
        path_generation: wgp_u64::new(generation),
        profile_generation: wgp_u64::new(profile),
        hard_u,
        ip_header_bytes: 20,
        qualification_bits: 31,
        family: 4,
        reserved: [0; 2],
    }
}

fn limits(t: u32, c: u32, k: u32) -> wgp_limits_v1 {
    wgp_limits_v1 {
        hdr: hdr_of(size_of::<wgp_limits_v1>()),
        transport_u: t,
        control_u: c,
        candidate_u: k,
        reserved: 0,
    }
}

fn open_limits() -> wgp_limits_v1 {
    limits(65507, 65507, 65507)
}

/// The host's local feedback sources: its IPv4 tunnel address and an IPv6
/// ULA derived from it.
fn inner(local: Ipv4Addr) -> wgp_inner_v1 {
    let mut v6 = [0u8; 16];
    v6[0] = 0xfd;
    v6[15] = local.octets()[3];
    wgp_inner_v1 {
        hdr: hdr_of(size_of::<wgp_inner_v1>()),
        local_ipv4: local.octets(),
        local_ipv6: v6,
        address_flags: 3,
        ..Default::default()
    }
}

fn rx(candidate: &wgp_path_v1, from: SocketAddr, len: usize) -> wgp_rx_v1 {
    let (family, address) = match from {
        SocketAddr::V4(a) => {
            let mut b = [0u8; 16];
            b[..4].copy_from_slice(&a.ip().octets());
            (4, b)
        }
        SocketAddr::V6(a) => (6, a.ip().octets()),
    };
    wgp_rx_v1 {
        hdr: hdr_of(size_of::<wgp_rx_v1>()),
        candidate_path: *candidate,
        source_family: family,
        source_port: u32::from(from.port()),
        source_address: address,
        original_u: len as u32,
        receive_flags: 0,
    }
}

fn result() -> wgp_result_v1 {
    wgp_result_v1 {
        hdr: hdr_of(size_of::<wgp_result_v1>()),
        ..Default::default()
    }
}

fn status_rec() -> wgp_status_v1 {
    wgp_status_v1 {
        hdr: hdr_of(size_of::<wgp_status_v1>()),
        ..Default::default()
    }
}

fn event(kind: u32, handle: u64, p: &wgp_path_v1) -> wgp_event_v1 {
    wgp_event_v1 {
        hdr: hdr_of(size_of::<wgp_event_v1>()),
        kind,
        handle: wgp_u64::new(handle),
        path_generation: p.path_generation,
        profile_generation: p.profile_generation,
        ..Default::default()
    }
}

/// A valid IPv4/UDP packet of `len` bytes.
fn ipv4(src: Ipv4Addr, dst: Ipv4Addr, len: usize, df: bool) -> Vec<u8> {
    let mut p = vec![0u8; len];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(len as u16).to_be_bytes());
    p[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
    if df {
        p[6] = 0x40;
    }
    p[8] = 64;
    p[9] = 17;
    p[12..16].copy_from_slice(&src.octets());
    p[16..20].copy_from_slice(&dst.octets());
    let sum = checksum(&p[..20]);
    p[10..12].copy_from_slice(&sum.to_be_bytes());
    if len >= 28 {
        p[20..22].copy_from_slice(&5000u16.to_be_bytes());
        p[22..24].copy_from_slice(&6000u16.to_be_bytes());
        p[24..26].copy_from_slice(&((len - 20) as u16).to_be_bytes());
    }
    p
}

fn checksum(b: &[u8]) -> u16 {
    let mut s = 0u32;
    for c in b.chunks(2) {
        let w = u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]);
        s += u32::from(w);
    }
    while s >> 16 != 0 {
        s = (s & 0xffff) + (s >> 16);
    }
    !(s as u16)
}

// ------------------------------------------------------------------ tunnels

type Tunnel = *mut Mutex<Tunn>;

struct Keys {
    secret: StaticSecret,
    public: PublicKey,
}

fn keys() -> Keys {
    let secret = StaticSecret::random_from_rng(OsRng);
    let public = PublicKey::from(&secret);
    Keys { secret, public }
}

fn b64(bytes: &[u8]) -> CString {
    CString::new(BASE64.encode(bytes)).unwrap()
}

fn plain_tunnel(me: &Keys, peer: &Keys, index: u32) -> Tunnel {
    let t = unsafe {
        new_tunnel(
            b64(&me.secret.to_bytes()).as_ptr(),
            b64(peer.public.as_bytes()).as_ptr(),
            ptr::null(),
            0,
            index,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        )
    };
    assert!(!t.is_null());
    t
}

fn awg_tunnel(me: &Keys, peer: &Keys, index: u32, params: &wireguard_awg_params) -> Tunnel {
    let t = unsafe {
        new_tunnel_with_awg_params(
            b64(&me.secret.to_bytes()).as_ptr(),
            b64(peer.public.as_bytes()).as_ptr(),
            ptr::null(),
            0,
            index,
            params,
            ptr::null(),
        )
    };
    assert!(!t.is_null(), "AWG constructor refused");
    t
}

fn s4_params(s4: u32) -> wireguard_awg_params {
    wireguard_awg_params {
        size: AWG_PARAMS_SIZE_VER2 as u32,
        s4_transport_junk: s4,
        ..Default::default()
    }
}

// ------------------------------------------------------------------ host side

/// One host: a tunnel, its context, its trusted path and what it observed.
struct Side {
    tunnel: Tunnel,
    ctx: *mut wireguard_pmtu_v1,
    path: wgp_path_v1,
    addr: SocketAddr,
    local: Ipv4Addr,
    /// Inner packets delivered to the local stack.
    delivered: Vec<Vec<u8>>,
    /// Feedback packets handed to the host for injection.
    feedback: Vec<Vec<u8>>,
    canceled: Vec<(u64, u32)>,
    statuses: Vec<u32>,
}

impl Side {
    fn tunn<R>(&self, f: impl FnOnce(&Tunn) -> R) -> R {
        f(&unsafe { &*self.tunnel }.lock())
    }
}

impl Drop for Side {
    fn drop(&mut self) {
        unsafe {
            wireguard_pmtu_destroy_v1(self.ctx);
            tunnel_free(self.tunnel);
        }
    }
}

/// Two hosts over an in-order fake wire, sharing one test accounting
/// instance whose clock follows the host clock.
struct Net {
    a: Side,
    b: Side,
    now: u64,
    acct: Arc<Accounting>,
    /// Drop every datagram whose U exceeds this (a path bottleneck).
    bottleneck: u32,
    /// Datagrams lost on the wire (counted, never delivered).
    lost: usize,
    /// The per-call limits every call passes.
    lim: wgp_limits_v1,
    /// Outputs the wire drops: `(sender, result, bytes) -> lost`.
    drop: fn(bool, &wgp_result_v1, &[u8]) -> bool,
    /// Every network output observed: (side, U, event_flags, limits).
    outputs: Vec<(bool, u32, u32, wgp_limits_v1)>,
    /// What a v2-created context's reads said of claimed secondary replies.
    dispositions: Vec<u32>,
}

const A: bool = true;
const B: bool = false;

fn install(acct: &Arc<Accounting>) {
    TEST_ACCOUNTING.with(|a| *a.borrow_mut() = Some(Arc::clone(acct)));
}

fn create(
    t: Tunnel,
    cfg: &wgp_config_v1,
    p: &wgp_path_v1,
    now: u64,
) -> (i32, *mut wireguard_pmtu_v1) {
    let mut out = 8usize as *mut wireguard_pmtu_v1;
    let r = unsafe { wireguard_pmtu_create_v1(t, cfg, p, wgp_u64::new(now), &mut out) };
    (r, out)
}

impl Net {
    fn with(policy_a: u32, policy_b: u32, hard: u32, s4: Option<u32>) -> Net {
        Net::with_awg(policy_a, policy_b, hard, s4.map(s4_params))
    }

    /// Two AWG hosts with `params` (`None`: plain WireGuard).
    fn with_awg(
        policy_a: u32,
        policy_b: u32,
        hard: u32,
        params: Option<wireguard_awg_params>,
    ) -> Net {
        Net::shared_awg(
            policy_a,
            policy_b,
            hard,
            params,
            Arc::new(Accounting::with_manual_clock(1_000)),
        )
    }

    /// Two hosts whose contexts spend from `acct`, which other `Net`s of the
    /// same test may share (one process accounting authority).
    fn shared(
        policy_a: u32,
        policy_b: u32,
        hard: u32,
        s4: Option<u32>,
        acct: Arc<Accounting>,
    ) -> Net {
        Net::shared_awg(policy_a, policy_b, hard, s4.map(s4_params), acct)
    }

    fn shared_awg(
        policy_a: u32,
        policy_b: u32,
        hard: u32,
        params: Option<wireguard_awg_params>,
        acct: Arc<Accounting>,
    ) -> Net {
        Net::shared_awg_at(policy_a, policy_b, hard, params, acct, 1_000)
    }

    /// [`Net::shared_awg`] with both hosts' clocks starting at `start`.
    fn shared_awg_at(
        policy_a: u32,
        policy_b: u32,
        hard: u32,
        params: Option<wireguard_awg_params>,
        acct: Arc<Accounting>,
        start: u64,
    ) -> Net {
        install(&acct);
        let (ka, kb) = (keys(), keys());
        let (ta, tb) = match params {
            None => (plain_tunnel(&ka, &kb, 1), plain_tunnel(&kb, &ka, 2)),
            Some(p) => (awg_tunnel(&ka, &kb, 1, &p), awg_tunnel(&kb, &ka, 2, &p)),
        };
        let pa = path(10, 100, hard);
        let pb = path(20, 200, hard);
        // An initiation above the default bootstrap needs a larger one.
        let bootstrap_u = match params {
            Some(p) if p.s1_init_junk > 400 => 148 + p.s1_init_junk,
            _ => 0,
        };
        let cfg = |policy| wgp_config_v1 {
            bootstrap_u,
            ..config(policy)
        };
        let (ra, ca) = create(ta, &cfg(policy_a), &pa, start);
        let (rb, cb) = create(tb, &cfg(policy_b), &pb, start);
        assert_eq!((ra, rb), (0, 0), "both contexts attach");
        let side = |tunnel, ctx, path, addr: &str, local| Side {
            tunnel,
            ctx,
            path,
            addr: addr.parse().unwrap(),
            local,
            delivered: Vec::new(),
            feedback: Vec::new(),
            canceled: Vec::new(),
            statuses: Vec::new(),
        };
        Net {
            a: side(ta, ca, pa, "192.0.2.1:51820", Ipv4Addr::new(10, 9, 0, 1)),
            b: side(tb, cb, pb, "192.0.2.2:51821", Ipv4Addr::new(10, 9, 0, 2)),
            now: start,
            acct,
            bottleneck: u32::MAX,
            lost: 0,
            lim: open_limits(),
            drop: |_, _, _| false,
            outputs: Vec::new(),
            dispositions: Vec::new(),
        }
    }

    fn new(policy_a: u32, policy_b: u32) -> Net {
        Net::with(policy_a, policy_b, 1472, None)
    }

    fn side(&mut self, which: bool) -> &mut Side {
        match which {
            A => &mut self.a,
            B => &mut self.b,
        }
    }

    fn t(&self) -> wgp_u64 {
        wgp_u64::new(self.now)
    }

    fn advance(&mut self, ms: u64) {
        self.now += ms;
        self.acct.set_manual(self.now);
        #[cfg(feature = "mock-instant")]
        mock_instant::thread_local::MockClock::advance(std::time::Duration::from_millis(ms));
    }

    fn poll(&mut self, which: bool) -> (i32, wgp_result_v1, Vec<u8>) {
        let now = self.t();
        let lim = self.lim;
        let s = self.side(which);
        let mut dst = vec![0u8; 65535];
        if unsafe { seams::created_by(s.ctx) } == 2 {
            let mut r = v2::result2();
            let ret = unsafe {
                wireguard_pmtu_poll_v2(s.ctx, &lim, now, dst.as_mut_ptr(), dst.len() as u32, &mut r)
            };
            return self.v2_result(ret, r, dst);
        }
        let mut r = result();
        let ret = unsafe {
            wireguard_pmtu_poll_v1(s.ctx, &lim, now, dst.as_mut_ptr(), dst.len() as u32, &mut r)
        };
        dst.truncate(r.output_len as usize);
        (ret, r, dst)
    }

    fn write(&mut self, which: bool, packet: &[u8]) -> (i32, wgp_result_v1, Vec<u8>) {
        let now = self.t();
        let lim = self.lim;
        let s = self.side(which);
        let i = inner(s.local);
        let mut dst = vec![0u8; 65535];
        if unsafe { seams::created_by(s.ctx) } == 2 {
            let mut r = v2::result2();
            let ret = unsafe {
                wireguard_pmtu_write_v2(
                    s.ctx,
                    packet.as_ptr(),
                    packet.len() as u32,
                    &i,
                    &lim,
                    now,
                    dst.as_mut_ptr(),
                    dst.len() as u32,
                    &mut r,
                )
            };
            return self.v2_result(ret, r, dst);
        }
        let mut r = result();
        let ret = unsafe {
            wireguard_pmtu_write_v1(
                s.ctx,
                packet.as_ptr(),
                packet.len() as u32,
                &i,
                &lim,
                now,
                dst.as_mut_ptr(),
                dst.len() as u32,
                &mut r,
            )
        };
        dst.truncate(r.output_len as usize);
        (ret, r, dst)
    }

    /// `to` receives `datagram` from its peer on its current path.
    fn read(&mut self, to: bool, datagram: &[u8]) -> (i32, wgp_result_v1, Vec<u8>) {
        let from = self.side(!to).addr;
        let p = self.side(to).path;
        self.read_as(to, datagram, &rx(&p, from, datagram.len()))
    }

    fn read_as(
        &mut self,
        to: bool,
        datagram: &[u8],
        x: &wgp_rx_v1,
    ) -> (i32, wgp_result_v1, Vec<u8>) {
        let now = self.t();
        let lim = self.lim;
        let s = self.side(to);
        let mut dst = vec![0u8; 65535];
        if unsafe { seams::created_by(s.ctx) } == 2 {
            let mut r = v2::result2();
            let ret = unsafe {
                wireguard_pmtu_read_v2(
                    s.ctx,
                    datagram.as_ptr(),
                    datagram.len() as u32,
                    x,
                    &lim,
                    now,
                    dst.as_mut_ptr(),
                    dst.len() as u32,
                    &mut r,
                )
            };
            return self.v2_result(ret, r, dst);
        }
        let mut r = result();
        let ret = unsafe {
            wireguard_pmtu_read_v1(
                s.ctx,
                datagram.as_ptr(),
                datagram.len() as u32,
                x,
                &lim,
                now,
                dst.as_mut_ptr(),
                dst.len() as u32,
                &mut r,
            )
        };
        dst.truncate(r.output_len as usize);
        (ret, r, dst)
    }

    fn sent(&mut self, which: bool, r: &wgp_result_v1, len: usize) -> i32 {
        let now = self.t();
        let s = self.side(which);
        let mut e = event(1, r.handle.get(), &s.path);
        e.path_generation = r.path_generation;
        e.profile_generation = r.profile_generation;
        e.actual_u = len as u32;
        e.accepted_at_ms = now;
        unsafe { wireguard_pmtu_event_v1(s.ctx, &e, now) }
    }

    fn status(&mut self, which: bool) -> wgp_status_v1 {
        let now = self.t();
        let s = self.side(which);
        if unsafe { seams::created_by(s.ctx) } == 2 {
            return v2::prefix(&self.status2());
        }
        let mut st = status_rec();
        assert_eq!(unsafe { wireguard_pmtu_status_v1(s.ctx, now, &mut st) }, 0);
        st
    }

    /// Take a result's host action: a network output is sent (event Sent)
    /// and delivered to the peer, whose answer is processed in turn.
    fn act(&mut self, which: bool, ret: i32, r: &wgp_result_v1, bytes: Vec<u8>) {
        match (ret, r.kind) {
            (0, 1) => {
                self.outputs
                    .push((which, bytes.len() as u32, r.event_flags, self.lim));
                assert_eq!(self.sent(which, r, bytes.len()), 0, "Sent accepted");
                if bytes.len() as u32 > self.bottleneck || (self.drop)(which, r, &bytes) {
                    self.lost += 1;
                    return;
                }
                let (ret, r, out) = self.read(!which, &bytes);
                self.act(!which, ret, &r, out);
            }
            (0, 2) | (0, 3) => self.side(which).delivered.push(bytes),
            (0, 4) => self.side(which).feedback.push(bytes),
            (0, 5) => self.side(which).statuses.push(r.reason),
            (0, 6) => self.side(which).canceled.push((r.handle.get(), r.reason)),
            _ => {}
        }
    }

    /// Poll both sides at the current time until neither has work.
    fn settle(&mut self) {
        for _ in 0..64 {
            let mut quiet = true;
            for which in [A, B] {
                let (ret, r, bytes) = self.poll(which);
                if ret == 0 {
                    quiet = false;
                    self.act(which, ret, &r, bytes);
                }
            }
            if quiet {
                return;
            }
        }
        panic!("poll did not settle");
    }

    /// Advance in `step` increments until `pred` holds or `limit` ms pass.
    fn run_until(&mut self, limit: u64, step: u64, mut pred: impl FnMut(&mut Net) -> bool) -> bool {
        let end = self.now + limit;
        loop {
            self.settle();
            if pred(self) {
                return true;
            }
            if self.now >= end {
                return false;
            }
            self.advance(step);
        }
    }

    /// Write `packet` from `which`; a handshake it needs is driven first.
    fn send_app(&mut self, which: bool, packet: &[u8]) -> (i32, wgp_result_v1) {
        for _ in 0..64 {
            let (ret, r, bytes) = self.write(which, packet);
            let consumed = r.input_consumed == 1;
            self.act(which, ret, &r, bytes);
            if consumed {
                return (ret, r);
            }
            self.settle();
            self.advance(50);
        }
        panic!("write never accepted");
    }

    fn app(&self, from: bool, len: usize) -> Vec<u8> {
        let (s, d) = match from {
            A => (self.a.local, self.b.local),
            B => (self.b.local, self.a.local),
        };
        ipv4(s, d, len, true)
    }

    fn confirmed(&mut self, which: bool) -> bool {
        self.status(which).value_flags & 4 != 0
    }
}

// ------------------------------------------------------------------ smoke

#[test]
fn pmtu_ffi_two_hosts_confirm_and_exchange() {
    let mut net = Net::new(1, 1);
    let pkt = net.app(A, 200);
    let (ret, r) = net.send_app(A, &pkt);
    assert_eq!((ret, r.kind, r.input_consumed), (0, 1, 1), "{:?}", r);
    assert_eq!(net.b.delivered.len(), 1, "B received A's packet");
    assert_eq!(net.b.delivered[0], pkt);
    assert!(
        net.run_until(60_000, 100, |n| n.confirmed(A)),
        "A confirms: {:?}",
        net.status(A)
    );
    let s = net.status(A);
    assert!(s.confirmed_u >= 1200, "{:?}", s);
}

// ------------------------------------------------------------------ helpers

/// A context on a fresh plain tunnel (and its peer keys), not yet exchanged.
fn lone(policy: u32) -> Side {
    let acct = Arc::new(Accounting::with_manual_clock(1_000));
    install(&acct);
    let (ka, kb) = (keys(), keys());
    let t = plain_tunnel(&ka, &kb, 7);
    let p = path(10, 100, 1472);
    let (r, ctx) = create(t, &config(policy), &p, 1_000);
    assert_eq!(r, 0);
    Side {
        tunnel: t,
        ctx,
        path: p,
        addr: "192.0.2.1:51820".parse().unwrap(),
        local: Ipv4Addr::new(10, 9, 0, 1),
        delivered: Vec::new(),
        feedback: Vec::new(),
        canceled: Vec::new(),
        statuses: Vec::new(),
    }
}

/// `record` laid out in aligned memory at a declared `size`.
fn laid<T: Copy>(record: &T, size: usize) -> Vec<u32> {
    let mut v = vec![0u32; WGP_MAX_RECORD_SIZE as usize / 4 + 2];
    let n = size_of::<T>().min(size);
    unsafe {
        ptr::copy_nonoverlapping(
            record as *const T as *const u8,
            v.as_mut_ptr() as *mut u8,
            n,
        );
    }
    v[0] = size as u32;
    v
}

fn bytes_of(v: &mut [u32]) -> &mut [u8] {
    unsafe { std::slice::from_raw_parts_mut(v.as_mut_ptr() as *mut u8, v.len() * 4) }
}

/// Every header/extension variant of a record, against `call`, which must
/// return `valid` (a non-record outcome) for a well-formed record.
fn check_record<T: Copy>(name: &str, record: &T, call: &mut dyn FnMut(*mut u8) -> i32) {
    let known = size_of::<T>();
    let mut run = |size: usize, edit: &dyn Fn(&mut [u8])| {
        let mut v = laid(record, size);
        edit(bytes_of(&mut v));
        call(v.as_mut_ptr() as *mut u8)
    };
    let refused = |r: i32| r == -1 || r == -2;
    let none = |_: &mut [u8]| {};
    assert!(!refused(run(known, &none)), "{}: known size", name);
    assert!(!refused(run(known + 8, &none)), "{}: zero tail", name);
    assert!(!refused(run(1024, &none)), "{}: 1024", name);
    assert_eq!(run(known - 1, &none), -1, "{}: known-1", name);
    assert_eq!(run(4, &none), -1, "{}: tiny", name);
    assert_eq!(run(1025, &none), -1, "{}: 1025", name);
    for v in [0u32, 2, u32::MAX] {
        let e = move |b: &mut [u8]| b[4..8].copy_from_slice(&v.to_ne_bytes());
        assert_eq!(run(known, &e), -2, "{}: abi {}", name, v);
    }
    for bit in 0..32 {
        let e = move |b: &mut [u8]| b[8..12].copy_from_slice(&(1u32 << bit).to_ne_bytes());
        assert_eq!(run(known, &e), -2, "{}: flag bit {}", name, bit);
        let e = move |b: &mut [u8]| b[12..16].copy_from_slice(&(1u32 << bit).to_ne_bytes());
        assert_eq!(run(known, &e), -2, "{}: reserved bit {}", name, bit);
    }
    let at_known = move |b: &mut [u8]| b[known] = 1;
    assert_eq!(run(known + 8, &at_known), -2, "{}: nonzero tail", name);
    let at_end = |b: &mut [u8]| b[1023] = 0x80;
    assert_eq!(run(1024, &at_end), -2, "{}: nonzero tail end", name);
}

fn ptr_u8<T>(r: &T) -> *const u8 {
    r as *const T as *const u8
}

fn offsets_of<T>(r: &T, fields: &[*const u8]) -> Vec<usize> {
    let base = ptr_u8(r) as usize;
    fields.iter().map(|f| *f as usize - base).collect()
}

// ------------------------------------------------------------------ 1. ABI

#[test]
fn pmtu_ffi_layout_is_pinned() {
    // Independent literal expectations from R3 section 9.
    let sizes = [
        (size_of::<wgp_u64>(), 8),
        (size_of::<wgp_hdr>(), 16),
        (size_of::<wgp_config_v1>(), 64),
        (size_of::<wgp_path_v1>(), 56),
        (size_of::<wgp_rx_v1>(), 104),
        (size_of::<wgp_limits_v1>(), 32),
        (size_of::<wgp_inner_v1>(), 64),
        (size_of::<wgp_event_v1>(), 64),
        (size_of::<wgp_result_v1>(), 96),
        (size_of::<wgp_status_v1>(), 192),
        (size_of::<wgp_update_v1>(), 48),
    ];
    for (got, want) in sizes {
        assert_eq!(got, want);
    }
    for a in [
        std::mem::align_of::<wgp_u64>(),
        std::mem::align_of::<wgp_hdr>(),
        std::mem::align_of::<wgp_config_v1>(),
        std::mem::align_of::<wgp_path_v1>(),
        std::mem::align_of::<wgp_rx_v1>(),
        std::mem::align_of::<wgp_limits_v1>(),
        std::mem::align_of::<wgp_inner_v1>(),
        std::mem::align_of::<wgp_event_v1>(),
        std::mem::align_of::<wgp_result_v1>(),
        std::mem::align_of::<wgp_status_v1>(),
        std::mem::align_of::<wgp_update_v1>(),
    ] {
        assert_eq!(a, 4);
    }
    // wgp_u64 is a numeric pair, low word first.
    let v = wgp_u64::new(0x1122_3344_5566_7788);
    assert_eq!((v.lo, v.hi), (0x5566_7788, 0x1122_3344));
    assert_eq!(v.get(), 0x1122_3344_5566_7788);
    let u = wgp_u64::default();
    assert_eq!(offsets_of(&u, &[ptr_u8(&u.lo), ptr_u8(&u.hi)]), [0, 4]);
    let h = wgp_hdr::default();
    assert_eq!(
        offsets_of(
            &h,
            &[
                ptr_u8(&h.struct_size),
                ptr_u8(&h.abi_version),
                ptr_u8(&h.flags),
                ptr_u8(&h.reserved)
            ]
        ),
        [0, 4, 8, 12]
    );
    let c = wgp_config_v1::default();
    assert_eq!(
        offsets_of(
            &c,
            &[
                ptr_u8(&c.policy),
                ptr_u8(&c.family),
                ptr_u8(&c.base_u),
                ptr_u8(&c.floor_u),
                ptr_u8(&c.maximum_u),
                ptr_u8(&c.fallback_u),
                ptr_u8(&c.bootstrap_u),
                ptr_u8(&c.receive_max_u),
                ptr_u8(&c.host_features),
                ptr_u8(&c.profile_id),
                ptr_u8(&c.reserved)
            ]
        ),
        [16, 20, 24, 28, 32, 36, 40, 44, 48, 52, 56]
    );
    let p = wgp_path_v1::default();
    assert_eq!(
        offsets_of(
            &p,
            &[
                ptr_u8(&p.path_generation),
                ptr_u8(&p.profile_generation),
                ptr_u8(&p.hard_u),
                ptr_u8(&p.ip_header_bytes),
                ptr_u8(&p.qualification_bits),
                ptr_u8(&p.family),
                ptr_u8(&p.reserved)
            ]
        ),
        [16, 24, 32, 36, 40, 44, 48]
    );
    let x = wgp_rx_v1::default();
    assert_eq!(
        offsets_of(
            &x,
            &[
                ptr_u8(&x.candidate_path),
                ptr_u8(&x.source_family),
                ptr_u8(&x.source_port),
                ptr_u8(&x.source_address),
                ptr_u8(&x.original_u),
                ptr_u8(&x.receive_flags)
            ]
        ),
        [16, 72, 76, 80, 96, 100]
    );
    let l = wgp_limits_v1::default();
    assert_eq!(
        offsets_of(
            &l,
            &[
                ptr_u8(&l.transport_u),
                ptr_u8(&l.control_u),
                ptr_u8(&l.candidate_u),
                ptr_u8(&l.reserved)
            ]
        ),
        [16, 20, 24, 28]
    );
    let i = wgp_inner_v1::default();
    assert_eq!(
        offsets_of(
            &i,
            &[
                ptr_u8(&i.local_ipv4),
                ptr_u8(&i.local_ipv6),
                ptr_u8(&i.address_flags),
                ptr_u8(&i.reserved)
            ]
        ),
        [16, 20, 36, 40]
    );
    let e = wgp_event_v1::default();
    assert_eq!(
        offsets_of(
            &e,
            &[
                ptr_u8(&e.kind),
                ptr_u8(&e.code),
                ptr_u8(&e.handle),
                ptr_u8(&e.accepted_at_ms),
                ptr_u8(&e.path_generation),
                ptr_u8(&e.profile_generation),
                ptr_u8(&e.actual_u),
                ptr_u8(&e.numeric_limit_u)
            ]
        ),
        [16, 20, 24, 32, 40, 48, 56, 60]
    );
    let r = wgp_result_v1::default();
    assert_eq!(
        offsets_of(
            &r,
            &[
                ptr_u8(&r.kind),
                ptr_u8(&r.code),
                ptr_u8(&r.handle),
                ptr_u8(&r.path_generation),
                ptr_u8(&r.session_generation),
                ptr_u8(&r.profile_generation),
                ptr_u8(&r.evidence_generation),
                ptr_u8(&r.output_len),
                ptr_u8(&r.required_len),
                ptr_u8(&r.allowed_len),
                ptr_u8(&r.input_consumed),
                ptr_u8(&r.next_deadline_ms),
                ptr_u8(&r.event_flags),
                ptr_u8(&r.reason)
            ]
        ),
        [16, 20, 24, 32, 40, 48, 56, 64, 68, 72, 76, 80, 88, 92]
    );
    let s = wgp_status_v1::default();
    assert_eq!(
        offsets_of(
            &s,
            &[
                ptr_u8(&s.state),
                ptr_u8(&s.tier),
                ptr_u8(&s.capability_outcome),
                ptr_u8(&s.reason),
                ptr_u8(&s.path_generation),
                ptr_u8(&s.session_generation),
                ptr_u8(&s.profile_generation),
                ptr_u8(&s.evidence_generation),
                ptr_u8(&s.operational_u),
                ptr_u8(&s.configured_u),
                ptr_u8(&s.hinted_u),
                ptr_u8(&s.confirmed_u),
                ptr_u8(&s.inner_mps),
                ptr_u8(&s.upper_u),
                ptr_u8(&s.confirmation_age_ms),
                ptr_u8(&s.next_deadline_ms),
                ptr_u8(&s.value_flags),
                ptr_u8(&s.attempts),
                ptr_u8(&s.queued_inner_bytes),
                ptr_u8(&s.pending_count),
                ptr_u8(&s.confirmation_due_ms),
                ptr_u8(&s.evidence_expiry_ms),
                ptr_u8(&s.activation_deadline_ms),
                ptr_u8(&s.readiness_deadline_ms),
                ptr_u8(&s.evidence_scope),
                ptr_u8(&s.upper_provenance),
                ptr_u8(&s.operational_provenance),
                ptr_u8(&s.observed_u),
                ptr_u8(&s.outstanding_outputs),
                ptr_u8(&s.inbound_base_seen),
                ptr_u8(&s.reserved)
            ]
        ),
        [
            16, 20, 24, 28, 32, 40, 48, 56, 64, 68, 72, 76, 80, 84, 88, 96, 104, 108, 112, 116,
            120, 128, 136, 144, 152, 156, 160, 164, 168, 172, 176
        ]
    );
    let u = wgp_update_v1::default();
    assert_eq!(
        offsets_of(
            &u,
            &[
                ptr_u8(&u.update_mask),
                ptr_u8(&u.content_padding_mtu),
                ptr_u8(&u.keepalive_low),
                ptr_u8(&u.keepalive_high),
                ptr_u8(&u.new_profile_generation),
                ptr_u8(&u.reserved)
            ]
        ),
        [16, 20, 24, 28, 32, 40]
    );
    // The nine signatures, exactly (R3 section 9).
    type Tun = *const Mutex<Tunn>;
    type Ctx = *mut wireguard_pmtu_v1;
    let _: unsafe extern "C" fn(
        Tun,
        *const wgp_config_v1,
        *const wgp_path_v1,
        wgp_u64,
        *mut Ctx,
    ) -> i32 = wireguard_pmtu_create_v1;
    let _: unsafe extern "C" fn(Ctx, *const wgp_path_v1, wgp_u64) -> i32 = wireguard_pmtu_path_v1;
    let _: unsafe extern "C" fn(Ctx, *const wgp_update_v1, wgp_u64) -> i32 =
        wireguard_pmtu_update_v1;
    let _: unsafe extern "C" fn(
        Ctx,
        *const u8,
        u32,
        *const wgp_inner_v1,
        *const wgp_limits_v1,
        wgp_u64,
        *mut u8,
        u32,
        *mut wgp_result_v1,
    ) -> i32 = wireguard_pmtu_write_v1;
    let _: unsafe extern "C" fn(
        Ctx,
        *const u8,
        u32,
        *const wgp_rx_v1,
        *const wgp_limits_v1,
        wgp_u64,
        *mut u8,
        u32,
        *mut wgp_result_v1,
    ) -> i32 = wireguard_pmtu_read_v1;
    let _: unsafe extern "C" fn(
        Ctx,
        *const wgp_limits_v1,
        wgp_u64,
        *mut u8,
        u32,
        *mut wgp_result_v1,
    ) -> i32 = wireguard_pmtu_poll_v1;
    let _: unsafe extern "C" fn(Ctx, *const wgp_event_v1, wgp_u64) -> i32 = wireguard_pmtu_event_v1;
    let _: unsafe extern "C" fn(Ctx, wgp_u64, *mut wgp_status_v1) -> i32 = wireguard_pmtu_status_v1;
    let _: unsafe extern "C" fn(Ctx) = wireguard_pmtu_destroy_v1;
    // The legacy record and error numbers are unchanged; 20 is appended.
    assert_eq!(size_of::<wireguard_packet_info>(), 48);
    use crate::noise::errors::WireGuardError as W;
    let legacy = [
        W::DestinationBufferTooSmall as u32,
        W::IncorrectPacketLength as u32,
        W::UnexpectedPacket as u32,
        W::WrongPacketType as u32,
        W::WrongIndex as u32,
        W::WrongKey as u32,
        W::InvalidTai64nTimestamp as u32,
        W::WrongTai64nTimestamp as u32,
        W::InvalidMac as u32,
        W::InvalidAeadTag as u32,
        W::InvalidCounter as u32,
        W::DuplicateCounter as u32,
        W::InvalidPacket as u32,
        W::NoCurrentSession as u32,
        W::LockFailed as u32,
        W::ConnectionExpired as u32,
        W::UnderLoad as u32,
        W::PacketQueueFull as u32,
        W::OutputBudgetExceeded as u32,
        W::InvalidPacketInfo as u32,
    ];
    assert_eq!(legacy.to_vec(), (0..20).collect::<Vec<u32>>());
    assert_eq!(W::PmtuApiRequired as u32, 20);
}

#[test]
fn pmtu_ffi_record_extensions_are_checked() {
    let s = lone(1);
    let ctx = s.ctx;
    let now = wgp_u64::new(2_000);
    let lim = open_limits();
    let mut dst = vec![0u8; 2048];
    let mut res = result();
    // config: a disabled create attaches nothing (1) when the record is valid.
    let ka = keys();
    let kb = keys();
    let spare = plain_tunnel(&ka, &kb, 9);
    let p = path(10, 100, 1472);
    check_record("config", &config(0), &mut |c| {
        let mut out = ptr::null_mut();
        unsafe { wireguard_pmtu_create_v1(spare, c as *const _, &p, now, &mut out) }
    });
    check_record("path", &path(5, 100, 1472), &mut |c| unsafe {
        wireguard_pmtu_path_v1(ctx, c as *const _, now)
    });
    check_record("limits", &lim, &mut |c| unsafe {
        let mut r = result();
        wireguard_pmtu_poll_v1(ctx, c as *const _, now, dst.as_mut_ptr(), 2048, &mut r)
    });
    check_record("result", &result(), &mut |c| unsafe {
        wireguard_pmtu_poll_v1(ctx, &lim, now, dst.as_mut_ptr(), 2048, c as *mut _)
    });
    check_record("status", &status_rec(), &mut |c| unsafe {
        wireguard_pmtu_status_v1(ctx, now, c as *mut _)
    });
    check_record("event", &event(1, 99, &s.path), &mut |c| unsafe {
        wireguard_pmtu_event_v1(ctx, c as *const _, now)
    });
    let upd = wgp_update_v1 {
        hdr: hdr_of(size_of::<wgp_update_v1>()),
        update_mask: 1,
        content_padding_mtu: 1280,
        new_profile_generation: wgp_u64::new(1),
        ..Default::default()
    };
    check_record("update", &upd, &mut |c| unsafe {
        wireguard_pmtu_update_v1(ctx, c as *const _, now)
    });
    let pkt = ipv4(
        Ipv4Addr::new(10, 9, 0, 1),
        Ipv4Addr::new(10, 9, 0, 2),
        100,
        true,
    );
    check_record("inner", &inner(s.local), &mut |c| unsafe {
        wireguard_pmtu_write_v1(
            ctx,
            pkt.as_ptr(),
            100,
            c as *const _,
            &lim,
            now,
            dst.as_mut_ptr(),
            2048,
            &mut res,
        )
    });
    let datagram = [0u8; 148];
    let stale = path(1, 100, 1472);
    let x = rx(&stale, "192.0.2.9:1".parse().unwrap(), 148);
    check_record("rx", &x, &mut |c| unsafe {
        wireguard_pmtu_read_v1(
            ctx,
            datagram.as_ptr(),
            148,
            c as *const _,
            &lim,
            now,
            dst.as_mut_ptr(),
            2048,
            &mut res,
        )
    });
    // The nested candidate path header: exactly 56, version 1, no flags.
    let read = |x: &wgp_rx_v1| unsafe {
        let mut dst = vec![0u8; 2048];
        let mut r = result();
        wireguard_pmtu_read_v1(
            ctx,
            datagram.as_ptr(),
            148,
            x,
            &open_limits(),
            now,
            dst.as_mut_ptr(),
            2048,
            &mut r,
        )
    };
    for (size, abi, flags, want) in [
        (55, 1, 0, -1),
        (57, 1, 0, -1),
        (56, 2, 0, -2),
        (56, 1, 4, -2),
    ] {
        let mut y = x;
        y.candidate_path.hdr.struct_size = size;
        y.candidate_path.hdr.abi_version = abi;
        y.candidate_path.hdr.flags = flags;
        assert_eq!(read(&y), want, "nested {} {} {}", size, abi, flags);
    }
    // Body reserved fields and unknown bits.
    let mut y = x;
    y.receive_flags = 4;
    assert_eq!(read(&y), -2, "unknown receive flag");
    let mut y = x;
    y.candidate_path.reserved[1] = 1;
    assert_eq!(read(&y), -2, "nested reserved");
    // An unknown qualification bit in the candidate path is an unknown field
    // bit: -2, and no byte of the result record is written.
    let mut y = x;
    y.candidate_path.qualification_bits = 31 | 32;
    let mut r = wgp_result_v1 {
        kind: 0x5a5a_5a5a,
        code: 0x5a5a_5a5a,
        next_deadline_ms: wgp_u64::new(0x5a5a_5a5a_5a5a_5a5a),
        reason: 0x5a5a_5a5a,
        ..result()
    };
    let untouched = r;
    let mut out = vec![0u8; 2048];
    let rc = unsafe {
        wireguard_pmtu_read_v1(
            ctx,
            datagram.as_ptr(),
            148,
            &y,
            &open_limits(),
            now,
            out.as_mut_ptr(),
            2048,
            &mut r,
        )
    };
    assert_eq!(rc, -2, "unknown candidate qualification bit");
    assert_eq!(r, untouched, "a -2 read wrote the result record");
    let mut cfg = config(0);
    cfg.reserved[0] = 1;
    let mut out = ptr::null_mut();
    assert_eq!(
        unsafe { wireguard_pmtu_create_v1(spare, &cfg, &p, now, &mut out) },
        -2
    );
    let mut l = open_limits();
    l.reserved = 1;
    assert_eq!(
        unsafe { wireguard_pmtu_poll_v1(ctx, &l, now, dst.as_mut_ptr(), 2048, &mut res) },
        -2
    );
    let mut i = inner(s.local);
    i.address_flags = 4;
    let w = |i: &wgp_inner_v1| unsafe {
        let mut r = result();
        let mut dst = vec![0u8; 2048];
        wireguard_pmtu_write_v1(
            ctx,
            pkt.as_ptr(),
            100,
            i,
            &lim,
            now,
            dst.as_mut_ptr(),
            2048,
            &mut r,
        )
    };
    assert_eq!(w(&i), -2, "unknown address flag");
    let mut i = inner(s.local);
    i.reserved[5] = 1;
    assert_eq!(w(&i), -2, "inner reserved");
    let mut u = upd;
    u.update_mask = 4;
    assert_eq!(unsafe { wireguard_pmtu_update_v1(ctx, &u, now) }, -2);
    let mut u = upd;
    u.reserved[0] = 1;
    assert_eq!(unsafe { wireguard_pmtu_update_v1(ctx, &u, now) }, -2);
    unsafe { tunnel_free(spare) };
}

#[test]
fn pmtu_ffi_pointer_ranges_validate_before_borrow() {
    let s = lone(1);
    let ctx = s.ctx;
    let now = wgp_u64::new(2_000);
    let lim = open_limits();
    let pkt = ipv4(
        Ipv4Addr::new(10, 9, 0, 1),
        Ipv4Addr::new(10, 9, 0, 2),
        100,
        true,
    );
    let i = inner(s.local);
    let draws = || unsafe { seams::owner(ctx, |o| o.draws.len()) };
    let before = draws();
    // A sentinel result: a refused call writes none of it.
    let sentinel = || {
        let mut r = result();
        r.kind = 0xAAAA_AAAA;
        r.reason = 0x5555_5555;
        r
    };
    let untouched = |r: &wgp_result_v1| r.kind == 0xAAAA_AAAA && r.reason == 0x5555_5555;
    let mut buf = vec![0u32; 1024];
    let base = buf.as_mut_ptr() as *mut u8;
    unsafe {
        let mut r = sentinel();
        // NULL context, NULL mandatory records.
        assert_eq!(
            wireguard_pmtu_poll_v1(ptr::null_mut(), &lim, now, base, 64, &mut r),
            -1
        );
        assert_eq!(
            wireguard_pmtu_poll_v1(ctx, ptr::null(), now, base, 64, &mut r),
            -1
        );
        assert_eq!(
            wireguard_pmtu_poll_v1(ctx, &lim, now, base, 64, ptr::null_mut()),
            -1
        );
        assert_eq!(wireguard_pmtu_status_v1(ctx, now, ptr::null_mut()), -1);
        assert_eq!(wireguard_pmtu_event_v1(ctx, ptr::null(), now), -1);
        assert_eq!(wireguard_pmtu_path_v1(ctx, ptr::null(), now), -1);
        assert_eq!(wireguard_pmtu_update_v1(ctx, ptr::null(), now), -1);
        assert!(untouched(&r));
        // A misaligned record.
        let mis = base.add(1) as *mut wgp_result_v1;
        ptr::copy_nonoverlapping(ptr_u8(&result()), mis as *mut u8, 96);
        assert_eq!(
            wireguard_pmtu_poll_v1(ctx, &lim, now, ptr::null_mut(), 0, mis),
            -1
        );
        // NULL data with a nonzero length; NULL with zero is a valid empty one.
        let mut r = sentinel();
        assert_eq!(
            wireguard_pmtu_write_v1(
                ctx,
                ptr::null(),
                100,
                &i,
                &lim,
                now,
                base.add(1024),
                2048,
                &mut r
            ),
            -1
        );
        assert!(untouched(&r));
        assert_eq!(
            wireguard_pmtu_poll_v1(ctx, &lim, now, ptr::null_mut(), 64, &mut r),
            -1
        );
        assert!(untouched(&r));
        let r0 = wireguard_pmtu_poll_v1(ctx, &lim, now, ptr::null_mut(), 0, &mut r);
        assert!(r0 >= 0, "storage-free poll {}", r0);
        // A range whose end overflows is refused before any byte of it is read.
        let mut r = sentinel();
        let wild = (usize::MAX - 8) as *const u8;
        assert_eq!(
            wireguard_pmtu_write_v1(ctx, wild, 100, &i, &lim, now, base.add(1024), 2048, &mut r),
            -1
        );
        assert!(untouched(&r));
        // Overlaps: dst with the result, src with dst, a record with dst.
        let mut big = vec![0u32; 2048];
        let b = big.as_mut_ptr() as *mut u8;
        let res_in_dst = b.add(256) as *mut wgp_result_v1;
        ptr::copy_nonoverlapping(ptr_u8(&sentinel()), res_in_dst as *mut u8, 96);
        assert_eq!(
            wireguard_pmtu_poll_v1(ctx, &lim, now, b, 4096, res_in_dst),
            -1
        );
        assert!(untouched(&*res_in_dst));
        let mut r = sentinel();
        ptr::copy_nonoverlapping(pkt.as_ptr(), b, 100);
        assert_eq!(
            wireguard_pmtu_write_v1(ctx, b, 100, &i, &lim, now, b.add(50), 2048, &mut r),
            -1,
            "src overlaps dst"
        );
        let lim_in_dst = b.add(4096) as *mut wgp_limits_v1;
        ptr::copy_nonoverlapping(ptr_u8(&lim), lim_in_dst as *mut u8, 32);
        assert_eq!(
            wireguard_pmtu_poll_v1(ctx, lim_in_dst, now, b.add(4000), 2048, &mut r),
            -1,
            "record overlaps dst"
        );
        assert!(untouched(&r));
        // A record whose declared extension overlaps another range.
        let mut ext = result();
        ext.hdr.struct_size = 512;
        let res_ext = b.add(6000) as *mut wgp_result_v1;
        ptr::write_bytes(res_ext as *mut u8, 0, 512);
        ptr::copy_nonoverlapping(ptr_u8(&ext), res_ext as *mut u8, 96);
        assert_eq!(
            wireguard_pmtu_poll_v1(ctx, &lim, now, b.add(6400), 256, res_ext),
            -1,
            "declared tail overlaps dst"
        );
    }
    // None of the refusals drew an output handle or touched the owner.
    assert_eq!(draws(), before);
    drop(buf);
}

#[test]
fn pmtu_ffi_result_headers_tails_and_errors() {
    let s = lone(1);
    let ctx = s.ctx;
    let now = wgp_u64::new(2_000);
    let i = inner(s.local);
    let pkt = ipv4(
        Ipv4Addr::new(10, 9, 0, 1),
        Ipv4Addr::new(10, 9, 0, 2),
        100,
        true,
    );
    // A result declared at 160 bytes: the library writes [16, 96) only.
    let mut mem = vec![0u32; 40];
    let rp = mem.as_mut_ptr() as *mut wgp_result_v1;
    let mut h = result();
    h.hdr.struct_size = 160;
    unsafe { ptr::copy_nonoverlapping(ptr_u8(&h), rp as *mut u8, 96) };
    let bytes =
        |m: &[u32]| unsafe { std::slice::from_raw_parts(m.as_ptr() as *const u8, 160).to_vec() };
    // An after-validation error: zero limits are -3, written in full.
    let zero = limits(0, 1472, 1472);
    let mut dst = vec![0u8; 2048];
    let r = unsafe {
        wireguard_pmtu_write_v1(
            ctx,
            pkt.as_ptr(),
            100,
            &i,
            &zero,
            now,
            dst.as_mut_ptr(),
            2048,
            rp,
        )
    };
    assert_eq!(r, -3);
    let b = bytes(&mem);
    assert_eq!(&b[0..16], &ptr_u8_slice(&h.hdr)[..], "header preserved");
    assert!(b[96..160].iter().all(|&x| x == 0), "tail never written");
    let out = unsafe { ptr::read(rp) };
    assert_eq!((out.kind, out.code, out.input_consumed), (0, 3, 0));
    // Without a session a write answers a handshake it owns, consumed 0.
    let open = open_limits();
    let r = unsafe {
        wireguard_pmtu_write_v1(
            ctx,
            pkt.as_ptr(),
            100,
            &i,
            &open,
            now,
            dst.as_mut_ptr(),
            2048,
            rp,
        )
    };
    let out = unsafe { ptr::read(rp) };
    assert_eq!(r, 0);
    assert_eq!((out.kind, out.code, out.input_consumed), (1, 0, 0));
    assert_eq!(
        out.event_flags & (32 | 128),
        32 | 128,
        "handle valid, control output"
    );
    assert_ne!(out.handle.get(), 0);
    assert_eq!(out.output_len, 148, "a plain initiation");
    assert_eq!(out.path_generation.get(), 10);
    assert_eq!(out.profile_generation.get(), 100);
    assert!(bytes(&mem)[96..160].iter().all(|&x| x == 0));
    // A short destination: -8 with the sizes, nothing consumed.
    let mut tiny = vec![0u8; 8];
    let r = unsafe { wireguard_pmtu_poll_v1(ctx, &open, now, tiny.as_mut_ptr(), 8, rp) };
    let out = unsafe { ptr::read(rp) };
    assert!(r >= 0, "poll {}", r);
    assert_eq!(out.code, 0, "code is 0 for a nonnegative return");
    // Status writes [16, 192) only, keeping a declared tail.
    let mut sm = vec![0u32; 64];
    let sp = sm.as_mut_ptr() as *mut wgp_status_v1;
    let mut sh = status_rec();
    sh.hdr.struct_size = 256;
    unsafe { ptr::copy_nonoverlapping(ptr_u8(&sh), sp as *mut u8, 192) };
    assert_eq!(unsafe { wireguard_pmtu_status_v1(ctx, now, sp) }, 0);
    let sb = unsafe { std::slice::from_raw_parts(sm.as_ptr() as *const u8, 256) };
    assert_eq!(&sb[0..16], &ptr_u8_slice(&sh.hdr)[..]);
    assert!(sb[192..256].iter().all(|&x| x == 0));
    let st = unsafe { ptr::read(sp) };
    assert_eq!(st.state, 1, "capability");
    assert_eq!(st.tier, 1, "E");
    assert_eq!(st.outstanding_outputs, 1, "the handshake is owned");
    assert_eq!(st.value_flags & 1, 1, "operational present");
    // The R3 return namespace as Rust errors.
    use crate::pmtu::OwnerError as E;
    let codes = [
        (E::InvalidRecord, 1),
        (E::Unsupported, 2),
        (E::InvalidBounds, 3),
        (E::Busy, 4),
        (E::TransportUnqualified, 5),
        (E::BootstrapProfileTooLarge, 6),
        (E::StaleHandle, 7),
        (E::DestinationTooSmall, 8),
        (E::Entropy, 9),
        (E::UnsupportedAdapter, 10),
        (E::Unavailable, 11),
        (E::OversizedInner, 12),
        (E::InnerIpv6Unsupported, 13),
        (E::SendOutcomeUnknown, 14),
    ];
    for (e, n) in codes {
        assert_eq!(e as i32, n);
    }
    use crate::pmtu::OutputKind as K;
    assert_eq!(
        [
            K::None,
            K::Network,
            K::InnerIpv4,
            K::InnerIpv6,
            K::Feedback,
            K::StatusChanged,
            K::Canceled
        ]
        .map(|k| k as u32),
        [0, 1, 2, 3, 4, 5, 6]
    );
    use crate::pmtu::OwnerReason as Re;
    let reasons = [
        Re::None,
        Re::Config,
        Re::PathChanged,
        Re::SessionChanged,
        Re::EvidenceExpired,
        Re::ConfirmationDeferred,
        Re::CapabilityUnconfirmed,
        Re::UnsupportedVersion,
        Re::TransportNotQualified,
        Re::BootstrapProfileTooLarge,
        Re::LocalBound,
        Re::NoReturnEvidence,
        Re::SendOutcomeUnknown,
        Re::Idle,
        Re::ProfileChanged,
        Re::Disabled,
        Re::ContradictorySizes,
        Re::LegacyApiRefused,
        Re::PartialDrop,
        Re::OversizedInner,
        Re::ActivationExpired,
        Re::ReadinessHandoffExpired,
    ];
    for (n, r) in reasons.iter().enumerate() {
        assert_eq!(*r as usize, n);
    }
    use crate::pmtu::event_flags as F;
    assert_eq!(
        [
            F::INPUT_ACCEPTED,
            F::PEER_AUTHENTICATED,
            F::PATH_ADOPTED,
            F::SESSION_CHANGED,
            F::MORE_WORK,
            F::HANDLE_VALID,
            F::PROBE_OUTPUT,
            F::CONTROL_OUTPUT,
            F::APPLICATION_OUTPUT
        ],
        [1, 2, 4, 8, 16, 32, 64, 128, 256]
    );
}

fn ptr_u8_slice(h: &wgp_hdr) -> [u8; 16] {
    let mut b = [0u8; 16];
    unsafe { ptr::copy_nonoverlapping(ptr_u8(h), b.as_mut_ptr(), 16) };
    b
}

/// A legacy write through the oldest entry point on `t`: its result op.
fn legacy_write(t: Tunnel) -> (u32, usize) {
    let pkt = ipv4(
        Ipv4Addr::new(10, 9, 0, 1),
        Ipv4Addr::new(10, 9, 0, 2),
        100,
        true,
    );
    let mut dst = vec![0u8; 2048];
    let r = unsafe { wireguard_write(t, pkt.as_ptr(), 100, dst.as_mut_ptr(), 2048) };
    (r.op as u32, r.size)
}

fn op_seq(t: Tunnel) -> u64 {
    unsafe { &*t }.lock().op_state_mut().op_seq()
}

fn attached(t: Tunnel) -> bool {
    unsafe { &*t }.lock().pmtu_attached()
}

#[test]
fn pmtu_ffi_disabled_and_failed_attach_are_transactional() {
    let acct = Arc::new(Accounting::with_manual_clock(1_000));
    install(&acct);
    let (ka, kb) = (keys(), keys());
    let p = path(10, 100, 1472);
    let fresh = || plain_tunnel(&ka, &kb, 3);
    let check_untouched = |t: Tunnel, what: &str| {
        assert!(!attached(t), "{}: not attached", what);
        let seq = op_seq(t);
        // The legacy API works exactly as before: a write starts a handshake.
        assert_eq!(legacy_write(t).0, 1, "{}: legacy write", what);
        assert_eq!(op_seq(t), seq + 1, "{}: the legacy sequence moves", what);
        assert_eq!(acct.pool_used(), 0);
    };
    // Disabled: 1, *out NULL, no attachment, legacy unchanged.
    let t = fresh();
    let (r, out) = create(t, &config(0), &p, 1_000);
    assert_eq!((r, out), (1, ptr::null_mut()));
    check_untouched(t, "disabled");
    unsafe { tunnel_free(t) };
    // Every refusal: *out NULL after out is validated, nothing attached.
    let mut bad_features = config(1);
    bad_features.host_features = 3;
    let mut unknown_feature = config(1);
    unknown_feature.host_features = 7 | 8;
    let mut profile = config(1);
    profile.profile_id = 2;
    let mut big_max = config(1);
    big_max.maximum_u = 1500;
    let mut policy = config(1);
    policy.policy = 3;
    let mut unqualified = p;
    unqualified.qualification_bits = 31 & !4;
    let mut no_direct = p;
    no_direct.qualification_bits = 31 & !1;
    let mut unknown_bit = p;
    unknown_bit.qualification_bits = 31 | 32;
    let mut zero_gen = p;
    zero_gen.path_generation = wgp_u64::new(0);
    let mut family = config(1);
    family.family = 6;
    let cases: Vec<(&str, wgp_config_v1, wgp_path_v1, i32)> = vec![
        ("host features", bad_features, p, -10),
        ("unknown feature", unknown_feature, p, -2),
        ("profile", profile, p, -2),
        ("outer cap above 1500", big_max, p, -3),
        ("policy", policy, p, -3),
        ("unqualified", config(1), unqualified, -5),
        ("no direct UDP", config(1), no_direct, -10),
        ("unknown qualification", config(1), unknown_bit, -2),
        ("zero generation", config(1), zero_gen, -3),
        ("family mismatch", family, p, -3),
    ];
    for (what, cfg, path_rec, want) in cases {
        let t = fresh();
        let (r, out) = create(t, &cfg, &path_rec, 1_000);
        assert_eq!((r, out), (want, ptr::null_mut()), "{}", what);
        check_untouched(t, what);
        unsafe { tunnel_free(t) };
    }
    // An unrepresentable mandatory bootstrap: S1 pushes the initiation past
    // the 548-byte IPv4 floor (deterministic `mandatory_sizes`).
    let mut params = s4_params(0);
    params.s1_init_junk = 450;
    let t = awg_tunnel(&ka, &kb, 3, &params);
    let (r, out) = create(t, &config(1), &p, 1_000);
    assert_eq!((r, out), (-6, ptr::null_mut()), "bootstrap too large");
    assert!(!attached(t));
    unsafe { tunnel_free(t) };
    // Entropy failure: -9, and no attachment token was spent.
    let t = fresh();
    acct.set_next_attachment(77);
    FAIL_ENTROPY.with(|f| f.set(true));
    let (r, out) = create(t, &config(1), &p, 1_000);
    assert_eq!((r, out), (-9, ptr::null_mut()));
    check_untouched(t, "entropy");
    let t2 = fresh();
    let (r, ctx) = create(t2, &config(1), &p, 1_000);
    assert_eq!(r, 0);
    assert_eq!(
        unsafe { seams::owner(ctx, |o| o.token()) },
        77,
        "token unspent"
    );
    unsafe {
        wireguard_pmtu_destroy_v1(ctx);
        tunnel_free(t2);
        tunnel_free(t);
    }
    // NULL out: -1, nothing touched; NULL tunnel with a valid out: -1, NULL.
    let t = fresh();
    let r =
        unsafe { wireguard_pmtu_create_v1(t, &config(1), &p, wgp_u64::new(1), ptr::null_mut()) };
    assert_eq!(r, -1);
    assert!(!attached(t));
    let mut out = 8usize as *mut wireguard_pmtu_v1;
    let r =
        unsafe { wireguard_pmtu_create_v1(ptr::null(), &config(1), &p, wgp_u64::new(1), &mut out) };
    assert_eq!((r, out), (-1, ptr::null_mut()));
    unsafe { tunnel_free(t) };
}

// ------------------------------------------------------------------ 2. ownership

#[test]
fn pmtu_ffi_exclusive_attach_and_destroy() {
    let acct = Arc::new(Accounting::with_manual_clock(1_000));
    install(&acct);
    let (ka, kb) = (keys(), keys());
    let t = plain_tunnel(&ka, &kb, 4);
    let p = path(10, 100, 1472);
    let (r, first) = create(t, &config(1), &p, 1_000);
    assert_eq!(r, 0);
    // A second attach is busy and replaces nothing.
    let (r, second) = create(t, &config(2), &p, 1_000);
    assert_eq!((r, second), (-4, ptr::null_mut()));
    let mut st = status_rec();
    assert_eq!(
        unsafe { wireguard_pmtu_status_v1(first, wgp_u64::new(1_001), &mut st) },
        0
    );
    let token = unsafe { seams::owner(first, |o| o.token()) };
    assert!(attached(t));
    // Destroy NULL is a no-op; destroy then re-create is a fresh owner.
    unsafe { wireguard_pmtu_destroy_v1(ptr::null_mut()) };
    unsafe { wireguard_pmtu_destroy_v1(first) };
    assert!(!attached(t));
    assert_eq!(legacy_write(t).0, 1, "legacy restored after destroy");
    let (r, again) = create(t, &config(1), &p, 1_000);
    assert_eq!(r, 0);
    assert!(
        unsafe { seams::owner(again, |o| o.token()) } > token,
        "never reused"
    );
    unsafe {
        wireguard_pmtu_destroy_v1(again);
        tunnel_free(t);
    }
    // Teardown with every slot occupied and a retained original.
    let mut net = Net::new(1, 1);
    net.handshake_by_hand();
    // Initiated: A's own CAP_REQ, unsent.
    let (_cap, _) = net.take_len(A, 160).expect("A's CAP_REQ, held");
    // Response: B's CAP_REQ answered by A, unsent.
    let (bcap, bcap_bytes) = net.take_len(B, 160).expect("B's CAP_REQ");
    assert_eq!(net.sent(B, &bcap, bcap_bytes.len()), 0);
    assert_eq!(net.read(A, &bcap_bytes).0, 1);
    let (_ack, _) = net.take_len(A, 136).expect("A's CAP_ACK, held");
    // Ordinary and retained: a DF=0 original's first fragment, unsent.
    let big = ipv4(net.a.local, net.b.local, 3000, false);
    let (ret, r, _) = net.write(A, &big);
    assert_eq!((ret, r.kind, r.input_consumed), (0, 1, 1), "first fragment");
    assert_eq!(net.acct.pool_used(), 3000);
    assert_eq!(
        net.status(A).outstanding_outputs,
        3,
        "all three classes occupied"
    );
    let acct = Arc::clone(&net.acct);
    drop(net);
    assert_eq!(acct.pool_used(), 0, "teardown released the pool once");
}

/// A tunnel pair with an established session, `a` attached.
fn attached_pair() -> (Net, Vec<u8>) {
    let mut net = Net::new(1, 1);
    let pkt = net.app(A, 120);
    net.send_app(A, &pkt);
    (net, pkt)
}

#[test]
fn pmtu_ffi_legacy_aliases_refuse_before_mutation() {
    let (net, pkt) = attached_pair();
    legacy_aliases_refuse(net, pkt);
}

/// Every legacy alias (the JNI ones call these) refuses A's attached tunnel.
fn legacy_aliases_refuse(mut net: Net, pkt: Vec<u8>) {
    let t = net.a.tunnel;
    net.settle();
    let seq = op_seq(t);
    let tx = net.a.tunn(|t| t.stats().1);
    let mut dst = vec![0u8; 2048];
    let refused = |r: wireguard_result| (r.op as u32, r.size) == (2, 20);
    // Every C alias, with and without metadata: 20, nothing ran.
    let mut info = wireguard_packet_info {
        size: 48,
        ..Default::default()
    };
    info.op_seq_lo = 0xDEAD;
    info.events = 0xBEEF;
    let datagram = [1u8; 64];
    unsafe {
        assert!(refused(wireguard_write(
            t,
            pkt.as_ptr(),
            pkt.len() as u32,
            dst.as_mut_ptr(),
            2048
        )));
        assert!(refused(wireguard_write_ex(
            t,
            pkt.as_ptr(),
            pkt.len() as u32,
            dst.as_mut_ptr(),
            2048,
            &mut info
        )));
        assert!(refused(wireguard_read(
            t,
            datagram.as_ptr(),
            64,
            dst.as_mut_ptr(),
            2048
        )));
        assert!(refused(wireguard_read_ex(
            t,
            datagram.as_ptr(),
            64,
            dst.as_mut_ptr(),
            2048,
            &mut info
        )));
        assert!(refused(wireguard_tick(t, dst.as_mut_ptr(), 2048)));
        assert!(refused(wireguard_tick_ex(
            t,
            dst.as_mut_ptr(),
            2048,
            &mut info
        )));
        assert!(refused(wireguard_force_handshake(
            t,
            dst.as_mut_ptr(),
            2048
        )));
        assert!(refused(wireguard_force_handshake_ex(
            t,
            dst.as_mut_ptr(),
            2048,
            &mut info
        )));
        // The metadata record is not valid on this refusal: never written.
        assert_eq!((info.op_seq_lo, info.events), (0xDEAD, 0xBEEF));
        // Boolean setters: false, no mutation.
        let mtu = net.a.tunn(|t| t.content_padding_mtu());
        assert!(!wireguard_set_content_padding_mtu(t, 1000));
        assert_eq!(net.a.tunn(|t| t.content_padding_mtu()), mtu);
        let (mut lo, mut hi) = (9u32, 9u32);
        assert!(
            wireguard_get_persistent_keepalive_range(t, &mut lo, &mut hi),
            "getter works"
        );
        assert!(!wireguard_set_persistent_keepalive_range(t, 5, 6));
        let (mut lo2, mut hi2) = (9u32, 9u32);
        assert!(wireguard_get_persistent_keepalive_range(
            t, &mut lo2, &mut hi2
        ));
        assert_eq!((lo2, hi2), (lo, hi));
        // Read-only stats keep working.
        let _ = wireguard_stats(t);
    }
    // The public Rust aliases on the same attached tunnel.
    {
        let mut tun = unsafe { &*t }.lock();
        let e20 = |r: &TunnResult| matches!(r, TunnResult::Err(WireGuardError::PmtuApiRequired));
        assert!(e20(&tun.encapsulate(&pkt, &mut dst)));
        assert!(e20(&tun.decapsulate(None, &datagram, &mut dst)));
        assert!(e20(&tun.decapsulate_from(None, &datagram, &mut dst)));
        let (r, kind) = tun.decapsulate_from_with_metadata(None, &datagram, &mut dst);
        assert!(e20(&r) && kind.is_none());
        assert!(e20(&tun.update_timers(&mut dst)));
        assert!(e20(&tun.format_handshake_initiation(&mut dst, true)));
        let psk = tun.preshared_key();
        tun.set_preshared_key(Some([7; 32]));
        assert_eq!(tun.preshared_key(), psk, "void setter is a no-op");
        tun.set_persistent_keepalive(Some(3));
        assert!(!tun.set_persistent_keepalive_range(1, 2));
        tun.set_content_padding_mtu(999);
        assert_ne!(tun.content_padding_mtu(), 999);
        assert_eq!(
            tun.try_set_obfuscation(Default::default(), Default::default()),
            Err(crate::noise::PMTU_API_REQUIRED.to_string())
        );
        tun.set_obfuscation(Default::default(), Default::default());
        let secret = StaticSecret::random_from_rng(OsRng);
        let public = PublicKey::from(&secret);
        tun.set_static_private(secret, public, None);
        assert!(tun.pmtu_has_usable_session(), "keys and sessions untouched");
    }
    assert_eq!(op_seq(t), seq, "no operation sequence was taken");
    assert_eq!(net.a.tunn(|t| t.stats().1), tx, "no byte was encapsulated");
    // The refusals surface once as bounded legacy_api_refused status.
    net.settle();
    assert!(net.a.statuses.contains(&17), "{:?}", net.a.statuses);
    // The owning API still works on the same session.
    let (ret, r) = net.send_app(A, &net.app(A, 90));
    assert_eq!((ret, r.kind), (0, 1));
    assert_eq!(net.b.delivered.len(), 2);
}

#[test]
fn pmtu_ffi_unattached_callers_are_unchanged() {
    // A never-attached pair over the legacy API: handshake, data, _ex report.
    let (ka, kb) = (keys(), keys());
    let a = plain_tunnel(&ka, &kb, 1);
    let b = plain_tunnel(&kb, &ka, 2);
    let pkt = ipv4(
        Ipv4Addr::new(10, 9, 0, 1),
        Ipv4Addr::new(10, 9, 0, 2),
        100,
        true,
    );
    let mut d1 = vec![0u8; 2048];
    let mut d2 = vec![0u8; 2048];
    let exchange = |a: Tunnel, b: Tunnel, d1: &mut Vec<u8>, d2: &mut Vec<u8>| unsafe {
        let r = wireguard_force_handshake(a, d1.as_mut_ptr(), 2048);
        assert_eq!(r.op as u32, 1);
        let r = wireguard_read(b, d1.as_ptr(), r.size as u32, d2.as_mut_ptr(), 2048);
        assert_eq!(r.op as u32, 1, "response (error {})", r.size);
        let r = wireguard_read(a, d2.as_ptr(), r.size as u32, d1.as_mut_ptr(), 2048);
        assert_eq!(r.op as u32, 1, "keepalive");
        let r = wireguard_read(b, d1.as_ptr(), r.size as u32, d2.as_mut_ptr(), 2048);
        assert_eq!(r.op as u32, 0);
        let mut info = wireguard_packet_info {
            size: 48,
            ..Default::default()
        };
        let r = wireguard_write_ex(a, pkt.as_ptr(), 100, d1.as_mut_ptr(), 2048, &mut info);
        assert_eq!(r.op as u32, 1);
        assert_eq!(info.written_size, 48, "metadata written");
        let r = wireguard_read(b, d1.as_ptr(), r.size as u32, d2.as_mut_ptr(), 2048);
        assert_eq!((r.op as u32, r.size), (4, 100), "delivered");
        assert_eq!(&d2[..100], &pkt[..]);
    };
    exchange(a, b, &mut d1, &mut d2);
    // A later initiation needs a later TAI64N timestamp.
    let pause = || {
        #[cfg(feature = "mock-instant")]
        mock_instant::thread_local::MockClock::advance(std::time::Duration::from_secs(1));
        #[cfg(not(feature = "mock-instant"))]
        std::thread::sleep(std::time::Duration::from_millis(30));
    };
    pause();
    // Attach and destroy restores exactly that behavior.
    let acct = Arc::new(Accounting::with_manual_clock(1_000));
    install(&acct);
    let (r, ctx) = create(a, &config(2), &path(10, 100, 1472), 1_000);
    assert_eq!(r, 0);
    assert_eq!(legacy_write(a), (2, 20), "refused while attached");
    unsafe { wireguard_pmtu_destroy_v1(ctx) };
    exchange(a, b, &mut d1, &mut d2);
    pause();
    // A disabled create changes nothing at all.
    let seq = op_seq(a);
    let (r, _) = create(a, &config(0), &path(10, 100, 1472), 1_000);
    assert_eq!(r, 1);
    assert_eq!(op_seq(a), seq);
    exchange(a, b, &mut d1, &mut d2);
    unsafe {
        tunnel_free(a);
        tunnel_free(b);
    }
}

fn update(mask: u32, mtu: u32, lo: u32, hi: u32, profile: u64) -> wgp_update_v1 {
    wgp_update_v1 {
        hdr: hdr_of(size_of::<wgp_update_v1>()),
        update_mask: mask,
        content_padding_mtu: mtu,
        keepalive_low: lo,
        keepalive_high: hi,
        new_profile_generation: wgp_u64::new(profile),
        reserved: [0; 2],
    }
}

#[test]
fn pmtu_ffi_update_is_atomic_and_conservative() {
    let (mut net, _) = attached_pair();
    assert!(net.run_until(60_000, 100, |n| n.confirmed(A)));
    let before = net.status(A);
    let mtu = net.a.tunn(|t| t.content_padding_mtu());
    let range = net.a.tunn(|t| t.persistent_keepalive_range());
    let ctx = net.a.ctx;
    let now = net.t();
    // Invalid updates change nothing.
    let invalid = [
        (update(1, 1280, 0, 0, 100), -3, "stale profile token"),
        (update(1, 1280, 0, 0, 50), -3, "older profile token"),
        (update(0, 0, 0, 0, 101), -3, "empty mask"),
        (update(1, 0, 0, 0, 101), -3, "zero MTU"),
        (update(1, 65536, 0, 0, 101), -3, "MTU above 65535"),
        (update(2, 0, 9, 3, 101), -3, "inverted keepalive"),
        (update(1, 1280, 5, 0, 101), -3, "unset keepalive nonzero"),
        (update(2, 7, 1, 2, 101), -3, "unset MTU nonzero"),
        (update(4, 0, 0, 0, 101), -2, "unknown mask bit"),
    ];
    for (u, want, what) in invalid {
        assert_eq!(
            unsafe { wireguard_pmtu_update_v1(ctx, &u, now) },
            want,
            "{}",
            what
        );
        assert_eq!(net.a.tunn(|t| t.content_padding_mtu()), mtu, "{}", what);
        assert_eq!(
            net.a.tunn(|t| t.persistent_keepalive_range()),
            range,
            "{}",
            what
        );
        let s = net.status(A);
        assert_eq!(s.profile_generation.get(), 100, "{}", what);
        assert_eq!(s.confirmed_u, before.confirmed_u, "{}", what);
    }
    // An unsent output is canceled by a valid update.
    let (ret, r, _) = net.write(A, &net.app(A, 100));
    assert_eq!((ret, r.kind), (0, 1));
    let u = update(3, 1280, 25, 25, 101);
    assert_eq!(unsafe { wireguard_pmtu_update_v1(ctx, &u, net.t()) }, 0);
    assert_eq!(net.a.tunn(|t| t.content_padding_mtu()), 1280);
    assert_eq!(
        net.a.tunn(|t| t.persistent_keepalive_range()),
        Some((25, 25))
    );
    let s = net.status(A);
    assert_eq!(s.profile_generation.get(), 101);
    assert_eq!(s.value_flags & 4, 0, "evidence invalidated");
    assert!(
        s.operational_u <= before.operational_u,
        "the cap never rises"
    );
    assert!(s.evidence_generation.get() > before.evidence_generation.get());
    // The canceled handle comes out of the next poll; its Sent is stale.
    let (ret, c, _) = net.poll(A);
    assert_eq!(
        (ret, c.kind, c.handle.get(), c.reason),
        (0, 6, r.handle.get(), 14)
    );
    let mut e = event(1, r.handle.get(), &net.a.path);
    e.actual_u = r.output_len;
    e.accepted_at_ms = net.t();
    assert_eq!(unsafe { wireguard_pmtu_event_v1(ctx, &e, net.t()) }, -7);
    // Outputs from now on carry the new profile token; fresh evidence
    // needs new demand -- the update itself never confirms anything.
    net.a.path.profile_generation = wgp_u64::new(101);
    let pkt = net.app(A, 100);
    net.send_app(A, &pkt);
    let ok = net.run_until(60_000, 100, |n| n.confirmed(A));
    assert!(ok, "reconfirms: {:?}", net.status(A));
}

#[test]
fn pmtu_ffi_owning_capability_is_tunnel_bound() {
    use crate::pmtu::owner::Owner;
    let acct = Arc::new(Accounting::with_manual_clock(1_000));
    let (ka, kb) = (keys(), keys());
    let ta = plain_tunnel(&ka, &kb, 1);
    let tb = plain_tunnel(&ka, &kb, 2);
    let mut a = unsafe { &*ta }.lock();
    let mut b = unsafe { &*tb }.lock();
    let cfg = crate::pmtu::OwnerConfig {
        policy: crate::pmtu::Policy::Preferred,
        family: crate::pmtu::Family::Ipv4,
        base_u: None,
        floor_u: None,
        maximum_u: None,
        fallback_u: None,
        bootstrap_u: None,
        receive_max_u: None,
        host_features: 7,
        profile_id: 1,
    };
    let p = crate::pmtu::PathFacts {
        path_generation: 1,
        profile_generation: 1,
        hard_u: 1472,
        ip_header_bytes: 20,
        qualification_bits: 31,
        family: crate::pmtu::Family::Ipv4,
    };
    let now = crate::pmtu::MonotonicMillis(5);
    let mut owner = Owner::attach(
        &mut a,
        &acct,
        &cfg,
        &p,
        now,
        Box::new(crate::noise::pmtu_control::OsEntropy),
    )
    .unwrap();
    // The capability drives only its own tunnel.
    assert!(owner.status(&mut a, now).is_ok());
    assert_eq!(
        owner.status(&mut b, now),
        Err(crate::pmtu::OwnerError::InvalidRecord)
    );
    assert!(!b.pmtu_attached(), "the other tunnel was not touched");
    let mut dst = vec![0u8; 2048];
    let lim = crate::pmtu::CallLimits {
        transport_u: 1472,
        control_u: 1472,
        candidate_u: 1472,
    };
    let o = owner.poll(&mut b, &lim, now, &mut dst);
    assert_eq!(o.code, Err(crate::pmtu::OwnerError::InvalidRecord));
    assert_eq!(b.op_state_mut().op_seq(), 0);
    // Another tunnel's owner cannot use it, nor can a detached one.
    let mut other = Owner::attach(
        &mut b,
        &acct,
        &cfg,
        &p,
        now,
        Box::new(crate::noise::pmtu_control::OsEntropy),
    )
    .unwrap();
    assert_eq!(
        other.status(&mut a, now),
        Err(crate::pmtu::OwnerError::InvalidRecord)
    );
    owner.detach(&mut a);
    assert!(!a.pmtu_attached());
    assert_eq!(
        owner.status(&mut a, now),
        Err(crate::pmtu::OwnerError::InvalidRecord)
    );
    // A second owner may attach to the released tunnel; the first stays out.
    let mut third = Owner::attach(
        &mut a,
        &acct,
        &cfg,
        &p,
        now,
        Box::new(crate::noise::pmtu_control::OsEntropy),
    )
    .unwrap();
    assert!(third.status(&mut a, now).is_ok());
    assert_eq!(
        owner.status(&mut a, now),
        Err(crate::pmtu::OwnerError::InvalidRecord)
    );
    third.detach(&mut a);
    other.detach(&mut b);
    drop((a, b));
    unsafe {
        tunnel_free(ta);
        tunnel_free(tb);
    }
}

/// What the logging callback saw: lines, and lines that arrived while any
/// lock of the context under test was held.
static LOG_LINES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static LOG_UNDER_LOCK: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static LOG_REENTERED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static LOG_TARGET: std::sync::Mutex<(usize, usize, usize)> = std::sync::Mutex::new((0, 0, 0));

unsafe extern "C" fn record_line(_line: *const std::os::raw::c_char) {
    use std::sync::atomic::Ordering::SeqCst;
    LOG_LINES.fetch_add(1, SeqCst);
    let (ctx, tunnel, acct) = *LOG_TARGET.lock().unwrap();
    if ctx == 0 {
        return;
    }
    let ctx = ctx as *mut wireguard_pmtu_v1;
    let tunnel = tunnel as *const Mutex<Tunn>;
    let acct = &*(acct as *const Accounting);
    let tunnel_free = (*tunnel).try_lock().is_some();
    if !seams::context_unlocked(ctx) || !tunnel_free || acct.any_locked() {
        LOG_UNDER_LOCK.fetch_add(1, SeqCst);
        return;
    }
    // Reentrancy: the host may call back into the same context here. Time
    // 0 is a regression, refused before anything changes -- but only after
    // the context and tunnel locks were taken and released again.
    let mut st = status_rec();
    if wireguard_pmtu_status_v1(ctx, wgp_u64::new(0), &mut st) == -3 {
        LOG_REENTERED.fetch_add(1, SeqCst);
    }
}

#[test]
fn pmtu_ffi_no_callback_under_lock() {
    use std::sync::atomic::Ordering::SeqCst;
    let _guard = crate::tracing_test_lock();
    let writer = || super::FFIFunctionPointerWriter {
        log_func: record_line,
    };
    // Retried: a parallel test hitting the same `debug!` callsites with no
    // subscriber can transiently cache them as uninterested (lib.rs,
    // `tracing_test_lock`), which drops lines -- it never adds any.
    let mut logged = false;
    for _ in 0..5 {
        let subscriber = tracing_subscriber::fmt()
            .with_writer(std::sync::Mutex::new(writer()))
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .finish();
        logged = tracing::subscriber::with_default(subscriber, || {
            let mut net = Net::new(1, 1);
            *LOG_TARGET.lock().unwrap() = (
                net.a.ctx as usize,
                net.a.tunnel as usize,
                Arc::as_ptr(&net.acct) as usize,
            );
            let before = LOG_LINES.load(SeqCst);
            // Handshake initiation, response and keepalive all log at debug.
            let pkt = net.app(A, 100);
            net.send_app(A, &pkt);
            net.run_until(5_000, 100, |n| n.confirmed(A));
            *LOG_TARGET.lock().unwrap() = (0, 0, 0);
            LOG_LINES.load(SeqCst) > before
        });
        if logged {
            break;
        }
    }
    assert!(logged, "the calls did log");
    assert_eq!(
        LOG_UNDER_LOCK.load(SeqCst),
        0,
        "no line arrived under a lock"
    );
    assert!(
        LOG_REENTERED.load(SeqCst) > 0,
        "the callback re-entered the context"
    );
    // Outside a DPLPMTUD call the writer delivers at once, as before.
    let before = LOG_LINES.load(SeqCst);
    let mut w = writer();
    std::io::Write::write_all(&mut w, b"direct").unwrap();
    assert_eq!(LOG_LINES.load(SeqCst), before + 1);
    // Inside one, lines are held and delivered after it returns, bounded.
    let inside = super::deferred_logs(|| {
        let mut w = writer();
        for _ in 0..100 {
            std::io::Write::write_all(&mut w, b"held").unwrap();
        }
        LOG_LINES.load(SeqCst)
    });
    assert_eq!(inside, before + 1, "nothing delivered under the call");
    assert_eq!(
        LOG_LINES.load(SeqCst),
        before + 1 + 64 + 1,
        "64 lines and one summary"
    );
}

struct FailingEntropy;
impl crate::noise::pmtu_control::ControlEntropy for FailingEntropy {
    fn fill(&mut self, _: &mut [u8]) -> Result<(), crate::noise::pmtu_control::EntropyFailure> {
        Err(crate::noise::pmtu_control::EntropyFailure)
    }
}

#[test]
fn pmtu_ffi_failure_keeps_controller_codec_coherent() {
    // A recoverable refusal: an initiated output the host reports Refused.
    let mut net = Net::new(1, 1);
    net.handshake_by_hand();
    let (r, _) = net.take_len(A, 160).expect("A's CAP_REQ");
    let mut e = event(3, r.handle.get(), &net.a.path);
    e.code = 3;
    assert_eq!(
        unsafe { wireguard_pmtu_event_v1(net.a.ctx, &e, net.t()) },
        0,
        "a CAP_REQ refused locally"
    );
    assert!(net.run_until(60_000, 100, |n| n.confirmed(A)), "recovers");
    let s = net.status(A);
    assert_ne!(s.state, 0);
    // A terminal failure: no entropy for the next session's nonce. The
    // controller and the codec are disabled together, never one alone.
    unsafe { seams::owner(net.a.ctx, |o| o.set_entropy(Box::new(FailingEntropy))) };
    let ctx = net.a.ctx;
    let p = path(11, 100, 1472);
    assert_eq!(
        unsafe { wireguard_pmtu_path_v1(ctx, &p, net.t()) },
        -9,
        "a path change needing a nonce refuses before it changes anything"
    );
    assert_eq!(net.status(A).path_generation.get(), 10);
    // A session change needs a fresh nonce the owner cannot get.
    unsafe { seams::owner(ctx, |o| o.relay_session_change(Some(99), net.now)) };
    let s = net.status(A);
    let (stopped, codec) = unsafe { seams::owner(ctx, |o| (o.stopped(), o.codec_enabled())) };
    assert!(stopped, "terminal");
    assert!(!codec, "codec disabled with the controller");
    assert_eq!(s.state, 0, "controller disabled");
    assert_eq!(s.reason, 15, "R3 reason disabled");
    let (ret, r, _) = net.write(A, &net.app(A, 100));
    assert_eq!(
        (ret, r.code),
        (-11, 11),
        "outbound unavailable, never silently legacy"
    );
    // No CAP_REQ or PROBE is ever produced again.
    for _ in 0..20 {
        let (ret, r, _) = net.poll(A);
        assert!(!(ret == 0 && r.kind == 1 && r.event_flags & 64 != 0));
        net.advance(1_000);
    }
}

// ------------------------------------------------------------------ 3. manual stepping

impl Net {
    /// Poll once and return a network output without taking any action.
    fn take(&mut self, which: bool) -> Option<(wgp_result_v1, Vec<u8>)> {
        for _ in 0..8 {
            let (ret, r, bytes) = self.poll(which);
            match (ret, r.kind) {
                (0, 1) => return Some((r, bytes)),
                (0, _) => self.act(which, ret, &r, bytes),
                _ => return None,
            }
        }
        None
    }

    /// Only the WG handshake, by hand: A initiates, B answers, A's
    /// keepalive completes it. Every datagram is reported Sent.
    fn handshake_by_hand(&mut self) {
        let pkt = self.app(A, 100);
        let (ret, r, init) = self.write(A, &pkt);
        assert_eq!((ret, r.kind, r.input_consumed), (0, 1, 0), "initiation");
        assert_eq!(self.sent(A, &r, init.len()), 0);
        let (ret, r, resp) = self.read(B, &init);
        assert_eq!((ret, r.kind), (0, 1), "response");
        assert_eq!(self.sent(B, &r, resp.len()), 0);
        let (ret, r, ka) = self.read(A, &resp);
        assert_eq!((ret, r.kind), (0, 1), "keepalive");
        assert_eq!(self.sent(A, &r, ka.len()), 0);
        let (ret, _, _) = self.read(B, &ka);
        assert_eq!(ret, 1);
    }

    /// `which` sends one data packet by hand; the bytes are returned unsent
    /// and unreported.
    fn data(&mut self, which: bool, len: usize) -> (wgp_result_v1, Vec<u8>) {
        let pkt = self.app(which, len);
        let (ret, r, bytes) = self.write(which, &pkt);
        assert_eq!((ret, r.kind, r.input_consumed), (0, 1, 1), "data {:?}", r);
        (r, bytes)
    }

    /// `which` sends one data packet the host reports fully sent; the bytes
    /// are returned undelivered.
    fn data_sent(&mut self, which: bool, len: usize) -> Vec<u8> {
        let (r, bytes) = self.data(which, len);
        assert_eq!(self.sent(which, &r, bytes.len()), 0);
        bytes
    }

    fn event_on(&mut self, which: bool, e: &wgp_event_v1) -> i32 {
        let now = self.t();
        unsafe { wireguard_pmtu_event_v1(self.side(which).ctx, e, now) }
    }

    fn sent_at(&mut self, which: bool, r: &wgp_result_v1, actual: u32, at: u64) -> i32 {
        let mut e = event(1, r.handle.get(), &self.side(which).path);
        e.path_generation = r.path_generation;
        e.profile_generation = r.profile_generation;
        e.actual_u = actual;
        e.accepted_at_ms = wgp_u64::new(at);
        self.event_on(which, &e)
    }

    fn simple(&mut self, which: bool, kind: u32, r: &wgp_result_v1) -> i32 {
        let mut e = event(kind, r.handle.get(), &self.side(which).path);
        e.path_generation = r.path_generation;
        e.profile_generation = r.profile_generation;
        self.event_on(which, &e)
    }

    /// The next network output of exactly `len` bytes; any other output is
    /// reported sent and lost on the wire (never delivered).
    fn take_len(&mut self, which: bool, len: usize) -> Option<(wgp_result_v1, Vec<u8>)> {
        for _ in 0..8 {
            let (r, bytes) = self.take(which)?;
            if bytes.len() == len {
                return Some((r, bytes));
            }
            assert_eq!(self.sent(which, &r, bytes.len()), 0);
        }
        None
    }

    fn draws_clean(&mut self, which: bool) -> bool {
        unsafe {
            seams::owner(self.side(which).ctx, |o| {
                o.draws.iter().all(|&(_, p)| p == 0)
            })
        }
    }

    fn last_handle(&mut self, which: bool) -> u64 {
        unsafe { seams::owner(self.side(which).ctx, |o| o.last_handle()) }
    }
}

fn is_cap_req(r: &wgp_result_v1, bytes: &[u8], s4: usize) -> bool {
    r.event_flags & 128 != 0 && bytes.len() == 160 + s4
}

fn is_probe(r: &wgp_result_v1) -> bool {
    r.event_flags & 64 != 0
}

#[test]
fn pmtu_ffi_path_change_same_endpoint_invalidates() {
    let (mut net, _) = attached_pair();
    assert!(net.run_until(60_000, 100, |n| n.confirmed(A)));
    let before = net.status(A);
    let (held, _) = net.data(A, 100);
    let ctx = net.a.ctx;
    // The same endpoint bytes and caps, a new socket: a trusted change.
    let p = path(11, 100, 1472);
    assert_eq!(unsafe { wireguard_pmtu_path_v1(ctx, &p, net.t()) }, 0);
    let s = net.status(A);
    assert_eq!(s.path_generation.get(), 11);
    assert_eq!(s.value_flags & 4, 0, "confirmation cleared");
    assert!(s.evidence_generation.get() > before.evidence_generation.get());
    let (ret, c, _) = net.poll(A);
    assert_eq!(
        (ret, c.kind, c.handle.get(), c.reason),
        (0, 6, held.handle.get(), 2)
    );
    assert_eq!(
        net.sent_at(A, &held, held.output_len, net.now),
        -7,
        "canceled stays canceled"
    );
    // B's next datagram on the retired token is discarded before
    // authentication; the same bytes on the current token authenticate,
    // so the discard consumed no replay state.
    let dgram = net.data_sent(B, 100);
    let from = net.b.addr;
    let old = net.a.path;
    let (ret, r, _) = net.read_as(A, &dgram, &rx(&old, from, dgram.len()));
    assert_eq!((ret, r.input_consumed, r.event_flags & 3), (1, 1, 0));
    net.a.path = p;
    let (ret, r, out) = net.read(A, &dgram);
    assert_eq!((ret, r.kind, r.event_flags & 3), (0, 2, 3), "{:?}", r);
    assert_eq!(out.len(), 100);
    // Stale, reused and foreign-profile tokens are refused, nothing changed.
    for (g, prof, want) in [
        (11u64, 100u64, -7),
        (5, 100, -7),
        (12, 101, -3),
        (0, 100, -3),
    ] {
        assert_eq!(
            unsafe { wireguard_pmtu_path_v1(ctx, &path(g, prof, 1472), net.t()) },
            want,
            "token {} profile {}",
            g,
            prof
        );
    }
    assert_eq!(net.status(A).path_generation.get(), 11);
    let pkt = net.app(A, 100);
    net.send_app(A, &pkt);
    assert!(
        net.run_until(60_000, 100, |n| n.confirmed(A)),
        "new evidence on the new path"
    );
}

#[test]
fn pmtu_ffi_tentative_ingress_adopts_once() {
    let (mut net, _) = attached_pair();
    assert!(net.run_until(60_000, 100, |n| n.confirmed(A)));
    // B roams: its authenticated datagram arrives from a new source, which
    // the host tags with a fresh tentative token. It adopts once.
    let roamed: SocketAddr = "198.51.100.7:40001".parse().unwrap();
    let cand = path(30, 100, 1400);
    let d1 = net.data_sent(B, 100);
    let (ret, r, _) = net.read_as(A, &d1, &rx(&cand, roamed, d1.len()));
    assert_eq!(
        (ret, r.kind, r.event_flags & 7),
        (0, 2, 7),
        "accepted, authenticated, adopted"
    );
    assert_eq!(r.path_generation.get(), 30);
    let s = net.status(A);
    assert_eq!(s.path_generation.get(), 30);
    assert_eq!(s.value_flags & 4, 0, "old evidence invalidated");
    // The adopted token is now current: no second adoption.
    let d2 = net.data_sent(B, 100);
    let (ret, r, _) = net.read_as(A, &d2, &rx(&cand, roamed, d2.len()));
    assert_eq!((ret, r.kind, r.event_flags & 7), (0, 2, 3));
    // The same token for a different observed source is invalid host input.
    let other: SocketAddr = "198.51.100.8:40001".parse().unwrap();
    let d3 = net.data_sent(B, 100);
    let (ret, r, _) = net.read_as(A, &d3, &rx(&cand, other, d3.len()));
    assert_eq!((ret, r.code, r.input_consumed), (-7, 7, 0));
    // The new path's conservative cap governs A's outputs from now on.
    net.a.path = cand;
    net.b.addr = roamed;
    let pkt = net.app(A, 100);
    net.send_app(A, &pkt);
    assert!(net.run_until(60_000, 100, |n| n.confirmed(A)));
    let s = net.status(A);
    assert!(s.operational_u <= 1400, "{}", s.operational_u);
    assert!(net
        .outputs
        .iter()
        .rev()
        .take(3)
        .all(|&(side, u, _, _)| side != A || u <= 1400));
    // An authenticated frame whose plaintext is malformed still adopts and
    // is reported authenticated, with nothing delivered.
    let mut garbage = vec![0u8; 64];
    garbage[0] = 0x45;
    let mut frame = vec![0u8; 2048];
    let len = {
        let mut t = unsafe { &*net.b.tunnel }.lock();
        match t.encapsulate_with_budget(
            &garbage,
            &mut frame,
            crate::noise::budget::OutputBudget::UNBOUNDED,
        ) {
            TunnResult::WriteToNetwork(w) => w.len(),
            other => panic!("{:?}", other),
        }
    };
    let again: SocketAddr = "198.51.100.9:40002".parse().unwrap();
    let cand2 = path(31, 100, 1400);
    let (ret, r, _) = net.read_as(A, &frame[..len], &rx(&cand2, again, len));
    assert_eq!((ret, r.kind, r.input_consumed), (1, 0, 1));
    assert_eq!(
        r.event_flags & 7,
        7,
        "flags survive a failed inner validation"
    );
}

/// An unauthenticated datagram: the host still observed its source.
fn forged_datagram() -> Vec<u8> {
    [0x01u8, 0, 0, 0]
        .iter()
        .copied()
        .chain(vec![7u8; 144])
        .collect()
}

/// A tentative token stays bound to the one source it was observed with,
/// however other candidates interleave: reusing it for another source is -7
/// with nothing consumed, no flag and no adoption, and the datagram stays
/// eligible. A token at or below the highest seen whose binding is not known
/// (never observed, or no longer among the remembered candidates) is refused
/// the same way. The current path and a bound candidate keep working.
#[test]
fn pmtu_ffi_tentative_tokens_keep_their_source() {
    let (mut net, _) = attached_pair();
    assert!(net.run_until(60_000, 100, |n| n.confirmed(A)));
    let current = net.status(A).path_generation.get();
    let source =
        |i: u8| -> SocketAddr { format!("198.51.100.{}:4000{}", i, i % 10).parse().unwrap() };
    let (c1, c2) = (path(40, 100, 1400), path(41, 100, 1400));
    let forged = forged_datagram();
    // Two candidates observed, interleaved; nothing authenticates or adopts.
    for (c, s) in [(&c1, source(11)), (&c2, source(12)), (&c1, source(11))] {
        let (ret, r, _) = net.read_as(A, &forged, &rx(c, s, forged.len()));
        assert_eq!((ret, r.input_consumed, r.event_flags & 7), (1, 1, 0));
    }
    let d = net.data_sent(B, 100);
    let refused = |net: &mut Net, c: &wgp_path_v1, s: SocketAddr, what: &str| {
        let (ret, r, _) = net.read_as(A, &d, &rx(c, s, d.len()));
        assert_eq!(
            (ret, r.code, r.input_consumed, r.event_flags & 7),
            (-7, 7, 0, 0),
            "{}",
            what
        );
        assert_eq!(net.status(A).path_generation.get(), current, "{}", what);
    };
    // The first token, superseded by the second, reused for a third source.
    refused(&mut net, &c1, source(13), "token 40 bound to .11");
    refused(&mut net, &c2, source(11), "token 41 bound to .12");
    // A token below the highest seen that no source was observed with.
    refused(
        &mut net,
        &path(39, 100, 1400),
        source(14),
        "token 39 never issued",
    );
    // A legitimate read on the current path is unaffected.
    let now = net.data_sent(B, 100);
    let (ret, r, _) = net.read(A, &now);
    assert_eq!((ret, r.kind, r.event_flags & 7), (0, 2, 3), "current path");
    // The refused datagram, from the source token 40 is bound to, adopts once.
    let (ret, r, _) = net.read_as(A, &d, &rx(&c1, source(11), d.len()));
    assert_eq!(
        (ret, r.kind, r.input_consumed, r.event_flags & 7),
        (0, 2, 1, 7),
        "eligible and adopted"
    );
    assert_eq!(net.status(A).path_generation.get(), 40);
    // Token 41 is still a candidate bound to .12, above the new current one.
    let d2 = net.data_sent(B, 100);
    let (ret, r, _) = net.read_as(A, &d2, &rx(&c2, source(13), d2.len()));
    assert_eq!((ret, r.input_consumed), (-7, 0), "token 41 after adoption");
    // Remembered candidates are bounded: the oldest of nine new ones is no
    // longer known, a later one still is.
    for i in 0..9u8 {
        let (ret, _, _) = net.read_as(
            A,
            &forged,
            &rx(
                &path(50 + u64::from(i), 100, 1400),
                source(20 + i),
                forged.len(),
            ),
        );
        assert_eq!(ret, 1);
    }
    let (ret, r, _) = net.read_as(A, &d2, &rx(&path(50, 100, 1400), source(20), d2.len()));
    assert_eq!(
        (ret, r.input_consumed),
        (-7, 0),
        "token 50 no longer remembered"
    );
    let (ret, r, _) = net.read_as(A, &d2, &rx(&path(58, 100, 1400), source(28), d2.len()));
    assert_eq!(
        (ret, r.input_consumed, r.event_flags & 7),
        (0, 1, 7),
        "token 58 still bound to .28"
    );
    assert_eq!(net.status(A).path_generation.get(), 58);
}

#[test]
fn pmtu_ffi_retired_truncated_and_forged_input() {
    let mut net = Net::new(1, 1);
    net.handshake_by_hand();
    let dgram = net.data_sent(B, 100);
    let from = net.b.addr;
    let p = net.a.path;
    // Retired socket: discarded before authentication; replay untouched.
    let mut x = rx(&p, from, dgram.len());
    x.receive_flags = 2;
    let (ret, r, _) = net.read_as(A, &dgram, &x);
    assert_eq!((ret, r.input_consumed, r.event_flags & 3), (1, 1, 0));
    let (ret, r, _) = net.read(A, &dgram);
    assert_eq!(
        (ret, r.kind),
        (0, 2),
        "the same datagram authenticates afterwards"
    );
    // Inconsistent metadata is refused before anything: consumed 0.
    let d2 = net.data_sent(B, 100);
    let mut x = rx(&p, from, d2.len());
    x.original_u += 1;
    let (ret, r, _) = net.read_as(A, &d2, &x);
    assert_eq!(
        (ret, r.input_consumed),
        (-3, 0),
        "original U without truncation"
    );
    let v6: SocketAddr = "[2001:db8::1]:4000".parse().unwrap();
    let (ret, _, _) = net.read_as(A, &d2, &rx(&p, v6, d2.len()));
    assert_eq!(ret, -3, "source family must match the candidate");
    let mut x = rx(&p, from, d2.len());
    x.source_port = 0;
    let (ret, _, _) = net.read_as(A, &d2, &x);
    assert_eq!(ret, -3, "port 0");
    let mut x = rx(&p, from, d2.len());
    x.source_address[5] = 1;
    let (ret, _, _) = net.read_as(A, &d2, &x);
    assert_eq!(ret, -3, "IPv4 tail bytes must be zero");
    // A forged datagram from a new source adopts nothing.
    let forged = [0x01u8, 0, 0, 0]
        .iter()
        .copied()
        .chain(vec![7u8; 144])
        .collect::<Vec<_>>();
    let new_src: SocketAddr = "203.0.113.5:999".parse().unwrap();
    let (ret, r, _) = net.read_as(A, &forged, &rx(&path(40, 100, 1472), new_src, forged.len()));
    assert_eq!((ret, r.input_consumed, r.event_flags & 7), (1, 1, 0));
    assert_eq!(net.status(A).path_generation.get(), 10);
    // A truncated CAP_REQ authenticates but supplies no evidence: B answers
    // nothing, so it neither opens an inbound record nor confirms.
    let (r, cap) = net.take(A).expect("A's CAP_REQ");
    assert!(is_cap_req(&r, &cap, 0), "{:?}", r);
    assert_eq!(net.sent(A, &r, cap.len()), 0);
    let mut x = rx(&net.b.path, net.a.addr, cap.len());
    x.receive_flags = 1;
    x.original_u = cap.len() as u32 + 1;
    let (ret, r, _) = net.read_as(B, &cap, &x);
    assert_eq!((ret, r.event_flags & 3), (1, 3), "authenticated, consumed");
    // B may emit its own CAP_REQ; never a CAP_ACK for the truncated one.
    while let Some((r, bytes)) = net.take(B) {
        assert_ne!(bytes.len(), 136, "no CAP_ACK for truncated input");
        assert_eq!(net.sent(B, &r, bytes.len()), 0);
    }
    assert_eq!(net.status(B).inbound_base_seen, 0);
}

/// A responder context under handshake load whose latest answer is a
/// cookie reply routed to an observed candidate path, never adopted; any
/// earlier initiation that completed adopted its own candidate.
struct CookieUnderLoad {
    _acct: Arc<Accounting>,
    ctx: *mut wireguard_pmtu_v1,
    tb: Tunnel,
    x: Tunnel,
    res: wgp_result_v1,
    token: u64,
    request_len: usize,
    adopted: u64,
    /// The host time the cookie was produced.
    at: u64,
}

/// With `report_cookie`, the cookie reply is reported sent like every
/// answer before it; otherwise it is left unsent.
fn cookie_under_load(report_cookie: bool) -> CookieUnderLoad {
    let acct = Arc::new(Accounting::with_manual_clock(1_000));
    install(&acct);
    let (ka, kb) = (keys(), keys());
    // A legacy initiator with A's identity, and an attached responder B.
    let x = plain_tunnel(&ka, &kb, 1);
    let tb = plain_tunnel(&kb, &ka, 2);
    let pb = path(20, 200, 1472);
    let (r, ctx) = create(tb, &config(1), &pb, 1_000);
    assert_eq!(r, 0);
    let mut cookie = None;
    let mut adopted = 0u64;
    for k in 0..40u64 {
        #[cfg(feature = "mock-instant")]
        mock_instant::thread_local::MockClock::advance(std::time::Duration::from_millis(20));
        let mut init = vec![0u8; 2048];
        let r = unsafe { wireguard_force_handshake(x, init.as_mut_ptr(), 2048) };
        assert_eq!(r.op as u32, 1);
        init.truncate(r.size);
        let token = 100 + k;
        let src: SocketAddr = format!("203.0.113.{}:{}", k + 1, 40000 + k)
            .parse()
            .unwrap();
        let cand = path(token, 200, 1472);
        let mut dst = vec![0u8; 2048];
        let mut res = result();
        let xr = rx(&cand, src, init.len());
        let ret = unsafe {
            wireguard_pmtu_read_v1(
                ctx,
                init.as_ptr(),
                init.len() as u32,
                &xr,
                &open_limits(),
                wgp_u64::new(1_000 + k),
                dst.as_mut_ptr(),
                2048,
                &mut res,
            )
        };
        if ret == 0 && res.kind == 1 {
            let answer = res.event_flags & 2 != 0;
            if answer || report_cookie {
                // Report it sent so the response class is free again.
                let mut e = event(1, res.handle.get(), &cand);
                e.path_generation = res.path_generation;
                e.profile_generation = res.profile_generation;
                e.actual_u = res.output_len;
                e.accepted_at_ms = wgp_u64::new(1_000 + k);
                assert_eq!(
                    unsafe { wireguard_pmtu_event_v1(ctx, &e, wgp_u64::new(1_000 + k)) },
                    0
                );
            }
            if answer {
                adopted = token;
            } else {
                cookie = Some((res, token, init.len(), 1_000 + k));
                break;
            }
        }
    }
    let (res, token, request_len, at) = cookie.expect("the responder came under load");
    CookieUnderLoad {
        _acct: acct,
        ctx,
        tb,
        x,
        res,
        token,
        request_len,
        adopted,
        at,
    }
}

#[test]
fn pmtu_ffi_cookie_output_uses_candidate_path() {
    let CookieUnderLoad {
        _acct,
        ctx,
        tb,
        x,
        res,
        token,
        request_len,
        adopted,
        ..
    } = cookie_under_load(true);
    assert_eq!(
        res.path_generation.get(),
        token,
        "routed to the observed candidate"
    );
    assert_eq!(res.event_flags & 4, 0, "no adoption");
    assert_eq!(res.event_flags & 2, 0, "not peer-authenticating");
    assert!(res.output_len as usize <= request_len, "never amplifies");
    let mut st = status_rec();
    assert_eq!(
        unsafe { wireguard_pmtu_status_v1(ctx, wgp_u64::new(5_000), &mut st) },
        0
    );
    assert_eq!(
        st.path_generation.get(),
        adopted,
        "the cookie moved nothing"
    );
    unsafe {
        wireguard_pmtu_destroy_v1(ctx);
        tunnel_free(tb);
        tunnel_free(x);
    }
}

#[test]
fn pmtu_ffi_every_output_respects_its_cap() {
    // An AWG S4 profile, so the cap arithmetic includes the fixed prefix.
    let mut net = Net::with(1, 1, 1472, Some(64));
    // A control cap below the 148-byte initiation: refused before any
    // handshake state commits, then produced once the cap allows it.
    net.lim = limits(1472, 147, 1472);
    let pkt = net.app(A, 100);
    let (ret, r, _) = net.write(A, &pkt);
    assert_eq!((ret, r.kind, r.input_consumed), (2, 0, 0));
    net.lim = limits(600, 600, 1472);
    net.send_app(A, &pkt);
    net.run_until(30_000, 100, |n| n.confirmed(A));
    // Every output so far fits the call's caps; only a PROBE used the
    // candidate cap.
    for &(_, u, flags, l) in &net.outputs {
        let cap = match flags & 64 != 0 {
            true => l.candidate_u,
            false => l.transport_u.min(l.control_u),
        };
        assert!(u <= cap, "U {} flags {} over {:?}", u, flags, l);
    }
    assert!(
        net.outputs
            .iter()
            .any(|&(_, u, f, _)| f & 64 != 0 && u > 600),
        "a PROBE above the transport cap"
    );
    // Data under a transport cap of 600: inner MPS 600-32-64 = 504.
    let (ret, r, out) = net.write(A, &ipv4(net.a.local, net.b.local, 504, true));
    assert_eq!((ret, r.kind), (0, 1));
    assert!(out.len() <= 600);
    net.act(A, ret, &r, out);
    let (ret, r, fb) = net.write(A, &ipv4(net.a.local, net.b.local, 505, true));
    assert_eq!(
        (ret, r.kind, r.reason),
        (0, 4, 19),
        "DF=1 over the MPS: feedback"
    );
    assert_eq!(
        u16::from_be_bytes([fb[26], fb[27]]),
        504,
        "next-hop MTU is the MPS"
    );
    // The unused candidate cap authorizes nothing else.
    net.lim = limits(400, 400, 65507);
    let (ret, r, out) = net.write(A, &ipv4(net.a.local, net.b.local, 300, true));
    assert_eq!((ret, r.kind), (0, 1));
    assert!(out.len() <= 400);
}

#[test]
fn pmtu_ffi_three_classes_do_not_block_ack_input() {
    let mut net = Net::new(1, 1);
    net.handshake_by_hand();
    // B delivers data to A first (both have a session now).
    let d = net.data_sent(B, 100);
    assert_eq!(net.read(A, &d).0, 0);
    // B's own CAP_REQ, held for later; A's CAP_REQ out and answered.
    let (r, b_cap_req) = net.take_len(B, 160).expect("B's CAP_REQ");
    assert_eq!(net.sent(B, &r, b_cap_req.len()), 0);
    let (r, cap) = net.take_len(A, 160).expect("A's CAP_REQ");
    assert_eq!(net.sent(A, &r, cap.len()), 0);
    assert_eq!(net.read(B, &cap).0, 1);
    let (r, ack) = net.take_len(B, 136).expect("B's CAP_ACK");
    assert_eq!(net.sent(B, &r, ack.len()), 0);
    assert_eq!(net.read(A, &ack).0, 1);
    assert_eq!(
        net.status(A).capability_outcome,
        2,
        "A's capability confirmed"
    );
    // A's PROBE (after per-peer pacing): sent; B's PROBE_ACK held.
    let mut found = None;
    for _ in 0..40 {
        net.advance(100);
        if let Some((p, probe)) = net.take(A) {
            found = Some((p, probe));
            break;
        }
    }
    let (p, probe) = found.expect("A's base PROBE");
    assert!(is_probe(&p), "{:?}", p);
    assert_eq!(net.sent(A, &p, probe.len()), 0);
    assert_eq!(net.read(B, &probe).0, 1);
    let (pa, probe_ack) = net.take_len(B, 136).expect("B's PROBE_ACK");
    assert_eq!(net.sent(B, &pa, probe_ack.len()), 0);
    // Occupy A's response class: B's CAP_REQ answered, unsent.
    assert_eq!(net.read(A, &b_cap_req).0, 1);
    let (_held_ack, _) = net.take_len(A, 136).expect("A's CAP_ACK, held");
    // Occupy A's ordinary class: data, unsent.
    let (_held_data, _) = net.data(A, 100);
    let st = net.status(A);
    assert_eq!(st.outstanding_outputs, 3, "all three classes busy");
    // Receive still works: B's data is delivered, the ACK confirms.
    let bd = net.data_sent(B, 80);
    let (ret, r, _) = net.read(A, &bd);
    assert_eq!((ret, r.kind), (0, 2));
    let (ret, _, _) = net.read(A, &probe_ack);
    assert_eq!(ret, 1);
    assert!(
        net.confirmed(A),
        "the matching ACK confirmed under full classes"
    );
    // A new write is backpressure; nothing is accepted or retained.
    let (ret, r, _) = net.write(A, &net.app(A, 60));
    assert_eq!((ret, r.input_consumed), (2, 0));
    // B's CAP_REQ, already answered once, is consumed again without any
    // answer or handle (WireGuard's replay window rejects it before E
    // dispatch). This call cannot tell a replay from an optional reply
    // dropped for a busy class; the codec's own tests cover that drop.
    let last = net.last_handle(A);
    let (ret, r, _) = net.read(A, &b_cap_req);
    assert_eq!((ret, r.kind, r.input_consumed), (1, 0, 1));
    assert_eq!(net.last_handle(A), last);
}

#[test]
fn pmtu_ffi_mandatory_answer_refuses_before_commit() {
    // Simultaneous initiations: each side's response class holds its
    // answer to the other, so A's keepalive for B's response cannot be
    // owned -- refused before the handshake commits, then accepted.
    let mut net = Net::new(1, 1);
    let pa = net.app(A, 100);
    let pb = net.app(B, 100);
    let (ret, ra, init_a) = net.write(A, &pa);
    assert_eq!((ret, ra.kind), (0, 1));
    assert_eq!(net.sent(A, &ra, init_a.len()), 0);
    let (ret, rb, init_b) = net.write(B, &pb);
    assert_eq!((ret, rb.kind), (0, 1));
    assert_eq!(net.sent(B, &rb, init_b.len()), 0);
    let (ret, resp_ab_r, resp_ab) = net.read(A, &init_b);
    assert_eq!((ret, resp_ab_r.kind), (0, 1), "A answers B, held");
    let (ret, resp_ba_r, resp_ba) = net.read(B, &init_a);
    assert_eq!((ret, resp_ba_r.kind), (0, 1));
    assert_eq!(net.sent(B, &resp_ba_r, resp_ba.len()), 0);
    let session_before = net.status(A).session_generation.get();
    let (ret, r, _) = net.read(A, &resp_ba);
    assert_eq!(
        (ret, r.input_consumed, r.event_flags & 1),
        (2, 0, 0),
        "refused before commit"
    );
    assert_eq!(net.status(A).session_generation.get(), session_before);
    // Capacity returns: the identical datagram is accepted and answered.
    assert_eq!(net.sent(A, &resp_ab_r, resp_ab.len()), 0);
    let (ret, r, ka) = net.read(A, &resp_ba);
    assert_eq!(
        (ret, r.kind, r.input_consumed),
        (0, 1, 1),
        "keepalive owned"
    );
    assert_eq!(ka.len(), 32);
    // The same holds for an initiation needing a WG response: a legacy
    // initiator with A's identity sends two initiations to an attached B.
    let acct = Arc::new(Accounting::with_manual_clock(1_000));
    install(&acct);
    let (ka, kb) = (keys(), keys());
    let x = plain_tunnel(&ka, &kb, 5);
    let tb = plain_tunnel(&kb, &ka, 6);
    let pb = path(20, 200, 1472);
    let (r, ctx) = create(tb, &config(1), &pb, 1_000);
    assert_eq!(r, 0);
    let initiation = || unsafe {
        #[cfg(feature = "mock-instant")]
        mock_instant::thread_local::MockClock::advance(std::time::Duration::from_millis(50));
        #[cfg(not(feature = "mock-instant"))]
        std::thread::sleep(std::time::Duration::from_millis(30));
        let mut d = vec![0u8; 2048];
        let r = wireguard_force_handshake(x, d.as_mut_ptr(), 2048);
        assert_eq!(r.op as u32, 1);
        d.truncate(r.size);
        d
    };
    let from: SocketAddr = "192.0.2.1:51820".parse().unwrap();
    let read_b = |d: &[u8]| unsafe {
        let x = rx(&pb, from, d.len());
        let mut dst = vec![0u8; 2048];
        let mut r = result();
        let ret = wireguard_pmtu_read_v1(
            ctx,
            d.as_ptr(),
            d.len() as u32,
            &x,
            &open_limits(),
            wgp_u64::new(1_000),
            dst.as_mut_ptr(),
            2048,
            &mut r,
        );
        (ret, r)
    };
    let i1 = initiation();
    let (ret, held) = read_b(&i1);
    assert_eq!((ret, held.kind), (0, 1), "B's response held");
    let i2 = initiation();
    let (ret, r) = read_b(&i2);
    assert_eq!((ret, r.input_consumed), (2, 0), "answer cannot be owned");
    let mut e = event(1, held.handle.get(), &pb);
    e.actual_u = held.output_len;
    e.accepted_at_ms = wgp_u64::new(1_000);
    assert_eq!(
        unsafe { wireguard_pmtu_event_v1(ctx, &e, wgp_u64::new(1_000)) },
        0,
        "B sends its first answer"
    );
    let (ret, r) = read_b(&i2);
    assert_eq!(
        (ret, r.kind, r.input_consumed, r.output_len),
        (0, 1, 1, 92),
        "the identical datagram, answered"
    );
    unsafe {
        wireguard_pmtu_destroy_v1(ctx);
        tunnel_free(tb);
        tunnel_free(x);
    }
}

#[test]
fn pmtu_ffi_cancellations_precede_handle_allocation() {
    let mut net = Net::new(1, 1);
    net.handshake_by_hand();
    // Two unsent outputs: ordinary data, and the initiated CAP_REQ.
    let (data, _) = net.data(A, 100);
    let (cap, _) = net.take(A).expect("CAP_REQ");
    assert!(cap.handle.get() > data.handle.get());
    let last = net.last_handle(A);
    // A trusted path change cancels both: two records, host-visible.
    let p = path(11, 100, 1472);
    assert_eq!(unsafe { wireguard_pmtu_path_v1(net.a.ctx, &p, net.t()) }, 0);
    net.a.path = p;
    assert_eq!(
        unsafe { seams::owner(net.a.ctx, |o| o.pending_cancellations()) },
        2
    );
    // While they are unpolled no handle is drawn by any call.
    let (ret, r, _) = net.write(A, &net.app(A, 100));
    assert_eq!((ret, r.input_consumed, r.event_flags & 16), (2, 0, 16));
    let bd = net.data_sent(B, 100);
    let (ret, r, _) = net.read(A, &bd);
    assert_eq!((ret, r.kind), (0, 2), "receive still delivers");
    // A fresh initiation from B needs a mandatory WG answer, which needs a
    // handle: with records pending it is refused before its commit (the
    // initiation is produced through the crate-internal door of B's tunnel,
    // a test fabrication of B's next datagram).
    let init = {
        let mut t = unsafe { &*net.b.tunnel }.lock();
        let mut d = vec![0u8; 2048];
        match t.format_handshake_initiation_with_budget(
            &mut d,
            true,
            crate::noise::budget::OutputBudget::UNBOUNDED,
        ) {
            TunnResult::WriteToNetwork(w) => w.to_vec(),
            other => panic!("{:?}", other),
        }
    };
    let (ret, r, _) = net.read(A, &init);
    assert_eq!(
        (ret, r.input_consumed),
        (2, 0),
        "no answer can be owned while records wait"
    );
    assert_eq!(net.last_handle(A), last, "no allocation while records wait");
    // Once per-peer pacing allows it, the new path's CAP_REQ is ready: a
    // poll that put outputs ahead of the records would return it first.
    net.advance(1_500);
    // Poll: both cancellations first, before any output.
    let (ret, c1, _) = net.poll(A);
    assert_eq!((ret, c1.kind, c1.reason), (0, 6, 2));
    assert_eq!(net.last_handle(A), last);
    let (ret, c2, _) = net.poll(A);
    assert_eq!((ret, c2.kind, c2.reason), (0, 6, 2));
    let mut got = [c1.handle.get(), c2.handle.get()];
    got.sort_unstable();
    assert_eq!(got, [data.handle.get(), cap.handle.get()]);
    assert_eq!(
        net.last_handle(A),
        last,
        "the second record still blocked allocation"
    );
    // A stale Sent cannot revive a canceled attempt.
    assert_eq!(net.sent_at(A, &data, data.output_len, net.now), -7);
    assert_eq!(net.sent_at(A, &cap, cap.output_len, net.now), -7);
    // Now outputs flow, with fresh handles: the paced CAP_REQ, then the
    // identical initiation answered; every draw saw no record pending.
    let (next, bytes) = net.take(A).expect("the new path's CAP_REQ");
    assert_eq!(bytes.len(), 160);
    assert!(next.handle.get() > last);
    let (ret, r, resp) = net.read(A, &init);
    assert_eq!((ret, r.kind, r.input_consumed), (0, 1, 1), "answered now");
    assert_eq!(resp.len(), 92);
    assert!(
        net.draws_clean(A),
        "a handle was drawn with a record pending"
    );
}

#[test]
fn pmtu_ffi_would_block_preserves_ciphertext() {
    let mut net = Net::new(1, 1);
    net.handshake_by_hand();
    let pkt = net.app(A, 150);
    let (ret, r, bytes) = net.write(A, &pkt);
    assert_eq!((ret, r.kind, r.input_consumed), (0, 1, 1));
    let tx = net.a.tunn(|t| t.stats().1);
    let last = net.last_handle(A);
    assert_eq!(net.simple(A, 2, &r), 0, "WouldBlock");
    // Nothing is re-encrypted or re-emitted while blocked.
    for _ in 0..5 {
        let (ret, o, _) = net.poll(A);
        assert!(!(ret == 0 && o.kind == 1 && o.event_flags & 256 != 0));
        net.advance(100);
    }
    assert_eq!(net.a.tunn(|t| t.stats().1), tx);
    assert_eq!(net.write(A, &pkt).0, 2, "ordinary class still owned");
    assert_eq!(
        net.sent_at(A, &r, r.output_len, net.now),
        -7,
        "Sent before Writable"
    );
    assert_eq!(net.simple(A, 5, &r), 0, "Writable");
    assert_eq!(
        net.sent_at(A, &r, r.output_len, net.now),
        0,
        "the identical bytes, sent"
    );
    assert!(net.last_handle(A) >= last);
    let (ret, d, out) = net.read(B, &bytes);
    assert_eq!((ret, d.kind), (0, 2));
    assert_eq!(out, pkt, "the retained ciphertext delivers the packet");
    // A WouldBlock output past its local deadline is gone.
    let (r, _) = net.data(A, 150);
    assert_eq!(net.simple(A, 2, &r), 0);
    net.advance(16_000);
    assert_eq!(net.simple(A, 5, &r), -7, "expired at T");
}

#[test]
fn pmtu_ffi_completion_identity_and_deadline_rules() {
    let mut net = Net::new(1, 1);
    net.handshake_by_hand();
    let t0 = net.now;
    let (r, _) = net.data(A, 100);
    // Wrong handle, path or profile: stale, nothing changes.
    let mut wrong = r;
    wrong.handle = wgp_u64::new(r.handle.get() + 100);
    assert_eq!(net.sent_at(A, &wrong, r.output_len, t0), -7);
    let mut wrong = r;
    wrong.path_generation = wgp_u64::new(9);
    assert_eq!(net.sent_at(A, &wrong, r.output_len, t0), -7);
    let mut wrong = r;
    wrong.profile_generation = wgp_u64::new(99);
    assert_eq!(net.sent_at(A, &wrong, r.output_len, t0), -7);
    // request_time <= accepted_at <= event_now.
    net.advance(5);
    assert_eq!(
        net.sent_at(A, &r, r.output_len, t0 - 1),
        -3,
        "before the request"
    );
    assert_eq!(
        net.sent_at(A, &r, r.output_len, net.now + 1),
        -3,
        "after the event"
    );
    // A short send is a terminal unknown; nothing more for that handle.
    assert_eq!(net.sent_at(A, &r, r.output_len - 1, net.now), -14);
    assert_eq!(net.sent_at(A, &r, r.output_len, net.now), -7);
    // A full send is accepted once; a duplicate is stale.
    let (r, _) = net.data(A, 100);
    assert_eq!(net.sent_at(A, &r, r.output_len, net.now), 0);
    assert_eq!(net.sent_at(A, &r, r.output_len, net.now), -7);
    // Same-timestamp expiry: at exactly the deadline the output is gone.
    let (r, _) = net.data(A, 100);
    let deadline = r.next_deadline_ms.get();
    assert_eq!(deadline, net.now + 16_000);
    net.advance(deadline - net.now);
    assert_eq!(
        net.sent_at(A, &r, r.output_len, net.now),
        -7,
        "now == deadline"
    );
    // Every class: the initiated CAP_REQ and a receive-generated response.
    let (cap, bytes) = net.take(A).expect("CAP_REQ");
    assert_eq!(net.simple(A, 4, &cap), 0, "OutcomeUnknown: terminal");
    assert_eq!(net.sent_at(A, &cap, bytes.len() as u32, net.now), -7);
    let bd = net.data_sent(B, 100);
    assert_eq!(net.read(A, &bd).0, 0);
    // Handle exhaustion: refusal, never a rewound counter.
    unsafe { seams::owner(net.a.ctx, |o| o.set_last_handle(u64::MAX)) };
    let (ret, r, _) = net.write(A, &net.app(A, 100));
    assert_eq!((ret, r.input_consumed), (2, 0));
    assert_eq!(net.last_handle(A), u64::MAX);
    for _ in 0..4 {
        let (ret, r, _) = net.poll(A);
        assert!(ret != 0 || r.kind != 1, "no network output can be owned");
    }
    assert_eq!(net.last_handle(A), u64::MAX);
}

#[cfg(feature = "mock-instant")]
#[test]
fn pmtu_ffi_session_age_before_retry() {
    // Noise's own clock ages the session past reject-after-time while the
    // host's clock stays inside the output's local deadline: the retry
    // refreshes key age first and cancels the frame instead of sending it.
    let mut net = Net::new(1, 1);
    net.handshake_by_hand();
    let (r, _) = net.data(A, 100);
    assert_eq!(net.simple(A, 2, &r), 0);
    mock_instant::thread_local::MockClock::advance(std::time::Duration::from_secs(200));
    net.advance(1);
    assert_eq!(net.simple(A, 5, &r), -7, "Writable on a retired session");
    let (ret, c, _) = net.poll(A);
    assert_eq!(
        (ret, c.kind, c.handle.get(), c.reason),
        (0, 6, r.handle.get(), 3)
    );
}

#[test]
fn pmtu_ffi_early_ack_needs_timely_full_sent() {
    let mut net = Net::new(1, 1);
    net.handshake_by_hand();
    // CAP_ACK before the CAP_REQ's Sent: held, confirmed only by the Sent.
    let (cap, req) = net.take(A).expect("CAP_REQ");
    assert_eq!(net.read(B, &req).0, 1);
    let (ar, ack) = net.take_len(B, 136).expect("CAP_ACK");
    assert_eq!(net.sent(B, &ar, ack.len()), 0);
    assert_eq!(net.read(A, &ack).0, 1);
    assert_eq!(net.status(A).capability_outcome, 1, "pending until Sent");
    assert_eq!(net.sent_at(A, &cap, cap.output_len, net.now), 0);
    assert_eq!(net.status(A).capability_outcome, 2);
    // PROBE_ACK before the PROBE's Sent, then a short Sent: no evidence.
    let mut first = None;
    for _ in 0..40 {
        net.advance(100);
        if let Some(found) = net.take(A) {
            first = Some(found);
            break;
        }
    }
    let (p, probe) = first.expect("PROBE");
    assert!(is_probe(&p));
    assert_eq!(net.read(B, &probe).0, 1);
    let (pr, pack) = net.take_len(B, 136).expect("PROBE_ACK");
    assert_eq!(net.sent(B, &pr, pack.len()), 0);
    assert_eq!(net.read(A, &pack).0, 1);
    assert!(!net.confirmed(A));
    assert_eq!(net.sent_at(A, &p, p.output_len - 1, net.now), -14);
    assert!(!net.confirmed(A), "a short send cannot confirm");
    // The next attempt: early ACK, then a timely full Sent confirms.
    let mut done = false;
    for _ in 0..100 {
        net.advance(500);
        if let Some((p, probe)) = net.take(A) {
            if !is_probe(&p) {
                net.act(A, 0, &p, probe);
                continue;
            }
            assert_eq!(net.read(B, &probe).0, 1);
            let (pr, pack) = net.take_len(B, 136).expect("PROBE_ACK");
            assert_eq!(net.sent(B, &pr, pack.len()), 0);
            assert_eq!(net.read(A, &pack).0, 1);
            assert!(!net.confirmed(A), "early evidence waits for the Sent");
            assert_eq!(net.sent_at(A, &p, p.output_len, net.now), 0);
            done = true;
            break;
        }
    }
    assert!(done);
    assert!(net.confirmed(A));
}

#[test]
fn pmtu_ffi_short_storage_and_input_consumption() {
    let mut net = Net::new(2, 1);
    net.handshake_by_hand();
    let ctx = net.a.ctx;
    // Required mode, not yet ready: a write is backpressure, consumed 0.
    let pkt = net.app(A, 100);
    let (ret, r, _) = net.write(A, &pkt);
    assert_eq!((ret, r.input_consumed), (2, 0));
    // A short destination is refused before acceptance or authentication.
    let bd = net.data_sent(B, 100);
    let x = rx(&net.a.path, net.b.addr, bd.len());
    let mut small = vec![0u8; 16];
    let mut res = result();
    let ret = unsafe {
        wireguard_pmtu_read_v1(
            ctx,
            bd.as_ptr(),
            bd.len() as u32,
            &x,
            &open_limits(),
            net.t(),
            small.as_mut_ptr(),
            16,
            &mut res,
        )
    };
    assert_eq!(
        (ret, res.code, res.input_consumed, res.output_len),
        (-8, 8, 0, 0)
    );
    assert!(res.required_len > res.allowed_len && res.allowed_len == 16);
    // The same datagram with storage is processed: nothing was consumed.
    let (ret, r, _) = net.read(A, &bd);
    assert_eq!(
        (ret, r.input_consumed, r.event_flags & 3),
        (1, 1, 3),
        "required inbound gate"
    );
    // Unauthenticated input is consumed (attempted) with no flags.
    let (ret, r, _) = net.read(A, &[0x04, 0, 0, 0, 9, 9, 9, 9, 1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(
        (ret, r.input_consumed, r.event_flags & 3, r.output_len),
        (1, 1, 0, 0)
    );
    // A short write destination: -8, consumed 0.
    let mut net = Net::new(1, 1);
    net.handshake_by_hand();
    let pkt = net.app(A, 600);
    let lim = open_limits();
    let i = inner(net.a.local);
    let mut small = vec![0u8; 100];
    let mut res = result();
    let ret = unsafe {
        wireguard_pmtu_write_v1(
            net.a.ctx,
            pkt.as_ptr(),
            600,
            &i,
            &lim,
            net.t(),
            small.as_mut_ptr(),
            100,
            &mut res,
        )
    };
    assert_eq!(
        (ret, res.input_consumed, res.required_len, res.allowed_len),
        (-8, 0, 632, 100)
    );
}

#[test]
fn pmtu_ffi_status_and_storage_free_poll_preserve_actions() {
    let mut net = Net::new(1, 1);
    net.handshake_by_hand();
    let ctx = net.a.ctx;
    let storage_free = |net: &Net| unsafe {
        let mut r = result();
        let ret = wireguard_pmtu_poll_v1(ctx, &open_limits(), net.t(), ptr::null_mut(), 0, &mut r);
        (ret, r)
    };
    // A CAP_REQ is due, but there is no storage: reported, never dropped.
    let (ret, r) = storage_free(&net);
    let (ret, r) = match (ret, r.kind) {
        (0, 5) => storage_free(&net),
        _ => (ret, r),
    };
    assert_eq!((ret, r.kind, r.event_flags & 16), (1, 0, 16));
    assert_eq!(r.required_len, 160);
    let (cap, _) = net.take(A).expect("the preserved CAP_REQ");
    assert_eq!(cap.output_len, 160);
    // A cancellation is returned by a storage-free poll; status keeps it.
    let p = path(11, 100, 1472);
    assert_eq!(unsafe { wireguard_pmtu_path_v1(ctx, &p, net.t()) }, 0);
    net.a.path = p;
    let st = net.status(A);
    assert_eq!(st.outstanding_outputs, 0);
    let (ret, r) = storage_free(&net);
    assert_eq!((ret, r.kind, r.handle.get()), (0, 6, cap.handle.get()));
    // Status advances expiry: an owned output past its deadline is gone.
    let (_r, _) = net.data(A, 100);
    assert_eq!(net.status(A).outstanding_outputs, 1);
    net.advance(16_000);
    assert_eq!(net.status(A).outstanding_outputs, 0);
    // With nothing due a storage-free poll reports a future deadline and
    // never spins.
    for _ in 0..3 {
        let (ret, r) = storage_free(&net);
        if ret == 1 {
            assert!(r.next_deadline_ms.get() > net.now || r.next_deadline_ms.get() == 0);
        }
    }
}

// ------------------------------------------------------------------ 4. inner packets

/// A valid IPv6/UDP packet of `len` bytes.
fn ipv6(src: [u8; 16], dst: [u8; 16], len: usize) -> Vec<u8> {
    let mut p = vec![0u8; len];
    p[0] = 0x60;
    p[4..6].copy_from_slice(&((len - 40) as u16).to_be_bytes());
    p[6] = 17;
    p[7] = 64;
    p[8..24].copy_from_slice(&src);
    p[24..40].copy_from_slice(&dst);
    p
}

impl Net {
    /// One real application packet from `which`, if the host can send now:
    /// what keeps an owner application-active (idle >= 30 s suppresses
    /// discovery and expires confirmation, R3 section 6).
    fn traffic(&mut self, which: bool) {
        let pkt = self.app(which, 64);
        let saved = self.lim;
        self.lim = open_limits();
        let (ret, r, bytes) = self.write(which, &pkt);
        self.lim = saved;
        self.act(which, ret, &r, bytes);
    }
}

/// Run, with application traffic, until A's operational cap reaches `u`.
fn raise_to(net: &mut Net, u: u32) -> bool {
    net.run_until(900_000, 1_000, |n| {
        n.traffic(A);
        n.status(A).operational_u >= u
    })
}

#[test]
fn pmtu_ffi_inner_feedback_and_fragment_outputs() {
    let (mut net, _) = attached_pair();
    assert!(net.run_until(60_000, 100, |n| n.confirmed(A)));
    // The host's per-call transport cap fixes the inner MPS: 1200-32 = 1168.
    net.lim = limits(1200, 1200, 1472);
    let behind = Ipv4Addr::new(10, 9, 1, 5);
    // DF=1 over the MPS: one ICMP fragmentation-needed, from the host's
    // local source to the original source, decoded independently.
    let big = ipv4(behind, net.b.local, 1300, true);
    let (ret, r, fb) = net.write(A, &big);
    assert_eq!((ret, r.kind, r.input_consumed, r.reason), (0, 4, 1, 19));
    assert_eq!(fb[9], 1, "ICMP");
    assert_eq!(&fb[12..16], &net.a.local.octets(), "from the local source");
    assert_eq!(&fb[16..20], &behind.octets(), "to the original source");
    assert_eq!(checksum(&fb[..20]), 0, "IPv4 header checksum");
    assert_eq!((fb[20], fb[21]), (3, 4), "fragmentation needed");
    assert_eq!(u16::from_be_bytes([fb[26], fb[27]]), 1168, "next-hop MTU");
    assert_eq!(checksum(&fb[20..]), 0, "ICMP checksum");
    assert_eq!(&fb[28..48], &big[..20], "the original header is quoted");
    // DF=0 over the MPS: encrypted fragments, one per call, kind 1.
    let orig = ipv4(behind, net.b.local, 3000, false);
    let (ret, r, f1) = net.write(A, &orig);
    assert_eq!((ret, r.kind, r.input_consumed), (0, 1, 1));
    assert_eq!(r.event_flags & 256, 256, "application output");
    assert!(f1.len() <= 1200);
    let mut frags = Vec::new();
    let (_, d, inner1) = net.read(B, &f1);
    assert_eq!(d.kind, 2);
    frags.push(inner1);
    assert_eq!(net.sent(A, &r, f1.len()), 0);
    for _ in 0..8 {
        let (ret, r, f) = net.poll(A);
        if ret != 0 || r.kind != 1 || r.event_flags & 256 == 0 {
            net.act(A, ret, &r, f);
            if ret == 1 {
                break;
            }
            continue;
        }
        assert!(f.len() <= 1200);
        assert_eq!(net.sent(A, &r, f.len()), 0);
        let (_, d, inner) = net.read(B, &f);
        assert_eq!(d.kind, 2);
        frags.push(inner);
    }
    assert_eq!(frags.len(), 3, "3000 bytes at an MPS of 1168");
    // Reassemble independently: same id, 8-byte offsets, MF on all but last.
    let mut payload = vec![0u8; 3000 - 20];
    let mut seen = 0;
    for (i, f) in frags.iter().enumerate() {
        assert_eq!(checksum(&f[..20]), 0);
        assert_eq!(&f[4..6], &orig[4..6], "identification preserved");
        let flags = u16::from_be_bytes([f[6], f[7]]);
        let mf = flags & 0x2000 != 0;
        let off = usize::from(flags & 0x1fff) * 8;
        assert_eq!(mf, i + 1 < frags.len());
        let data = &f[20..];
        payload[off..off + data.len()].copy_from_slice(data);
        seen += data.len();
    }
    assert_eq!(seen, 3000 - 20);
    assert_eq!(&payload[..], &orig[20..], "the original, byte for byte");
    assert_eq!(
        net.acct.pool_used(),
        0,
        "the drain released its reservation"
    );
}

#[test]
fn pmtu_ffi_fragment_partial_drop_never_replays() {
    let (mut net, _) = attached_pair();
    assert!(net.run_until(60_000, 100, |n| n.confirmed(A)));
    net.lim = limits(1200, 1200, 1472);
    let orig = ipv4(Ipv4Addr::new(10, 9, 1, 5), net.b.local, 3000, false);
    let (ret, r, f1) = net.write(A, &orig);
    assert_eq!((ret, r.kind, r.input_consumed), (0, 1, 1));
    assert_eq!(net.sent(A, &r, f1.len()), 0);
    assert_eq!(net.acct.pool_used(), 3000);
    // The second fragment WouldBlocks; the path shrinks before it is sent.
    let (r2, _) = net.take(A).expect("second fragment");
    assert_eq!(r2.event_flags & 256, 256);
    assert_eq!(net.simple(A, 2, &r2), 0);
    let p = path(11, 100, 1000);
    assert_eq!(unsafe { wireguard_pmtu_path_v1(net.a.ctx, &p, net.t()) }, 0);
    net.a.path = p;
    // Cancellation first, then the terminal loss: DF=0 has no eligible
    // feedback, so it is status reason 18, consumed 0 on poll.
    let (ret, c, _) = net.poll(A);
    assert_eq!((ret, c.kind, c.handle.get()), (0, 6, r2.handle.get()));
    let (ret, s, _) = net.poll(A);
    assert_eq!((ret, s.kind, s.reason, s.input_consumed), (0, 5, 18, 0));
    assert_eq!(net.acct.pool_used(), 0, "released once");
    // Nothing of the original is ever replayed, even with capacity back.
    assert_eq!(net.simple(A, 5, &r2), -7);
    net.lim = open_limits();
    for _ in 0..5 {
        let (ret, r, _) = net.poll(A);
        assert!(
            !(ret == 0 && r.kind == 1 && r.event_flags & 256 != 0),
            "no fragment replay"
        );
        net.advance(100);
    }
}

#[test]
fn pmtu_ffi_retained_pool_is_process_wide_and_released() {
    // Two independent tunnel pairs, one accounting authority, a 3000-byte
    // pool: one retained original, then backpressure for the other.
    let acct = Arc::new(Accounting::with_pool_limit(3000));
    acct.set_manual(1_000);
    let mut one = Net::shared(1, 1, 1472, None, Arc::clone(&acct));
    let mut two = Net::shared(1, 1, 1472, None, Arc::clone(&acct));
    for net in [&mut one, &mut two] {
        let pkt = net.app(A, 100);
        net.send_app(A, &pkt);
        net.lim = limits(1200, 1200, 1472);
    }
    let orig = ipv4(
        Ipv4Addr::new(10, 9, 1, 5),
        Ipv4Addr::new(10, 9, 0, 2),
        2000,
        false,
    );
    let (ret, r, _) = one.write(A, &orig);
    assert_eq!((ret, r.input_consumed), (0, 1));
    assert_eq!(acct.pool_used(), 2000);
    let (ret, r, _) = two.write(A, &orig);
    assert_eq!(
        (ret, r.input_consumed),
        (2, 0),
        "the shared pool is exhausted"
    );
    // A third context, created now, does not replenish anything.
    let mut three = Net::shared(1, 1, 1472, None, Arc::clone(&acct));
    let pkt = three.app(A, 100);
    three.send_app(A, &pkt);
    three.lim = limits(1200, 1200, 1472);
    let (ret, r, _) = three.write(A, &orig);
    assert_eq!((ret, r.input_consumed), (2, 0));
    // Teardown of the retaining context releases exactly once.
    drop(one);
    assert_eq!(acct.pool_used(), 0);
    let (ret, r, _) = two.write(A, &orig);
    assert_eq!((ret, r.input_consumed), (0, 1));
    assert_eq!(acct.pool_used(), 2000);
    drop(two);
    drop(three);
    assert_eq!(acct.pool_used(), 0);
    // The C API without a test override spends from the process instance.
    TEST_ACCOUNTING.with(|a| *a.borrow_mut() = None);
    let (ka, kb) = (keys(), keys());
    let t = plain_tunnel(&ka, &kb, 1);
    let (r, ctx) = create(t, &config(1), &path(1, 1, 1472), 1);
    assert_eq!(r, 0);
    let global =
        unsafe { seams::owner(ctx, |o| Arc::ptr_eq(o.accounting(), Accounting::global())) };
    assert!(global, "one process-wide authority");
    unsafe {
        wireguard_pmtu_destroy_v1(ctx);
        tunnel_free(t);
    }
}

#[test]
fn pmtu_ffi_inner_ipv6_unsupported_is_explicit() {
    let (mut net, _) = attached_pair();
    assert!(net.run_until(60_000, 100, |n| n.confirmed(A)));
    let src = [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let dst = [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
    // An operational cap of 1200 is an inner MPS of 1168: below 1280.
    net.lim = limits(1200, 1200, 1472);
    let (ret, r, _) = net.write(A, &ipv6(src, dst, 100));
    assert_eq!(
        (ret, r.code, r.input_consumed),
        (-13, 13, 1),
        "explicit, never fragmented"
    );
    // A larger confirmed size makes it available: MPS 1280 exactly fits.
    net.lim = open_limits();
    assert!(
        raise_to(&mut net, 1312),
        "search reached {:?}",
        net.status(A).operational_u
    );
    let s = net.status(A);
    assert_eq!(
        s.value_flags & 16,
        0,
        "inner IPv6 available at {}",
        s.inner_mps
    );
    net.lim = limits(1312, 1312, 1472);
    let (ret, r, out) = net.write(A, &ipv6(src, dst, 1280));
    assert_eq!((ret, r.kind), (0, 1), "MPS 1280: a 1280-byte packet fits");
    assert_eq!(out.len(), 1312);
    net.act(A, ret, &r, out);
    net.lim = limits(1311, 1311, 1472);
    let (ret, r, _) = net.write(A, &ipv6(src, dst, 100));
    assert_eq!((ret, r.input_consumed), (-13, 1), "MPS 1279 is unsupported");
    // IPv6 above an MPS of 1280: a PTB, never IPv6 fragments.
    net.lim = limits(1312, 1312, 1472);
    let behind = [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x99, 1];
    let (ret, r, fb) = net.write(A, &ipv6(behind, dst, 1300));
    assert_eq!((ret, r.kind, r.reason), (0, 4, 19), "{:?}", r);
    assert_eq!(fb[0] >> 4, 6);
    assert_eq!(fb[6], 58, "ICMPv6");
    assert_eq!(&fb[24..40], &behind, "to the original source");
    assert_eq!((fb[40], fb[41]), (2, 0), "Packet Too Big");
    assert_eq!(
        u32::from_be_bytes([fb[44], fb[45], fb[46], fb[47]]),
        1280,
        "MTU"
    );
    assert!(fb.len() <= 1280);
}

#[test]
fn pmtu_ffi_shared_rates_and_fair_progress() {
    // Two owners, one accounting authority: an exhausted initiation budget
    // defers both, and a third context created now cannot reset it.
    let acct = Arc::new(Accounting::with_manual_clock(1_000));
    let mut x = Net::shared(1, 1, 1472, None, Arc::clone(&acct));
    let mut y = Net::shared(1, 1, 1472, None, Arc::clone(&acct));
    x.handshake_by_hand();
    y.handshake_by_hand();
    acct.admission().exhaust_initiation(acct.now());
    for net in [&mut x, &mut y] {
        let (ret, r, _) = net.poll(A);
        assert!(ret == 1 || r.kind != 1, "deferred, not emitted");
        if ret == 1 {
            assert!(
                r.next_deadline_ms.get() > net.now,
                "a future retry, no spin"
            );
        }
    }
    let mut z = Net::shared(1, 1, 1472, None, Arc::clone(&acct));
    z.handshake_by_hand();
    assert!(
        z.take_len(A, 160).is_none(),
        "a new context inherits the empty budget"
    );
    // One token per 100 ms: at most one of the three gets it.
    for net in [&mut x, &mut y, &mut z] {
        net.now += 100;
    }
    acct.set_manual(1_100);
    let mut granted = 0;
    for net in [&mut x, &mut y, &mut z] {
        granted += usize::from(net.take_len(A, 160).is_some());
    }
    assert!(granted <= 1, "{} grants from one refill", granted);
    drop((x, y, z));

    // A deterministic 1000-context model: every context has one pending
    // CAP_REQ; the host services all of them each second.
    let acct = Arc::new(Accounting::with_manual_clock(0));
    install(&acct);
    let n = 1000;
    let mut contexts = Vec::with_capacity(n);
    for i in 0..n {
        let (ka, kb) = (keys(), keys());
        let ta = plain_tunnel(&ka, &kb, 1);
        let tb = plain_tunnel(&kb, &ka, 2);
        let p = path(1, 1, 1472);
        let (r, ctx) = create(ta, &config(1), &p, 0);
        assert_eq!(r, 0, "context {}", i);
        contexts.push((ta, tb, ctx, p));
    }
    let lim = open_limits();
    let call = |ctx, now: u64, dst: &mut Vec<u8>| unsafe {
        let mut r = result();
        let ret =
            wireguard_pmtu_poll_v1(ctx, &lim, wgp_u64::new(now), dst.as_mut_ptr(), 2048, &mut r);
        (ret, r)
    };
    let mut dst = vec![0u8; 2048];
    // Sessions: each owner's handshake through its peer's legacy API.
    for (_, tb, ctx, p) in &contexts {
        let pkt = ipv4(
            Ipv4Addr::new(10, 9, 0, 1),
            Ipv4Addr::new(10, 9, 0, 2),
            64,
            true,
        );
        let i = inner(Ipv4Addr::new(10, 9, 0, 1));
        let mut r = result();
        let ret = unsafe {
            wireguard_pmtu_write_v1(
                *ctx,
                pkt.as_ptr(),
                64,
                &i,
                &lim,
                wgp_u64::new(0),
                dst.as_mut_ptr(),
                2048,
                &mut r,
            )
        };
        assert_eq!((ret, r.kind), (0, 1));
        let init = dst[..r.output_len as usize].to_vec();
        let mut e = event(1, r.handle.get(), p);
        e.actual_u = r.output_len;
        assert_eq!(
            unsafe { wireguard_pmtu_event_v1(*ctx, &e, wgp_u64::new(0)) },
            0
        );
        let mut resp = vec![0u8; 2048];
        let lr = unsafe {
            wireguard_read(
                *tb,
                init.as_ptr(),
                init.len() as u32,
                resp.as_mut_ptr(),
                2048,
            )
        };
        assert_eq!(lr.op as u32, 1);
        let x = rx(p, "192.0.2.2:1".parse().unwrap(), lr.size);
        let mut r = result();
        let ret = unsafe {
            wireguard_pmtu_read_v1(
                *ctx,
                resp.as_ptr(),
                lr.size as u32,
                &x,
                &lim,
                wgp_u64::new(0),
                dst.as_mut_ptr(),
                2048,
                &mut r,
            )
        };
        assert_eq!((ret, r.kind), (0, 1), "keepalive");
        let mut e = event(1, r.handle.get(), p);
        e.actual_u = r.output_len;
        assert_eq!(
            unsafe { wireguard_pmtu_event_v1(*ctx, &e, wgp_u64::new(0)) },
            0
        );
    }
    let mut first_grant = vec![None; n];
    let mut per_second = Vec::new();
    let mut deferred_polls = 0usize;
    for second in 1..=130u64 {
        let now = second * 1_000;
        acct.set_manual(now);
        let mut grants = 0;
        // Round-robin from a rotating start: the host's fairness.
        for k in 0..n {
            let i = (k + second as usize * 37) % n;
            let (ctx, p) = (contexts[i].2, contexts[i].3);
            let (ret, r) = call(ctx, now, &mut dst);
            match (ret, r.kind) {
                (0, 1) if r.output_len == 160 => {
                    grants += 1;
                    first_grant[i].get_or_insert(second);
                    let mut e = event(1, r.handle.get(), &p);
                    e.actual_u = 160;
                    e.accepted_at_ms = wgp_u64::new(now);
                    assert_eq!(
                        unsafe { wireguard_pmtu_event_v1(ctx, &e, wgp_u64::new(now)) },
                        0
                    );
                }
                (1, _) => {
                    deferred_polls += 1;
                    let d = r.next_deadline_ms.get();
                    assert!(d == 0 || d > now, "an expired deadline is never reported");
                }
                _ => {}
            }
        }
        per_second.push(grants);
    }
    // The global budget is never exceeded: burst 10, then 10 per second.
    assert!(per_second[0] <= 20, "{:?}", &per_second[..3]);
    assert!(
        per_second.iter().skip(1).all(|&g| g <= 10),
        "{:?}",
        per_second
    );
    let total: usize = per_second.iter().sum();
    assert!(total <= 10 + 10 * per_second.len());
    // Fair progress under fair host service: unanswered contexts retry
    // (three attempts per cycle) and so oversubscribe 10/s -- 1000 peers
    // cannot all be served at once -- but no context takes more than its
    // own attempts and the grants spread across many contexts.
    let served = first_grant.iter().filter(|g| g.is_some()).count();
    assert!(
        served * 4 >= total,
        "{} contexts served {} grants",
        served,
        total
    );
    assert!(served >= 300, "{} of {} served", served, n);
    assert!(deferred_polls > 0);
    // Polling one owner in a tight loop never yields extra initiations.
    let (ctx, p) = (contexts[0].2, contexts[0].3);
    let now = 140_000;
    acct.set_manual(now);
    let mut extra = 0;
    for _ in 0..200 {
        let (ret, r) = call(ctx, now, &mut dst);
        if ret == 0 && r.kind == 1 && r.output_len == 160 {
            extra += 1;
            let mut e = event(1, r.handle.get(), &p);
            e.actual_u = 160;
            e.accepted_at_ms = wgp_u64::new(now);
            unsafe { wireguard_pmtu_event_v1(ctx, &e, wgp_u64::new(now)) };
        }
    }
    assert!(
        extra <= 1,
        "per-peer pacing: {} initiations at one instant",
        extra
    );
    for (ta, tb, ctx, _) in contexts {
        unsafe {
            wireguard_pmtu_destroy_v1(ctx);
            tunnel_free(ta);
            tunnel_free(tb);
        }
    }
}

#[test]
fn pmtu_ffi_receive_only_and_required_gates() {
    let mut net = Net::new(2, 1);
    // Required outbound: blocked writes stay the caller's, nothing retained.
    let pkt = net.app(A, 100);
    let (ret, r, init) = net.write(A, &pkt);
    assert_eq!(
        (ret, r.kind, r.input_consumed),
        (0, 1, 0),
        "a handshake, packet kept"
    );
    net.act(A, ret, &r, init);
    net.settle();
    let (ret, r, _) = net.write(A, &pkt);
    if !net.confirmed(A) {
        assert_eq!((ret, r.input_consumed), (2, 0));
        assert_eq!(net.acct.pool_used(), 0);
    }
    assert!(net.run_until(60_000, 100, |n| n.confirmed(A)));
    let (ret, r) = net.send_app(A, &pkt);
    assert_eq!(
        (ret, r.kind),
        (0, 1),
        "required outbound open after its own base"
    );
    assert!(net.b.delivered.contains(&pkt));
    // Receive-only: once B's own demand is over and B is idle, A's probes
    // are answered without B starting any outbound discovery.
    assert!(net.run_until(60_000, 1_000, |n| n.status(B).pending_count == 0));
    net.advance(40_000);
    net.settle();
    let before = net.outputs.len();
    let ev = event(6, 0, &net.a.path);
    assert_eq!(net.event_on(A, &ev), 0, "Activate");
    net.run_until(60_000, 100, |n| n.confirmed(A));
    let b_initiated = net.outputs[before..]
        .iter()
        .filter(|&&(side, u, f, _)| side == B && (f & 64 != 0 || u == 160))
        .count();
    assert_eq!(b_initiated, 0, "B only answered");
    assert!(net.outputs[before..]
        .iter()
        .any(|&(side, u, _, _)| side == B && u == 136));
    // Required inbound: a path change clears A's inbound gate, so B's data
    // is not delivered until B probes A again.
    let p = path(11, 100, 1472);
    assert_eq!(unsafe { wireguard_pmtu_path_v1(net.a.ctx, &p, net.t()) }, 0);
    net.a.path = p;
    net.settle();
    let delivered = net.a.delivered.len();
    let bd = net.data_sent(B, 100);
    let (ret, r, _) = net.read(A, &bd);
    assert_eq!((ret, r.event_flags & 3), (1, 3), "authenticated, gated");
    assert_eq!(net.a.delivered.len(), delivered);
}

#[test]
fn pmtu_ffi_activation_backoff_and_readiness() {
    // Activation with no application packet: a bounded handshake, then the
    // finite readiness handoff that no poll or status extends.
    let mut net = Net::new(2, 1);
    let ev = event(6, 0, &net.a.path);
    assert_eq!(net.event_on(A, &ev), 0);
    // The demand's absolute deadline starts once a usable session exists.
    assert_eq!(net.status(A).value_flags & 1024, 0);
    net.settle();
    let s = net.status(A);
    assert_ne!(
        s.value_flags & 1024,
        0,
        "activation deadline present with a session"
    );
    assert!(s.activation_deadline_ms.get() > net.now);
    assert!(net.run_until(60_000, 100, |n| n.confirmed(A)));
    let s = net.status(A);
    assert_ne!(s.value_flags & 4096, 0, "readiness handoff present");
    let handoff = s.readiness_deadline_ms.get();
    assert!(handoff > net.now);
    for _ in 0..5 {
        net.settle();
        let _ = net.status(A);
        assert_eq!(
            net.status(A).readiness_deadline_ms.get(),
            handoff,
            "never extended"
        );
        net.advance(1_000);
    }
    net.run_until(30_000, 1_000, |n| n.now > handoff);
    let s = net.status(A);
    assert_eq!(s.value_flags & 4096, 0, "handoff expired");
    // A silent peer: capability cycles fail into outage backoff; Activate
    // during backoff is queued, never an immediate CAP_REQ.
    let mut net = Net::new(1, 1);
    net.handshake_by_hand();
    net.drop = |sender, _, _| !sender;
    assert!(net.run_until(200_000, 1_000, |n| n.status(A).capability_outcome == 4));
    let cap_reqs = |n: &Net| {
        n.outputs
            .iter()
            .filter(|&&(s, u, _, _)| s == A && u == 160)
            .count()
    };
    let sent_before = cap_reqs(&net);
    let ev = event(6, 0, &net.a.path);
    assert_eq!(net.event_on(A, &ev), 0, "Activate during backoff");
    net.settle();
    net.advance(1_000);
    net.settle();
    assert_eq!(
        cap_reqs(&net),
        sent_before,
        "no immediate retry inside backoff"
    );
    assert!(
        net.run_until(120_000, 1_000, |n| cap_reqs(n) > sent_before),
        "retried after backoff"
    );
}

#[test]
fn pmtu_ffi_status_presence_and_provenance() {
    let mut net = Net::new(1, 1);
    let s = net.status(A);
    assert_eq!(
        s.value_flags & (4 | 2048 | 2 | 8),
        0,
        "nothing confirmed, hinted or upper"
    );
    assert_ne!(s.value_flags & 1, 0, "operational present");
    assert_ne!(s.value_flags & 32, 0, "provisional");
    assert_eq!(s.confirmed_u, 0);
    assert_eq!(s.configured_u, 1472);
    // B's own initiations are lost: B observes A's base PROBE (inbound
    // base only) and never confirms an outbound size of its own.
    net.drop = |sender, r, bytes| !sender && (r.event_flags & 64 != 0 || bytes.len() == 160);
    let pkt = net.app(A, 100);
    net.send_app(A, &pkt);
    assert!(net.run_until(60_000, 100, |n| n.confirmed(A)));
    let a = net.status(A);
    for bit in [4, 2048, 256, 512, 64, 128] {
        assert_ne!(a.value_flags & bit, 0, "flag {} after confirmation", bit);
    }
    assert_eq!(a.evidence_scope, 1, "endpoint_forward");
    assert_ne!(a.operational_provenance & 16, 0, "matched probe provenance");
    assert_eq!(a.observed_u, a.confirmed_u);
    assert_eq!(a.hinted_u, 0);
    let b = net.status(B);
    assert_eq!(b.inbound_base_seen, 1);
    assert_eq!(
        b.value_flags & 4,
        0,
        "inbound observation never confirms outbound"
    );
    // Queued inner bytes and outstanding outputs are distinct.
    net.lim = limits(1200, 1200, 1472);
    let orig = ipv4(Ipv4Addr::new(10, 9, 1, 5), net.b.local, 2500, false);
    let (ret, _, _) = net.write(A, &orig);
    assert_eq!(ret, 0);
    let s = net.status(A);
    assert_eq!(s.queued_inner_bytes, 2500);
    assert_eq!(s.outstanding_outputs, 1);
    assert!(s.pending_count <= 1);
    // The lease: B answers nothing more while A stays application-active,
    // so A's confirmation expires and its presence bits clear.
    net.drop = |sender, _, _| !sender;
    net.lim = open_limits();
    assert!(net.run_until(200_000, 1_000, |n| {
        n.traffic(A);
        !n.confirmed(A)
    }));
    let s = net.status(A);
    assert_eq!(s.value_flags & (4 | 2048), 0, "expired values are absent");
    assert_eq!(s.confirmed_u, 0);
    assert!(
        s.reason == 4 || s.reason == 5 || s.reason == 11,
        "reason {}",
        s.reason
    );
}

// Coordinator-only diagnostics; appended to the exact candidate's tests in an external export.

#[test]
fn coordinator_t5_adoption_cannot_lose_mandatory_answer() {
    let mut n = Net::new(1, 1);
    let (r, held, _) = n.write(B, &n.app(B, 100));
    assert_eq!(
        (r, held.kind),
        (0, 1),
        "B has an ordinary unsent initiation"
    );
    let (r, sent, init) = n.write(A, &n.app(A, 100));
    assert_eq!((r, sent.kind), (0, 1));
    assert_eq!(n.sent(A, &sent, init.len()), 0);
    let candidate = path(21, 200, 1472);
    let x = rx(&candidate, n.a.addr, init.len());
    let (ret, answer, _) = n.read_as(B, &init, &x);
    let pending = unsafe { seams::owner(n.b.ctx, |o| o.pending_cancellations()) };
    eprintln!(
        "adoption: ret={ret}, kind={}, consumed={}, flags={}, pending={pending}",
        answer.kind, answer.input_consumed, answer.event_flags
    );
    if answer.event_flags & 4 != 0 {
        n.b.path = candidate;
    }
    let (again, replay, _) = n.read_as(B, &init, &x);
    eprintln!(
        "same initiation retry: ret={again}, kind={}, consumed={}, flags={}",
        replay.kind, replay.input_consumed, replay.event_flags
    );
    let (pr, cancellation, _) = n.poll(B);
    assert_eq!(
        (pr, cancellation.kind, cancellation.handle.get()),
        (0, 6, held.handle.get())
    );
    let (retry, after_drain, _) = n.read_as(B, &init, &x);
    eprintln!(
        "retry after cancellation delivered: ret={retry}, kind={}, consumed={}, flags={}",
        after_drain.kind, after_drain.input_consumed, after_drain.event_flags
    );
    assert!(
        answer.kind == 1 || (ret == 2 && answer.input_consumed == 0),
        "mandatory answer was committed and lost at adoption"
    );
}

#[test]
fn coordinator_t5_invalid_update_does_not_advance_time() {
    let n = Net::new(1, 1);
    let bad = update(1, 0, 0, 0, 101);
    let bad_result = unsafe { wireguard_pmtu_update_v1(n.a.ctx, &bad, wgp_u64::new(2000)) };
    assert_eq!(bad_result, -3);
    let mut st = status_rec();
    let after = unsafe { wireguard_pmtu_status_v1(n.a.ctx, wgp_u64::new(1000), &mut st) };
    eprintln!("invalid update ret={bad_result}; original-time status={after}");
    assert_eq!(after, 0, "invalid update must not mutate the context clock");
}

#[test]
fn coordinator_t5_smaller_per_call_cap_cancels_held_data() {
    let mut n = Net::new(1, 1);
    n.handshake_by_hand();
    let (held, bytes) = n.data(A, 1000);
    assert_eq!(n.simple(A, 2, &held), 0);
    n.lim = limits(600, 600, 1472);
    let (ret, notice, _) = n.poll(A);
    let writable = n.simple(A, 5, &held);
    let sent = n.sent(A, &held, bytes.len());
    eprintln!(
        "held U={}, new transport cap=600, poll={ret}/{}, writable={writable}, sent={sent}",
        bytes.len(),
        notice.kind
    );
    assert_eq!(
        (notice.kind, notice.handle.get()),
        (6, held.handle.get()),
        "cap shrink must invalidate the oversized unsent output before retry"
    );
}

#[cfg(feature = "mock-instant")]
#[test]
fn coordinator_t5_next_deadline_services_noise_retry() {
    let mut n = Net::new(1, 1);
    let (ret, init, bytes) = n.write(A, &n.app(A, 100));
    assert_eq!((ret, init.kind), (0, 1));
    assert_eq!(n.sent(A, &init, bytes.len()), 0);
    // Drop the initiation. A deadline-only host must be woken for WG's retry.
    n.poll(A);
    let deadline = n.status(A).next_deadline_ms.get();
    n.advance(6000);
    let mut retry = None;
    for _ in 0..8 {
        let (r, out, b) = n.poll(A);
        if r == 0 && out.kind == 1 {
            retry = Some(b.len());
            break;
        }
        if r != 0 {
            break;
        }
    }
    eprintln!(
        "initial host time=1000, reported deadline={deadline}, forced poll at {} emits {:?}",
        n.now, retry
    );
    assert!(
        retry.is_some(),
        "control: actual Noise handshake retry is due"
    );
    assert!(
        deadline != 0 && deadline <= 7000,
        "advertised deadline omits the already-due Noise retry"
    );
}

// ------------------------------------------------------------------ repairs T5-R1..R4

/// The next handshake initiation of `t`, fabricated through its tunnel's
/// crate-internal door: a test stand-in for that peer's next datagram.
fn initiation_of(t: Tunnel) -> Vec<u8> {
    let mut t = unsafe { &*t }.lock();
    let mut d = vec![0u8; 2048];
    match t.format_handshake_initiation_with_budget(
        &mut d,
        true,
        crate::noise::budget::OutputBudget::UNBOUNDED,
    ) {
        TunnResult::WriteToNetwork(w) => w.to_vec(),
        other => panic!("{:?}", other),
    }
}

/// A source address the peer roamed to.
fn roamed() -> SocketAddr {
    "192.0.2.9:40000".parse().unwrap()
}

impl Net {
    fn pending(&mut self, which: bool) -> usize {
        unsafe { seams::owner(self.side(which).ctx, |o| o.pending_cancellations()) }
    }

    fn fingerprint(&mut self, which: bool) -> String {
        unsafe { seams::owner(self.side(which).ctx, |o| o.fingerprint()) }
    }
}

// T5-R1: a mandatory WG answer is admitted against what the same receive
// does -- adoption cancels the old path's unsent outputs, a new session the
// unsent initiated request -- and refused before its commit when those
// records would bar its handle; the identical datagram then succeeds once
// the host has polled them.

#[test]
fn pmtu_ffi_adoption_never_loses_a_mandatory_answer() {
    // (1) An initiation from a new source while B holds an unsent ordinary
    // initiation of its own on the old path.
    let mut n = Net::new(1, 1);
    let (ret, held, held_bytes) = n.write(B, &n.app(B, 100));
    assert_eq!((ret, held.kind), (0, 1), "B's ordinary initiation, unsent");
    let (ret, sent, init) = n.write(A, &n.app(A, 100));
    assert_eq!((ret, sent.kind), (0, 1));
    assert_eq!(n.sent(A, &sent, init.len()), 0);
    let tx = n.b.tunn(|t| t.stats().1);
    let last = n.last_handle(B);
    let cand = path(21, 200, 1472);
    let x = rx(&cand, n.a.addr, init.len());
    let (ret, r, _) = n.read_as(B, &init, &x);
    assert_eq!(
        (ret, r.kind, r.input_consumed, r.event_flags & 7),
        (2, 0, 0, 2 | 4),
        "authenticated and adopted, the handshake not committed"
    );
    assert_eq!(r.event_flags & 16, 16, "the record awaits a poll");
    assert_eq!(n.pending(B), 1);
    assert_eq!(n.last_handle(B), last, "no handle drawn");
    assert_eq!(n.b.tunn(|t| t.stats().1), tx, "nothing sealed");
    n.b.path = cand;
    // Before the record is polled the identical datagram is still refused.
    let (ret, r, _) = n.read_as(B, &init, &x);
    assert_eq!((ret, r.input_consumed), (2, 0));
    assert_eq!(n.last_handle(B), last);
    // The record comes first; the canceled bytes can never be revived.
    let (ret, c, _) = n.poll(B);
    assert_eq!(
        (ret, c.kind, c.handle.get(), c.reason),
        (0, 6, held.handle.get(), 2)
    );
    assert_eq!(n.simple(B, 5, &held), -7, "Writable for a canceled output");
    assert_eq!(n.sent(B, &held, held_bytes.len()), -7, "Sent for it");
    // The identical datagram is answered on the adopted path.
    let (ret, r, resp) = n.read_as(B, &init, &x);
    assert_eq!((ret, r.kind, r.input_consumed), (0, 1, 1));
    assert_eq!((resp.len(), r.path_generation.get()), (92, 21));
    assert!(r.handle.get() > last && r.event_flags & 32 != 0);
    assert_eq!(n.sent(B, &r, resp.len()), 0);
    // Its exact bytes complete A's handshake.
    let (ret, r, ka) = n.read(A, &resp);
    assert_eq!((ret, r.kind, ka.len()), (0, 1, 32), "A's keepalive");
    assert!(n.draws_clean(B), "a handle drawn with a record pending");

    // (2) The keepalive completing a response, from a new source, while
    // A's initiation is sent but its completion not yet reported.
    let mut n = Net::new(1, 1);
    let (ret, init_r, init) = n.write(A, &n.app(A, 100));
    assert_eq!((ret, init_r.kind, init_r.input_consumed), (0, 1, 0));
    let (ret, rr, resp) = n.read(B, &init);
    assert_eq!((ret, rr.kind), (0, 1));
    assert_eq!(n.sent(B, &rr, resp.len()), 0);
    let session = n.status(A).session_generation.get();
    let last = n.last_handle(A);
    let cand = path(11, 100, 1472);
    let x = rx(&cand, roamed(), resp.len());
    let (ret, r, _) = n.read_as(A, &resp, &x);
    assert_eq!(
        (ret, r.kind, r.input_consumed, r.event_flags & 7),
        (2, 0, 0, 2 | 4)
    );
    assert_eq!(
        n.status(A).session_generation.get(),
        session,
        "not committed"
    );
    assert_eq!(n.last_handle(A), last);
    n.a.path = cand;
    let (ret, c, _) = n.poll(A);
    assert_eq!((ret, c.kind, c.handle.get()), (0, 6, init_r.handle.get()));
    assert_eq!(
        n.sent(A, &init_r, init.len()),
        -7,
        "the late completion is stale"
    );
    let (ret, r, ka) = n.read_as(A, &resp, &x);
    assert_eq!(
        (ret, r.kind, r.input_consumed),
        (0, 1, 1),
        "keepalive owned"
    );
    assert_eq!((ka.len(), r.event_flags & 8), (32, 8), "session changed");
    assert_eq!(r.path_generation.get(), 11);
    assert_eq!(n.sent(A, &r, ka.len()), 0);
    // B authenticates the keepalive from A's new address and adopts it.
    let bc = path(21, 200, 1472);
    let (ret, rb, _) = n.read_as(B, &ka, &rx(&bc, roamed(), ka.len()));
    assert_eq!((ret, rb.event_flags & 5), (1, 5));
    assert!(n.draws_clean(A));

    // (3) A rekey initiation from a new source while B holds its unsent
    // CAP_REQ; received data still flows while the record waits.
    let mut n = Net::new(1, 1);
    n.handshake_by_hand();
    let (cap, cap_bytes) = n.take_len(B, 160).expect("B's CAP_REQ, held");
    n.advance(50);
    let init = initiation_of(n.a.tunnel);
    let cand = path(21, 200, 1472);
    let x = rx(&cand, roamed(), init.len());
    let last = n.last_handle(B);
    let (ret, r, _) = n.read_as(B, &init, &x);
    assert_eq!((ret, r.input_consumed, r.event_flags & 7), (2, 0, 2 | 4));
    n.b.path = cand;
    let d = n.data_sent(A, 100);
    let (ret, rd, _) = n.read_as(B, &d, &rx(&cand, roamed(), d.len()));
    assert_eq!(
        (ret, rd.kind),
        (0, 2),
        "data delivered while the record waits"
    );
    let (ret, c, _) = n.poll(B);
    assert_eq!(
        (ret, c.kind, c.handle.get(), c.reason),
        (0, 6, cap.handle.get(), 2)
    );
    assert_eq!(n.sent(B, &cap, cap_bytes.len()), -7);
    let (ret, r, resp) = n.read_as(B, &init, &x);
    assert_eq!((ret, r.kind, r.input_consumed, resp.len()), (0, 1, 1, 92));
    assert!(r.handle.get() > last);
    assert_eq!(n.sent(B, &r, resp.len()), 0);
    let (ret, ra, ka) = n.read(A, &resp);
    assert_eq!((ret, ra.kind, ka.len()), (0, 1, 32), "A's rekey completes");
    assert!(n.draws_clean(B));
}

#[test]
fn pmtu_ffi_mandatory_answer_admission_covers_receive_effects() {
    // (1) The response class is already occupied: refused before
    // authentication -- no adoption, no record -- then answered.
    let mut n = Net::new(1, 1);
    let (_, r1, i1) = n.write(A, &n.app(A, 100));
    assert_eq!(n.sent(A, &r1, i1.len()), 0);
    let (ret, held, held_bytes) = n.read(B, &i1);
    assert_eq!((ret, held.kind), (0, 1), "B's answer, unsent");
    n.advance(50);
    let i2 = initiation_of(n.a.tunnel);
    let cand = path(21, 200, 1472);
    let x = rx(&cand, roamed(), i2.len());
    let (ret, r, _) = n.read_as(B, &i2, &x);
    assert_eq!((ret, r.input_consumed, r.event_flags & 7), (2, 0, 0));
    assert_eq!(n.pending(B), 0);
    assert_eq!(n.sent(B, &held, held_bytes.len()), 0);
    let (ret, r, resp) = n.read_as(B, &i2, &x);
    assert_eq!(
        (ret, r.kind, r.input_consumed, r.event_flags & 4, resp.len()),
        (0, 1, 1, 4, 92)
    );

    // (2) A host control cap below the response: refused before
    // authentication, answered under a cap that holds it.
    let mut n = Net::new(1, 1);
    let (_, r1, init) = n.write(A, &n.app(A, 100));
    assert_eq!(n.sent(A, &r1, init.len()), 0);
    n.lim = limits(1472, 91, 1472);
    let (ret, r, _) = n.read(B, &init);
    assert_eq!((ret, r.input_consumed, r.event_flags & 7), (2, 0, 0));
    n.lim = limits(1472, 92, 1472);
    let (ret, r, resp) = n.read(B, &init);
    assert_eq!((ret, r.kind, resp.len()), (0, 1, 92));

    // (3) Handle identities exhausted: refused, and the handshake was not
    // consumed -- detached, the legacy tunnel answers the same datagram.
    let mut n = Net::new(1, 1);
    let (_, r1, init) = n.write(A, &n.app(A, 100));
    assert_eq!(n.sent(A, &r1, init.len()), 0);
    unsafe { seams::owner(n.b.ctx, |o| o.set_last_handle(u64::MAX)) };
    let (ret, r, _) = n.read(B, &init);
    assert_eq!((ret, r.input_consumed, r.event_flags & 1), (2, 0, 0));
    unsafe { wireguard_pmtu_destroy_v1(n.b.ctx) };
    n.b.ctx = ptr::null_mut();
    let mut d = vec![0u8; 2048];
    let rr = unsafe {
        wireguard_read(
            n.b.tunnel,
            init.as_ptr(),
            init.len() as u32,
            d.as_mut_ptr(),
            2048,
        )
    };
    assert_eq!(
        (rr.op as u32, rr.size),
        (1, 92),
        "the timestamp was never consumed"
    );

    // (4) A rekey response while A's CAP_REQ is unsent: its new session
    // would cancel that request and bar the keepalive's handle, so the
    // commit is refused; the CAP_REQ sent, the identical response commits.
    let mut n = Net::new(1, 1);
    n.handshake_by_hand();
    let (cap, cap_bytes) = n.take_len(A, 160).expect("A's CAP_REQ, held");
    n.advance(50);
    let init = initiation_of(n.a.tunnel);
    let (ret, rb, resp) = n.read(B, &init);
    assert_eq!((ret, rb.kind), (0, 1));
    assert_eq!(n.sent(B, &rb, resp.len()), 0);
    let session = n.status(A).session_generation.get();
    let last = n.last_handle(A);
    let (ret, r, _) = n.read(A, &resp);
    assert_eq!(
        (ret, r.kind, r.input_consumed, r.event_flags & 7),
        (2, 0, 0, 2),
        "authenticated, not committed"
    );
    assert_eq!(n.status(A).session_generation.get(), session);
    assert_eq!((n.last_handle(A), n.pending(A)), (last, 0));
    assert_eq!(n.sent(A, &cap, cap_bytes.len()), 0);
    let (ret, r, ka) = n.read(A, &resp);
    assert_eq!((ret, r.kind, r.input_consumed), (0, 1, 1));
    assert_eq!((ka.len(), r.event_flags & 8), (32, 8));
    assert!(n.draws_clean(A));
}

// T5-R3: every call's validated host caps are applied to the unsent
// outputs before anything in it allocates; an output over its class's cap
// is canceled, host-visibly.

#[test]
fn pmtu_ffi_host_caps_revalidate_unsent_outputs() {
    // Through write: held data WouldBlocks, a smaller transport cap cancels
    // it; the write itself waits for the record.
    let mut n = Net::new(1, 1);
    n.handshake_by_hand();
    let (held, bytes) = n.data(A, 1000);
    assert_eq!(n.simple(A, 2, &held), 0, "WouldBlock");
    n.lim = limits(600, 600, 1472);
    let (ret, r, _) = n.write(A, &n.app(A, 100));
    assert_eq!((ret, r.input_consumed, r.event_flags & 16), (2, 0, 16));
    let (ret, c, _) = n.poll(A);
    assert_eq!(
        (ret, c.kind, c.handle.get(), c.reason),
        (0, 6, held.handle.get(), 10)
    );
    assert_eq!(n.simple(A, 5, &held), -7, "Writable is stale");
    assert_eq!(n.sent(A, &held, bytes.len()), -7, "Sent is stale");
    let (ret, r, out) = n.write(A, &n.app(A, 100));
    assert_eq!((ret, r.kind, r.input_consumed), (0, 1, 1));
    assert!(out.len() <= 600);
    // A larger cap later never revives the canceled output.
    n.lim = open_limits();
    assert_eq!(n.sent(A, &held, bytes.len()), -7);
    assert_eq!(n.sent(A, &r, out.len()), 0);

    // Through read: a Ready output, a smaller cap with B's data; the data is
    // delivered and the record waits for the poll.
    let (held, bytes) = n.data(A, 1000);
    let bd = n.data_sent(B, 100);
    n.lim = limits(600, 600, 1472);
    let (ret, r, _) = n.read(A, &bd);
    assert_eq!((ret, r.kind, r.event_flags & 16), (0, 2, 16));
    let (ret, c, _) = n.poll(A);
    assert_eq!((ret, c.kind, c.handle.get()), (0, 6, held.handle.get()));
    assert_eq!(n.sent(A, &held, bytes.len()), -7);

    // Unchanged caps keep an output that fits them.
    n.lim = open_limits();
    let (held, bytes) = n.data(A, 1000);
    assert_eq!(n.simple(A, 2, &held), 0);
    let (_, r, _) = n.poll(A);
    assert_ne!(r.kind, 6, "nothing canceled");
    assert_eq!(n.simple(A, 5, &held), 0);
    assert_eq!(n.sent(A, &held, bytes.len()), 0);
    // Caps are constraints, not evidence: nothing was confirmed.
    assert!(n.status(A).value_flags & 4 == 0);
    assert!(n.draws_clean(A));
}

#[test]
fn pmtu_ffi_host_caps_cancel_every_output_class() {
    // A WG handshake initiation (control), held: control cap 147.
    let mut n = Net::new(1, 1);
    let (ret, init, _) = n.write(A, &n.app(A, 100));
    assert_eq!((ret, init.kind), (0, 1));
    n.lim = limits(1472, 147, 1472);
    let (ret, c, _) = n.poll(A);
    assert_eq!(
        (ret, c.kind, c.handle.get(), c.reason),
        (0, 6, init.handle.get(), 10)
    );

    // CAP_REQ (control) through write; an E response (control) through
    // poll.
    let mut n = Net::new(1, 1);
    n.handshake_by_hand();
    let (cap, _) = n.take_len(A, 160).expect("A's CAP_REQ, held");
    let (bcap, bcap_bytes) = n.take_len(B, 160).expect("B's CAP_REQ");
    assert_eq!(n.sent(B, &bcap, bcap_bytes.len()), 0);
    n.lim = limits(1472, 159, 1472);
    let (ret, r, _) = n.write(A, &n.app(A, 100));
    assert_eq!((ret, r.input_consumed), (2, 0));
    let (ret, c, _) = n.poll(A);
    assert_eq!(
        (ret, c.kind, c.handle.get(), c.reason),
        (0, 6, cap.handle.get(), 10)
    );
    n.lim = open_limits();
    assert_eq!(n.read(A, &bcap_bytes).0, 1);
    let (ack, _) = n.take_len(A, 136).expect("A's CAP_ACK, held");
    n.lim = limits(1472, 135, 1472);
    let (ret, c, _) = n.poll(A);
    assert_eq!((ret, c.kind, c.handle.get()), (0, 6, ack.handle.get()));
    // A local restriction is not a lost request: once the caps allow it, a
    // CAP_REQ is produced again.
    n.lim = open_limits();
    let mut again = None;
    for _ in 0..40 {
        n.advance(100);
        if let Some(x) = n.take_len(A, 160) {
            again = Some(x);
            break;
        }
    }
    assert!(again.is_some(), "the request recovered");

    // A PROBE (candidate cap), and a retained IPv4 drain's fragment
    // (transport): the drain ends as a partial drop, its storage released.
    let mut n = Net::new(1, 1);
    n.handshake_by_hand();
    let d = n.data_sent(B, 100);
    assert_eq!(n.read(A, &d).0, 0);
    let (r, cap) = n.take_len(A, 160).expect("A's CAP_REQ");
    assert_eq!(n.sent(A, &r, cap.len()), 0);
    assert_eq!(n.read(B, &cap).0, 1);
    let (r, ack) = n.take_len(B, 136).expect("B's CAP_ACK");
    assert_eq!(n.sent(B, &r, ack.len()), 0);
    assert_eq!(n.read(A, &ack).0, 1);
    let mut probe = None;
    for _ in 0..40 {
        n.advance(100);
        if let Some((p, b)) = n.take(A) {
            probe = Some((p, b));
            break;
        }
    }
    let (p, pb) = probe.expect("A's base PROBE, held");
    assert!(is_probe(&p), "{:?}", p);
    n.lim = limits(1472, 1472, pb.len() as u32 - 1);
    let (ret, c, _) = n.poll(A);
    assert_eq!((ret, c.kind, c.handle.get()), (0, 6, p.handle.get()));
    n.lim = open_limits();
    n.settle();
    let (ret, f, fb) = n.write(A, &ipv4(n.a.local, n.b.local, 3000, false));
    assert_eq!((ret, f.kind, f.input_consumed), (0, 1, 1), "first fragment");
    assert!(n.acct.pool_used() > 0);
    assert_eq!(n.simple(A, 2, &f), 0);
    n.lim = limits(fb.len() as u32 - 1, 1472, 1472);
    let (ret, c, _) = n.poll(A);
    assert_eq!(
        (ret, c.kind, c.handle.get(), c.reason),
        (0, 6, f.handle.get(), 10)
    );
    let (ret, d, _) = n.poll(A);
    assert_eq!((ret, d.reason), (0, 18), "partial drop, never replayed");
    assert!(d.kind == 4 || d.kind == 5);
    assert_eq!(n.acct.pool_used(), 0, "retained storage released once");
    assert_eq!(n.sent(A, &f, fb.len()), -7);
}

// T5-R4: an invalid update is rejected before the owner moves.

#[test]
fn pmtu_ffi_invalid_update_changes_nothing() {
    let mut n = Net::new(1, 1);
    n.handshake_by_hand();
    let (held, bytes) = n.data(A, 300);
    // A legacy call refused while attached: its notice is owed to a poll.
    unsafe {
        let mut d = vec![0u8; 2048];
        let r = wireguard_write(n.a.tunnel, bytes.as_ptr(), 20, d.as_mut_ptr(), 2048);
        assert_eq!((r.op as u32, r.size), (2, 20));
    }
    let before = n.fingerprint(A);
    let mtu = n.a.tunn(|t| t.content_padding_mtu());
    let ka = n.a.tunn(|t| t.persistent_keepalive_range());
    let tx = n.a.tunn(|t| t.stats().1);
    let profile = n.a.path.profile_generation.get();
    // Later than the held output's local deadline and past evidence leases.
    for later in [n.now + 60_000, n.now + 3_600_000] {
        for (u, want) in [
            (update(0, 0, 0, 0, profile + 1), -3),      // empty mask
            (update(1, 0, 0, 0, profile + 1), -3),      // padding MTU 0
            (update(1, 70_000, 0, 0, profile + 1), -3), // padding MTU > u16
            (update(2, 0, 30, 25, profile + 1), -3),    // inverted range
            (update(1, 1200, 0, 0, profile), -3),       // stale profile
            (update(3, 1200, 25, 20, profile + 1), -3), // one field invalid
            (update(4, 0, 0, 0, profile + 1), -2),      // unknown mask bit
            (update(1, 1200, 25, 0, profile + 1), -3),  // unset field nonzero
        ] {
            let ret = unsafe { wireguard_pmtu_update_v1(n.a.ctx, &u, wgp_u64::new(later)) };
            assert_eq!(ret, want, "{:?}", (u.update_mask, later));
            assert_eq!(
                n.fingerprint(A),
                before,
                "a rejected update moved the owner"
            );
        }
    }
    // A failed nonce draw is rejected before anything moves, too.
    unsafe { seams::owner(n.a.ctx, |o| o.set_entropy(Box::new(FailingEntropy))) };
    let u = update(1, 1200, 0, 0, profile + 1);
    let later = wgp_u64::new(n.now + 60_000);
    assert_eq!(unsafe { wireguard_pmtu_update_v1(n.a.ctx, &u, later) }, -9);
    assert_eq!(n.fingerprint(A), before);
    unsafe {
        seams::owner(n.a.ctx, |o| {
            o.set_entropy(Box::new(crate::noise::pmtu_control::OsEntropy))
        })
    };
    assert_eq!(n.a.tunn(|t| t.content_padding_mtu()), mtu);
    assert_eq!(n.a.tunn(|t| t.persistent_keepalive_range()), ka);
    assert_eq!(n.a.tunn(|t| t.stats().1), tx);
    // The previously accepted time is still valid: the held output is live
    // and sendable, and the legacy notice comes out of the next poll.
    let mut st = status_rec();
    assert_eq!(
        unsafe { wireguard_pmtu_status_v1(n.a.ctx, n.t(), &mut st) },
        0
    );
    assert_eq!(st.outstanding_outputs, 1);
    let (ret, r, _) = n.poll(A);
    assert_eq!((ret, r.kind, r.reason), (0, 5, 17));
    assert_eq!(n.sent(A, &held, bytes.len()), 0);
    // A valid mixed update at a later time commits exactly its settings,
    // processing that time first.
    let (held, _) = n.data(A, 300);
    n.advance(10);
    let u = update(3, 1200, 25, 30, profile + 1);
    assert_eq!(unsafe { wireguard_pmtu_update_v1(n.a.ctx, &u, n.t()) }, 0);
    assert_eq!(n.a.tunn(|t| t.content_padding_mtu()), 1200);
    assert_eq!(n.a.tunn(|t| t.persistent_keepalive_range()), Some((25, 30)));
    let (ret, c, _) = n.poll(A);
    assert_eq!(
        (ret, c.kind, c.handle.get(), c.reason),
        (0, 6, held.handle.get(), 14)
    );
    let mut st = status_rec();
    let earlier = wgp_u64::new(n.now - 10);
    assert_eq!(
        unsafe { wireguard_pmtu_status_v1(n.a.ctx, earlier, &mut st) },
        -3,
        "a valid update did process its time"
    );
}

// T5-R2: the owner advertises every wakeup it needs, Noise's own timer
// work included. These hosts never wake on a timer of their own: only at a
// deadline a result advertised, on input, and on a completion -- no
// periodic poll, no extra tick, no retry carried by later application
// writes. Loss and time are simulated (mock clock, in-memory wire).

#[cfg(feature = "mock-instant")]
thread_local! {
    /// Initiations from A the wire still drops.
    static LOSE_A_INITIATIONS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

/// Every network output a deadline-driven run produced: (time, side, U).
#[cfg(feature = "mock-instant")]
type Trace = Vec<(u64, bool, usize)>;

#[cfg(feature = "mock-instant")]
impl Net {
    /// The next deadline a result advertises (0 is none).
    fn advertised(r: &wgp_result_v1) -> Option<u64> {
        Some(r.next_deadline_ms.get()).filter(|&d| d != 0)
    }

    /// Hand a network output to the wire: report it sent, deliver it unless
    /// lost, and let the receiver answer. A side that received input is
    /// serviced now (input wakes a host).
    fn host_send(
        &mut self,
        which: bool,
        r: &wgp_result_v1,
        bytes: Vec<u8>,
        wake: &mut [Option<u64>; 2],
        trace: &mut Trace,
    ) {
        trace.push((self.now, which, bytes.len()));
        assert_eq!(self.sent(which, r, bytes.len()), 0, "Sent accepted");
        if bytes.len() as u32 > self.bottleneck || (self.drop)(which, r, &bytes) {
            self.lost += 1;
            return;
        }
        let (ret, rr, out) = self.read(!which, &bytes);
        let peer = usize::from(!which);
        wake[peer] = Some(wake[peer].map_or(self.now, |w| w.min(self.now)));
        match (ret, rr.kind) {
            (0, 1) => self.host_send(!which, &rr, out, wake, trace),
            (0, 2) | (0, 3) => self.side(!which).delivered.push(out),
            (0, 4) => self.side(!which).feedback.push(out),
            _ => {}
        }
    }

    /// Poll `which` until it has nothing more now; return the deadline its
    /// last result advertised.
    fn service(
        &mut self,
        which: bool,
        wake: &mut [Option<u64>; 2],
        trace: &mut Trace,
    ) -> Option<u64> {
        for _ in 0..64 {
            let (ret, r, bytes) = self.poll(which);
            match (ret, r.kind) {
                (0, 1) => self.host_send(which, &r, bytes, wake, trace),
                (0, _) => self.act(which, ret, &r, bytes),
                _ => {
                    let d = Net::advertised(&r);
                    assert!(
                        d.map_or(true, |d| d > self.now || r.event_flags & 16 != 0),
                        "a deadline at {:?} advertised by a poll at {} that had nothing to do",
                        d,
                        self.now
                    );
                    return d;
                }
            }
        }
        panic!("poll never ran out of work at {}", self.now);
    }

    /// Run a deadline-driven host on both sides until `end`, or until
    /// neither side advertises a deadline. Time advances only to an
    /// advertised deadline.
    fn drive_deadlines(&mut self, end: u64, wake: &mut [Option<u64>; 2]) -> Trace {
        let mut trace = Trace::new();
        let mut wakes = 0;
        while let Some(next) = wake.iter().flatten().min().copied() {
            if next > end {
                break;
            }
            wakes += 1;
            assert!(wakes < 10_000, "the host was woken without end");
            if next > self.now {
                self.advance(next - self.now);
            }
            for which in [B, A] {
                let i = usize::from(which);
                if wake[i].is_some_and(|w| w <= self.now) {
                    wake[i] = None;
                    let d = self.service(which, wake, &mut trace);
                    wake[i] = match (wake[i], d) {
                        (Some(a), Some(b)) => Some(a.min(b)),
                        (a, b) => a.or(b),
                    };
                }
            }
        }
        trace
    }

    /// A's first application write starts the handshake; the host keeps the
    /// packet and sends the initiation that came with it.
    fn start_handshake(&mut self, wake: &mut [Option<u64>; 2], trace: &mut Trace) {
        let (ret, r, init) = self.write(A, &self.app(A, 100));
        assert_eq!((ret, r.kind, r.input_consumed), (0, 1, 0));
        self.host_send(A, &r, init, wake, trace);
        // The completion wakes the host: A is serviced now.
        wake[usize::from(A)] = Some(self.now);
    }
}

#[cfg(feature = "mock-instant")]
fn lose_a_initiations(n: u32) -> fn(bool, &wgp_result_v1, &[u8]) -> bool {
    LOSE_A_INITIATIONS.with(|l| l.set(n));
    |which, _, bytes| {
        which == A
            && bytes.len() == 148
            && LOSE_A_INITIATIONS.with(|l| {
                let left = l.get();
                l.set(left.saturating_sub(1));
                left > 0
            })
    }
}

#[cfg(feature = "mock-instant")]
#[test]
fn pmtu_ffi_deadline_driven_host_completes_a_lost_handshake() {
    let mut n = Net::new(1, 1);
    n.drop = lose_a_initiations(1);
    let mut wake = [None, None];
    let mut trace = Trace::new();
    n.start_handshake(&mut wake, &mut trace);
    assert_eq!(n.lost, 1, "the first initiation is lost");
    // The poll after the completion advertises WireGuard's retransmission.
    let first = n
        .service(A, &mut wake, &mut trace)
        .expect("a retry deadline");
    assert!(
        (6_000..=6_400).contains(&first),
        "REKEY_TIMEOUT plus jitter from 1000: {}",
        first
    );
    wake[usize::from(A)] = Some(first);
    trace.extend(n.drive_deadlines(first + 2_000, &mut wake));
    let retry = trace
        .iter()
        .find(|&&(t, w, u)| w == A && u == 148 && t > 1_000)
        .expect("the retransmission");
    assert_eq!(retry.0, first, "sent at the advertised deadline, not later");
    assert!(
        trace.iter().any(|&(_, w, u)| w == B && u == 92),
        "B answered"
    );
    assert!(n.status(A).session_generation.get() != 0, "A has a session");
    // The kept application packet goes now.
    let (ret, r, _) = n.write(A, &n.app(A, 100));
    assert_eq!((ret, r.kind, r.input_consumed), (0, 1, 1));
}

#[cfg(feature = "mock-instant")]
#[test]
fn pmtu_ffi_deadline_driven_host_keepalive_and_rekey() {
    let mut n = Net::new(1, 1);
    let mut wake = [None, None];
    let mut trace = Trace::new();
    n.start_handshake(&mut wake, &mut trace);
    trace.extend(n.drive_deadlines(n.now + 1_000, &mut wake));
    // One application packet each way; then the hosts only follow deadlines.
    let (ret, r, d) = n.write(A, &n.app(A, 100));
    assert_eq!((ret, r.kind), (0, 1));
    n.host_send(A, &r, d, &mut wake, &mut trace);
    wake[usize::from(A)] = Some(n.now);
    let start = n.now;
    // Persistent keepalive of 25 s on B, through the owning update.
    let u = update(2, 0, 25, 25, 201);
    assert_eq!(unsafe { wireguard_pmtu_update_v1(n.b.ctx, &u, n.t()) }, 0);
    n.b.path.profile_generation = wgp_u64::new(201);
    wake[usize::from(B)] = Some(n.now);
    let end = start + 200_000;
    trace.extend(n.drive_deadlines(end, &mut wake));
    let after = |w: bool, u: usize| -> Vec<u64> {
        trace
            .iter()
            .filter(|&&(t, s, l)| t > start && s == w && l == u)
            .map(|&(t, _, _)| t - start)
            .collect()
    };
    // B's persistent keepalives: one interval after the last authenticated
    // packet either way (A's rekey handshake restarts it).
    let ka = after(B, 32);
    assert!(ka.len() >= 6, "B's persistent keepalives: {:?}", ka);
    for &t in &ka[1..] {
        let last = trace
            .iter()
            .map(|&(at, _, _)| at - start.min(at))
            .filter(|&at| at < t)
            .max()
            .unwrap_or(0);
        assert!(t - last <= 25_001, "a keepalive late at {}: {:?}", t, ka);
    }
    // A, the initiator that sent data, rekeys after REKEY_AFTER_TIME.
    let init = after(A, 148);
    assert!(
        init.iter().any(|&t| (119_000..=121_000).contains(&t)),
        "A's rekey at 120 s: {:?}",
        init
    );
    // Every wakeup was advertised; the trace is all the network output.
    assert!(n.lost == 0);
}

#[cfg(feature = "mock-instant")]
#[test]
fn pmtu_ffi_deadline_driven_host_outage_is_bounded() {
    // Every initiation from A is lost: WireGuard retransmits on its own
    // schedule, gives up, and the host is then left idle -- no spin.
    let mut n = Net::new(1, 1);
    n.drop = lose_a_initiations(u32::MAX);
    let mut wake = [None, None];
    let mut trace = Trace::new();
    n.start_handshake(&mut wake, &mut trace);
    let end = n.now + 600_000;
    trace.extend(n.drive_deadlines(end, &mut wake));
    let inits: Vec<u64> = trace
        .iter()
        .filter(|&&(_, w, u)| w == A && u == 148)
        .map(|&(t, _, _)| t)
        .collect();
    assert!(inits.len() >= 10, "retransmissions: {:?}", inits);
    assert!(inits.len() <= 19, "a bounded cycle: {:?}", inits);
    for pair in inits.windows(2) {
        let gap = pair[1] - pair[0];
        assert!((5_000..=5_400).contains(&gap), "{:?}", inits);
    }
    assert!(
        *inits.last().unwrap() < 1_000 + 100_000,
        "retries stop: {:?}",
        inits
    );
    assert_eq!(n.lost, inits.len());
}

#[cfg(feature = "mock-instant")]
#[test]
fn pmtu_ffi_deadline_driven_host_paces_a_junk_burst() {
    // AWG Jc=3 junk datagrams, 100 ms apart, before each initiation: the
    // owner advertises each paced item.
    let params = wireguard_awg_params {
        size: AWG_PARAMS_SIZE_VER2 as u32,
        junk_packet_count: 3,
        junk_packet_size_min: 40,
        junk_packet_size_max: 60,
        junk_packet_delay_ms: 100,
        ..Default::default()
    };
    let mut n = Net::with_awg(1, 1, 1472, Some(params));
    // Indexed by side: [B, A]. The Activate below wakes A.
    let mut wake = [None, Some(n.now)];
    // Activate starts the bounded handshake cycle with no application write.
    let mut e = event(6, 0, &n.a.path);
    e.path_generation = n.a.path.path_generation;
    e.profile_generation = n.a.path.profile_generation;
    assert_eq!(n.event_on(A, &e), 0);
    let start = n.now;
    let trace = n.drive_deadlines(start + 5_000, &mut wake);
    let a: Vec<(u64, usize)> = trace
        .iter()
        .filter(|&&(_, w, _)| w == A)
        .map(|&(t, _, u)| (t - start, u))
        .collect();
    let junk: Vec<u64> = a
        .iter()
        .filter(|&&(_, u)| (40..=60).contains(&u))
        .map(|&(t, _)| t)
        .collect();
    assert_eq!(junk.len(), 3, "{:?}", a);
    for pair in junk.windows(2) {
        assert!((100..=101).contains(&(pair[1] - pair[0])), "{:?}", a);
    }
    let init = a.iter().find(|&&(_, u)| u == 148).expect("the initiation");
    assert!(init.0 >= junk[2], "{:?}", a);
    assert!(trace.iter().any(|&(_, w, u)| !w && u == 92), "B answered");
}

#[cfg(feature = "mock-instant")]
#[test]
fn pmtu_ffi_unproducible_noise_demand_backs_off() {
    // The retransmission is due, but the host's control cap is below the
    // initiation: the poll cannot produce it, so the next deadline is one
    // service interval away -- never the past, never "now" again.
    let mut n = Net::new(1, 1);
    n.drop = lose_a_initiations(1);
    let mut wake = [None, None];
    let mut trace = Trace::new();
    n.start_handshake(&mut wake, &mut trace);
    let due = n
        .service(A, &mut wake, &mut trace)
        .expect("the retry deadline");
    n.advance(due - n.now);
    n.lim = limits(1472, 147, 1472);
    let (ret, r, _) = n.poll(A);
    assert_eq!(ret, 1, "nothing can be produced under the cap");
    let next = Net::advertised(&r).expect("a deadline");
    assert_eq!(next, n.now + 250, "the demand waits one service interval");
    assert_eq!(n.status(A).next_deadline_ms.get(), next, "status agrees");
    // A status or poll before then does not move it.
    n.advance(100);
    let (ret, r, _) = n.poll(A);
    assert_eq!((ret, Net::advertised(&r)), (1, Some(next)));
    // With the cap restored the host follows that deadline and the
    // retransmission goes.
    n.lim = open_limits();
    n.advance(next - n.now);
    let (ret, r, b) = n.poll(A);
    assert_eq!((ret, r.kind, b.len()), (0, 1, 148));
}

// Independent F4, more producers: a numeric local bound invalidates a held
// PROBE (candidate class) and a held IPv4 fragment (transport class) larger
// than the new ceiling, at the refusal itself. Outputs whose sizes are
// mandatory (WG handshake messages, CAP_REQ, E responses, cookie replies)
// cannot exceed any bound the path accepts.

impl Net {
    fn refuse_numeric(&mut self, which: bool, r: &wgp_result_v1, limit: u32) -> i32 {
        let mut e = event(3, r.handle.get(), &self.side(which).path);
        e.path_generation = r.path_generation;
        e.profile_generation = r.profile_generation;
        e.code = 2;
        e.numeric_limit_u = limit;
        self.event_on(which, &e)
    }
}

#[test]
fn pmtu_ffi_numeric_bound_cancels_held_probe_and_fragment() {
    // A held base PROBE and held data; the data refused with a numeric
    // bound of 600: the PROBE's handle is invalid at once.
    let mut net = Net::new(1, 1);
    net.handshake_by_hand();
    let d = net.data_sent(B, 100);
    assert_eq!(net.read(A, &d).0, 0);
    let (r, cap) = net.take_len(A, 160).expect("A's CAP_REQ");
    assert_eq!(net.sent(A, &r, cap.len()), 0);
    assert_eq!(net.read(B, &cap).0, 1);
    let (r, ack) = net.take_len(B, 136).expect("B's CAP_ACK");
    assert_eq!(net.sent(B, &r, ack.len()), 0);
    assert_eq!(net.read(A, &ack).0, 1);
    let mut probe = None;
    for _ in 0..40 {
        net.advance(100);
        if let Some(x) = net.take(A) {
            probe = Some(x);
            break;
        }
    }
    let (p, pb) = probe.expect("A's base PROBE, held");
    assert!(is_probe(&p) && pb.len() > 600, "{:?}", p);
    let (held, _) = net.data(A, 100);
    assert_eq!(net.refuse_numeric(A, &held, 600), 0);
    assert_eq!(
        net.sent_at(A, &p, p.output_len, net.now),
        -7,
        "stale at once"
    );
    let (ret, c, _) = net.poll(A);
    assert_eq!((ret, c.kind, c.handle.get()), (0, 6, p.handle.get()));
    assert!(!net.confirmed(A), "a local bound is not evidence");

    // A held CAP_ACK and a held first fragment; the CAP_ACK refused with a
    // numeric bound below the fragment: the drain ends as a partial drop.
    let mut net = Net::new(1, 1);
    net.handshake_by_hand();
    let (bcap, bcap_bytes) = net.take_len(B, 160).expect("B's CAP_REQ");
    assert_eq!(net.sent(B, &bcap, bcap_bytes.len()), 0);
    assert_eq!(net.read(A, &bcap_bytes).0, 1);
    let (ack, _) = net.take_len(A, 136).expect("A's CAP_ACK, held");
    net.settle();
    let (ret, f, fb) = net.write(A, &ipv4(net.a.local, net.b.local, 3000, false));
    assert_eq!((ret, f.kind, f.input_consumed), (0, 1, 1), "first fragment");
    assert!(fb.len() > 600 && net.acct.pool_used() > 0);
    assert_eq!(net.refuse_numeric(A, &ack, 600), 0);
    assert_eq!(
        net.sent_at(A, &f, f.output_len, net.now),
        -7,
        "stale at once"
    );
    let (ret, c, _) = net.poll(A);
    assert_eq!(
        (ret, c.kind, c.handle.get(), c.reason),
        (0, 6, f.handle.get(), 10)
    );
    let (ret, d, _) = net.poll(A);
    assert_eq!((ret, d.reason), (0, 18), "partial drop, never replayed");
    assert_eq!(net.acct.pool_used(), 0, "released once");
}

// ------------------------------------------------------------------ independent review F1-F4

/// The independent review's eight diagnostics (v6, SHA-256 c6d3791c...),
/// committed as regressions with their triggers and assertions unchanged:
/// public C operations for the traffic, explicit test keys and the mock
/// clock; only entropy and coherence use crate test seams. The unchanged
/// external module is also run against each candidate in its own export.
#[cfg(feature = "mock-instant")]
mod independent_v6 {
    use crate::ffi::pmtu::*;
    use crate::ffi::*;
    use std::mem::size_of;
    use std::time::Duration;

    fn h<T>() -> wgp_hdr {
        wgp_hdr {
            struct_size: size_of::<T>() as u32,
            abi_version: 1,
            flags: 0,
            reserved: 0,
        }
    }
    fn lim(c: u32) -> wgp_limits_v1 {
        wgp_limits_v1 {
            hdr: h::<wgp_limits_v1>(),
            transport_u: 1472,
            control_u: c,
            candidate_u: 1472,
            reserved: 0,
        }
    }
    fn rec() -> wgp_result_v1 {
        wgp_result_v1 {
            hdr: h::<wgp_result_v1>(),
            ..Default::default()
        }
    }
    fn facts(token: u64) -> wgp_path_v1 {
        wgp_path_v1 {
            hdr: h::<wgp_path_v1>(),
            path_generation: wgp_u64::new(token),
            profile_generation: wgp_u64::new(1),
            hard_u: 1472,
            ip_header_bytes: 20,
            qualification_bits: 31,
            family: 4,
            reserved: [0; 2],
        }
    }
    struct Peer {
        t: *mut Mutex<Tunn>,
        c: *mut wireguard_pmtu_v1,
    }
    impl Drop for Peer {
        fn drop(&mut self) {
            unsafe {
                wireguard_pmtu_destroy_v1(self.c);
                tunnel_free(self.t);
            }
        }
    }
    fn peer(me: u8, other: u8, attach: bool) -> Peer {
        peer_padding(me, other, attach, 0)
    }
    fn peer_padding(me: u8, other: u8, attach: bool, padding: u32) -> Peer {
        let secret = StaticSecret::from([me; 32]);
        let public = PublicKey::from(&StaticSecret::from([other; 32]));
        let sk = CString::new(BASE64.encode(secret.to_bytes())).unwrap();
        let pk = CString::new(BASE64.encode(public.as_bytes())).unwrap();
        let params = wireguard_awg_params {
            size: AWG_PARAMS_SIZE_VER2 as u32,
            content_padding_addition: wireguard_awg_range {
                lo: padding,
                hi: padding,
            },
            content_padding_mtu: if padding > 0 { 1420 } else { 0 },
            ..Default::default()
        };
        let t = unsafe {
            new_tunnel_with_awg_params(
                sk.as_ptr(),
                pk.as_ptr(),
                ptr::null(),
                0,
                me as u32,
                &params,
                ptr::null(),
            )
        };
        assert!(!t.is_null());
        let mut c = ptr::null_mut();
        if attach {
            let cfg = wgp_config_v1 {
                hdr: h::<wgp_config_v1>(),
                policy: 1,
                family: 4,
                host_features: 7,
                profile_id: 1,
                ..Default::default()
            };
            assert_eq!(
                unsafe { wireguard_pmtu_create_v1(t, &cfg, &facts(1), wgp_u64::new(1000), &mut c) },
                0
            );
        }
        Peer { t, c }
    }
    fn setup() {
        mock_instant::thread_local::MockClock::set_time(Duration::from_secs(1));
        TEST_ACCOUNTING.with(|a| {
            *a.borrow_mut() = Some(std::sync::Arc::new(
                crate::pmtu::shared::Accounting::with_manual_clock(1000),
            ))
        });
    }
    fn activate(p: &Peer) {
        let e = wgp_event_v1 {
            hdr: h::<wgp_event_v1>(),
            kind: 6,
            path_generation: wgp_u64::new(1),
            profile_generation: wgp_u64::new(1),
            ..Default::default()
        };
        assert_eq!(
            unsafe { wireguard_pmtu_event_v1(p.c, &e, wgp_u64::new(1000)) },
            0
        );
    }
    fn poll(p: &Peer, now: u64, cap: u32, storage: usize) -> (i32, wgp_result_v1, Vec<u8>) {
        let mut b = vec![0u8; storage];
        let mut r = rec();
        let rc = unsafe {
            wireguard_pmtu_poll_v1(
                p.c,
                &lim(cap),
                wgp_u64::new(now),
                if storage == 0 {
                    ptr::null_mut()
                } else {
                    b.as_mut_ptr()
                },
                storage as u32,
                &mut r,
            )
        };
        b.truncate(r.output_len as usize);
        (rc, r, b)
    }
    fn read(p: &Peer, b: &[u8], token: u64) -> (i32, wgp_result_v1, Vec<u8>) {
        let mut x = wgp_rx_v1 {
            hdr: h::<wgp_rx_v1>(),
            candidate_path: facts(token),
            source_family: 4,
            source_port: 51820,
            original_u: b.len() as u32,
            ..Default::default()
        };
        x.source_address[..4].copy_from_slice(&[192, 0, 2, 99]);
        let mut d = vec![0; 4096];
        let mut r = rec();
        let rc = unsafe {
            wireguard_pmtu_read_v1(
                p.c,
                b.as_ptr(),
                b.len() as u32,
                &x,
                &lim(1472),
                wgp_u64::new(1000),
                d.as_mut_ptr(),
                d.len() as u32,
                &mut r,
            )
        };
        d.truncate(r.output_len as usize);
        (rc, r, d)
    }
    fn legacy_read(p: &Peer, b: &[u8]) -> Vec<u8> {
        let mut d = vec![0; 4096];
        let r = unsafe {
            wireguard_read(
                p.t,
                b.as_ptr(),
                b.len() as u32,
                d.as_mut_ptr(),
                d.len() as u32,
            )
        };
        assert_eq!(r.op as u32, 1);
        d.truncate(r.size);
        d
    }
    fn init(p: &Peer) -> Vec<u8> {
        let mut d = vec![0; 4096];
        let r = unsafe { wireguard_force_handshake(p.t, d.as_mut_ptr(), d.len() as u32) };
        assert_eq!(r.op as u32, 1);
        d.truncate(r.size);
        d
    }
    fn sent(p: &Peer, r: &wgp_result_v1) -> i32 {
        let e = wgp_event_v1 {
            hdr: h::<wgp_event_v1>(),
            kind: 1,
            handle: r.handle,
            path_generation: r.path_generation,
            profile_generation: r.profile_generation,
            actual_u: r.output_len,
            accepted_at_ms: wgp_u64::new(1000),
            ..Default::default()
        };
        unsafe { wireguard_pmtu_event_v1(p.c, &e, wgp_u64::new(1000)) }
    }
    struct NoEntropy;
    impl crate::noise::pmtu_control::ControlEntropy for NoEntropy {
        fn fill(&mut self, _: &mut [u8]) -> Result<(), crate::noise::pmtu_control::EntropyFailure> {
            Err(crate::noise::pmtu_control::EntropyFailure)
        }
    }
    #[test]
    fn independent_activate_without_storage_has_future_wakeup() {
        setup();
        let a = peer(41, 79, true);
        activate(&a);
        let mut wakes = Vec::new();
        for _ in 0..4 {
            let (rc, r, _) = poll(&a, 1000, 1472, 0);
            println!(
                "storage-free rc={rc} kind={} deadline={} required={}",
                r.kind,
                r.next_deadline_ms.get(),
                r.required_len
            );
            wakes.push(r.next_deadline_ms.get());
        }
        assert!(
            wakes[1..].iter().all(|&d| d > 1000),
            "after draining status, unproducible activation repeatedly advertises now: {:?}",
            wakes
        );
    }
    #[test]
    fn independent_activate_cap_refusal_preserves_demand() {
        setup();
        let a = peer(41, 79, true);
        activate(&a);
        let (rc, r, _) = poll(&a, 1000, 147, 4096);
        println!(
            "cap-refusal rc={rc} kind={} deadline={}",
            r.kind,
            r.next_deadline_ms.get()
        );
        mock_instant::thread_local::MockClock::advance(Duration::from_millis(250));
        let (rc, r, b) = poll(&a, 1250, 1472, 4096);
        println!(
            "restored rc={rc} kind={} U={} deadline={}",
            r.kind,
            b.len(),
            r.next_deadline_ms.get()
        );
        assert_eq!(
            (rc, r.kind, b.len()),
            (0, 1, 148),
            "the refused Activate handshake must remain owed"
        );
    }
    #[test]
    fn independent_answer_entropy_failure_does_not_consume_response() {
        setup();
        let a = peer(41, 79, true);
        let b = peer(79, 41, false);
        activate(&a);
        let (rc, held, initiation) = poll(&a, 1000, 1472, 4096);
        assert_eq!((rc, held.kind, initiation.len()), (0, 1, 148));
        let response = legacy_read(&b, &initiation);
        unsafe {
            seams::owner(a.c, |o| o.set_entropy(Box::new(NoEntropy)));
        }
        let (rc, r, bytes) = read(&a, &response, 1);
        println!(
            "entropy response rc={rc} kind={} consumed={} flags={} out={} cancellations={}",
            r.kind,
            r.input_consumed,
            r.event_flags,
            bytes.len(),
            unsafe { seams::owner(a.c, |o| o.pending_cancellations()) }
        );
        assert!(
            r.kind == 1 || r.input_consumed == 0,
            "mandatory completing keepalive was consumed without an owned output"
        );
    }
    #[test]
    fn independent_adoption_entropy_failure_preserves_identical_init() {
        setup();
        let a = peer(41, 79, false);
        let b = peer(79, 41, true);
        let initiation = init(&a);
        unsafe {
            seams::owner(b.c, |o| o.set_entropy(Box::new(NoEntropy)));
        }
        let (rc, r, bytes) = read(&b, &initiation, 2);
        println!(
            "entropy adoption rc={rc} kind={} consumed={} flags={} out={}",
            r.kind,
            r.input_consumed,
            r.event_flags,
            bytes.len()
        );
        unsafe { wireguard_pmtu_destroy_v1(b.c) };
        let mut b = b;
        b.c = ptr::null_mut();
        let mut d = vec![0; 4096];
        let retry = unsafe {
            wireguard_read(
                b.t,
                initiation.as_ptr(),
                initiation.len() as u32,
                d.as_mut_ptr(),
                4096,
            )
        };
        let op = retry.op as u32;
        println!("identical after detach op={} size={}", op, retry.size);
        assert_eq!(
            (op, retry.size),
            (1, 92),
            "an unowned response must not consume the handshake timestamp"
        );
    }
    #[test]
    fn independent_answer_hold_control_retries_identical_datagram() {
        setup();
        let a = peer(41, 79, false);
        let b = peer(79, 41, true);
        activate(&b);
        let (rc, held, _) = poll(&b, 1000, 1472, 4096);
        assert_eq!((rc, held.kind), (0, 1));
        let i = init(&a);
        let (rc, r, _) = read(&b, &i, 2);
        assert_eq!((rc, r.input_consumed, r.event_flags & 7), (2, 0, 6));
        let (rc, c, _) = poll(&b, 1000, 1472, 4096);
        assert_eq!((rc, c.kind, c.handle.get()), (0, 6, held.handle.get()));
        let (rc, r, b) = read(&b, &i, 2);
        assert_eq!((rc, r.kind, b.len()), (0, 1, 92));
    }
    #[test]
    fn independent_lost_initiation_deadline_control() {
        setup();
        let a = peer(41, 79, true);
        activate(&a);
        let (rc, r, b) = poll(&a, 1000, 1472, 4096);
        assert_eq!((rc, r.kind, b.len()), (0, 1, 148));
        assert_eq!(sent(&a, &r), 0);
        let mut s = wgp_status_v1 {
            hdr: h::<wgp_status_v1>(),
            ..Default::default()
        };
        assert_eq!(
            unsafe { wireguard_pmtu_status_v1(a.c, wgp_u64::new(1000), &mut s) },
            0
        );
        let due = s.next_deadline_ms.get();
        assert!((6000..=6500).contains(&due), "{}", due);
        mock_instant::thread_local::MockClock::advance(Duration::from_millis(due - 1000));
        let (rc, r, b) = poll(&a, due, 1472, 4096);
        println!(
            "deadline control due={due} rc={rc} kind={} U={}",
            r.kind,
            b.len()
        );
        assert_eq!((rc, r.kind, b.len()), (0, 1, 148));
    }
    #[test]
    fn independent_numeric_lower_bound_cancels_completing_keepalive() {
        setup();
        let mut a = peer_padding(41, 79, false, 1000);
        let b = peer(79, 41, false);
        // Establish a session through the public legacy doors, then initiate a rekey
        // before attachment. Keep the old usable session for an independent data send.
        let i = init(&a);
        let response = legacy_read(&b, &i);
        let ka = legacy_read(&a, &response);
        let mut scratch = vec![0; 4096];
        let done = unsafe {
            wireguard_read(
                b.t,
                ka.as_ptr(),
                ka.len() as u32,
                scratch.as_mut_ptr(),
                4096,
            )
        };
        assert_eq!(done.op as u32, 0);
        mock_instant::thread_local::MockClock::advance(Duration::from_millis(50));
        let rekey = init(&a);
        let cfg = wgp_config_v1 {
            hdr: h::<wgp_config_v1>(),
            policy: 1,
            family: 4,
            host_features: 7,
            profile_id: 1,
            ..Default::default()
        };
        assert_eq!(
            unsafe { wireguard_pmtu_create_v1(a.t, &cfg, &facts(1), wgp_u64::new(1000), &mut a.c) },
            0
        );
        let mut pkt = vec![0u8; 1000];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&1000u16.to_be_bytes());
        pkt[6] = 0x40;
        pkt[8] = 64;
        pkt[9] = 17;
        pkt[12..16].copy_from_slice(&[10, 0, 0, 1]);
        pkt[16..20].copy_from_slice(&[10, 0, 0, 2]);
        let sum: u32 = pkt[..20]
            .chunks(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]) as u32)
            .sum();
        let sum = (sum & 65535) + (sum >> 16);
        pkt[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
        let inner = wgp_inner_v1 {
            hdr: h::<wgp_inner_v1>(),
            ..Default::default()
        };
        let mut held = rec();
        let rc = unsafe {
            wireguard_pmtu_write_v1(
                a.c,
                pkt.as_ptr(),
                1000,
                &inner,
                &lim(1472),
                wgp_u64::new(1000),
                scratch.as_mut_ptr(),
                4096,
                &mut held,
            )
        };
        assert_eq!((rc, held.kind, held.input_consumed), (0, 1, 1));
        assert!(held.output_len > 600);
        let response = legacy_read(&b, &rekey);
        let (rc, answer, bytes) = read(&a, &response, 1);
        println!(
            "independent data U={} padded answer rc={rc} kind={} U={}",
            held.output_len,
            answer.kind,
            bytes.len()
        );
        assert_eq!((rc, answer.kind), (0, 1));
        assert!(bytes.len() > 600);
        // The held data has never been sent: a numeric local refusal is truthful.
        let e = wgp_event_v1 {
            hdr: h::<wgp_event_v1>(),
            kind: 3,
            handle: held.handle,
            path_generation: held.path_generation,
            profile_generation: held.profile_generation,
            code: 2,
            numeric_limit_u: 600,
            ..Default::default()
        };
        assert_eq!(
            unsafe { wireguard_pmtu_event_v1(a.c, &e, wgp_u64::new(1000)) },
            0
        );
        let mut st = wgp_status_v1 {
            hdr: h::<wgp_status_v1>(),
            ..Default::default()
        };
        assert_eq!(
            unsafe { wireguard_pmtu_status_v1(a.c, wgp_u64::new(1000), &mut st) },
            0
        );
        println!(
            "lowered operational cap={} outstanding={}",
            st.operational_u, st.outstanding_outputs
        );
        assert!(st.operational_u <= 600);
        let (rc, r, _) = poll(&a, 1000, 1472, 4096);
        println!(
            "after hard lower rc={rc} kind={} canceled={} held={}",
            r.kind,
            r.handle.get(),
            answer.handle.get()
        );
        let accepted = sent(&a, &answer);
        println!("stale completing keepalive Sent rc={accepted}");
        assert_ne!(
            accepted, 0,
            "retained completing keepalive exceeding latest path hard cap was accepted"
        );
    }

    struct OneThenNoEntropy {
        calls: usize,
    }
    impl crate::noise::pmtu_control::ControlEntropy for OneThenNoEntropy {
        fn fill(&mut self, b: &mut [u8]) -> Result<(), crate::noise::pmtu_control::EntropyFailure> {
            self.calls += 1;
            if self.calls == 1 {
                b.fill(0x55);
                Ok(())
            } else {
                Err(crate::noise::pmtu_control::EntropyFailure)
            }
        }
    }
    #[test]
    fn independent_valid_update_stops_if_its_entry_expires_session() {
        setup();
        let a = peer(41, 79, true);
        let b = peer(79, 41, false);
        activate(&a);
        let (_, init_r, i) = poll(&a, 1000, 1472, 4096);
        assert_eq!(sent(&a, &init_r), 0);
        let response = legacy_read(&b, &i);
        let (rc, ka_r, ka) = read(&a, &response, 1);
        assert_eq!((rc, ka_r.kind), (0, 1));
        assert_eq!(sent(&a, &ka_r), 0);
        let mut d = vec![0; 4096];
        let done =
            unsafe { wireguard_read(b.t, ka.as_ptr(), ka.len() as u32, d.as_mut_ptr(), 4096) };
        assert_eq!(done.op as u32, 0);
        unsafe {
            seams::owner(a.c, |o| {
                o.set_entropy(Box::new(OneThenNoEntropy { calls: 0 }))
            })
        };
        mock_instant::thread_local::MockClock::advance(Duration::from_secs(200));
        let u = wgp_update_v1 {
            hdr: h::<wgp_update_v1>(),
            update_mask: 2,
            keepalive_low: 5,
            keepalive_high: 5,
            new_profile_generation: wgp_u64::new(2),
            ..Default::default()
        };
        let rc = unsafe { wireguard_pmtu_update_v1(a.c, &u, wgp_u64::new(201000)) };
        let mut st = wgp_status_v1 {
            hdr: h::<wgp_status_v1>(),
            ..Default::default()
        };
        assert_eq!(
            unsafe { wireguard_pmtu_status_v1(a.c, wgp_u64::new(201000), &mut st) },
            0
        );
        let (stopped, codec) = unsafe { seams::owner(a.c, |o| (o.stopped(), o.codec_enabled())) };
        println!(
            "valid update stop rc={rc} state={} profile={} stopped={stopped} codec={codec}",
            st.state,
            st.profile_generation.get()
        );
        assert_eq!(
            (rc, st.state, st.profile_generation.get(), stopped, codec),
            (-11, 0, 1, true, false)
        );
    }

    // ---------------------------------------------------------- strengthened F1-F4

    // Helpers for the strengthened cases below, on the same public calls.

    fn at(now: u64) {
        let target = Duration::from_millis(now);
        let cur = mock_instant::thread_local::MockClock::time();
        assert!(target >= cur, "the mock clock only moves forward");
        mock_instant::thread_local::MockClock::advance(target - cur);
    }

    fn attached(me: u8, other: u8, policy: u32) -> Peer {
        let p = peer(me, other, false);
        let cfg = wgp_config_v1 {
            hdr: h::<wgp_config_v1>(),
            policy,
            family: 4,
            host_features: 7,
            profile_id: 1,
            ..Default::default()
        };
        let mut c = ptr::null_mut();
        assert_eq!(
            unsafe { wireguard_pmtu_create_v1(p.t, &cfg, &facts(1), wgp_u64::new(1000), &mut c) },
            0
        );
        let mut p = p;
        p.c = c;
        p
    }

    fn activate_at(p: &Peer, now: u64) -> i32 {
        let e = wgp_event_v1 {
            hdr: h::<wgp_event_v1>(),
            kind: 6,
            path_generation: wgp_u64::new(1),
            profile_generation: wgp_u64::new(1),
            ..Default::default()
        };
        unsafe { wireguard_pmtu_event_v1(p.c, &e, wgp_u64::new(now)) }
    }

    fn status_at(p: &Peer, now: u64) -> wgp_status_v1 {
        let mut s = wgp_status_v1 {
            hdr: h::<wgp_status_v1>(),
            ..Default::default()
        };
        assert_eq!(
            unsafe { wireguard_pmtu_status_v1(p.c, wgp_u64::new(now), &mut s) },
            0
        );
        s
    }

    fn event_at(p: &Peer, kind: u32, r: &wgp_result_v1, now: u64, code: u32, limit: u32) -> i32 {
        let e = wgp_event_v1 {
            hdr: h::<wgp_event_v1>(),
            kind,
            handle: r.handle,
            path_generation: r.path_generation,
            profile_generation: r.profile_generation,
            actual_u: if kind == 1 { r.output_len } else { 0 },
            accepted_at_ms: wgp_u64::new(if kind == 1 { now } else { 0 }),
            code,
            numeric_limit_u: limit,
        };
        unsafe { wireguard_pmtu_event_v1(p.c, &e, wgp_u64::new(now)) }
    }

    fn owner<R>(p: &Peer, f: impl FnOnce(&mut crate::pmtu::owner::Owner) -> R) -> R {
        unsafe { seams::owner(p.c, f) }
    }

    fn entropy_back(p: &Peer) {
        owner(p, |o| {
            o.set_entropy(Box::new(crate::noise::pmtu_control::OsEntropy))
        });
    }

    // F1: an answer's own fallible effects -- the adoption's and the new
    // session's epoch nonces -- are settled before Noise commits; a failed
    // draw refuses the commit (-9, consumed 0, nothing moved) and the
    // identical datagram succeeds once entropy is back.
    #[test]
    fn indfix_f1_entropy_refusal_keeps_every_answer_retryable() {
        // (a) A tentative-source initiation, the adoption's draw failing.
        setup();
        let a = peer(41, 79, false);
        let b = peer(79, 41, true);
        let initiation = init(&a);
        let last = owner(&b, |o| o.last_handle());
        owner(&b, |o| o.set_entropy(Box::new(NoEntropy)));
        let (rc, r, bytes) = read(&b, &initiation, 2);
        assert_eq!(
            (
                rc,
                r.kind,
                r.input_consumed,
                r.event_flags & (1 | 4 | 8),
                bytes.len()
            ),
            (-9, 0, 0, 0, 0),
            "refused before commit: nothing accepted, adopted or changed"
        );
        assert_eq!(r.event_flags & 2, 2, "the peer did authenticate");
        assert_eq!(
            owner(&b, |o| (
                o.last_handle(),
                o.pending_cancellations(),
                o.stopped(),
                o.codec_enabled()
            )),
            (last, 0, false, true)
        );
        assert_eq!(status_at(&b, 1000).path_generation.get(), 1, "not adopted");
        entropy_back(&b);
        let (rc, r, response) = read(&b, &initiation, 2);
        assert_eq!(
            (rc, r.kind, r.input_consumed, response.len()),
            (0, 1, 1, 92)
        );
        assert_eq!((r.event_flags & 4, r.path_generation.get()), (4, 2));
        let keepalive = legacy_read(&a, &response);
        assert_eq!(keepalive.len(), 32, "the initiator accepted that response");
        assert_eq!(owner(&b, |o| o.answers_lost()), 0);

        // (b) A response before the initiation's completion, the new
        // session's draw failing; the held initiation stays valid.
        setup();
        let a = attached(41, 79, 1);
        let b = peer(79, 41, false);
        assert_eq!(activate_at(&a, 1000), 0);
        let (rc, held, initiation) = poll(&a, 1000, 1472, 4096);
        assert_eq!((rc, held.kind, initiation.len()), (0, 1, 148));
        let response = legacy_read(&b, &initiation);
        let session = status_at(&a, 1000).session_generation.get();
        owner(&a, |o| o.set_entropy(Box::new(NoEntropy)));
        let (rc, r, bytes) = read(&a, &response, 1);
        assert_eq!(
            (
                rc,
                r.kind,
                r.input_consumed,
                r.event_flags & (1 | 4 | 8),
                bytes.len()
            ),
            (-9, 0, 0, 0, 0)
        );
        assert_eq!(
            owner(&a, |o| (o.pending_cancellations(), o.stopped())),
            (0, false)
        );
        assert_eq!(status_at(&a, 1000).session_generation.get(), session);
        entropy_back(&a);
        let (rc, r, keepalive) = read(&a, &response, 1);
        assert_eq!(
            (rc, r.kind, r.input_consumed, keepalive.len()),
            (0, 1, 1, 32)
        );
        assert_eq!(r.event_flags & 8, 8, "the session changed now");
        assert_eq!(sent(&a, &held), 0, "the late completion of the initiation");
        assert_eq!(sent(&a, &r), 0);
        let mut d = vec![0; 4096];
        let done = unsafe {
            wireguard_read(
                b.t,
                keepalive.as_ptr(),
                keepalive.len() as u32,
                d.as_mut_ptr(),
                4096,
            )
        };
        assert_eq!(done.op as u32, 0, "the responder accepted the keepalive");
        assert_eq!(owner(&a, |o| o.answers_lost()), 0);

        // (c) The first draw succeeds and a later one fails: a response from
        // a new source needs the adoption's and the session's nonces.
        setup();
        let a = attached(41, 79, 1);
        let b = peer(79, 41, false);
        assert_eq!(activate_at(&a, 1000), 0);
        let (_, held, initiation) = poll(&a, 1000, 1472, 4096);
        assert_eq!(sent(&a, &held), 0);
        let response = legacy_read(&b, &initiation);
        owner(&a, |o| {
            o.set_entropy(Box::new(OneThenNoEntropy { calls: 0 }))
        });
        let (rc, r, _) = read(&a, &response, 2);
        assert_eq!(
            (rc, r.input_consumed, r.event_flags & (1 | 4 | 8)),
            (-9, 0, 0)
        );
        assert_eq!(status_at(&a, 1000).path_generation.get(), 1, "not adopted");
        entropy_back(&a);
        let (rc, r, keepalive) = read(&a, &response, 2);
        assert_eq!(
            (rc, r.kind, r.input_consumed, keepalive.len()),
            (0, 1, 1, 32)
        );
        assert_eq!(r.event_flags & (4 | 8), 4 | 8, "adopted, and a new session");
        assert_eq!(owner(&a, |o| o.answers_lost()), 0);

        // (d) Exactly the two nonces the hook draws exist: the adoption and
        // the session change after the commit use those, drawing nothing.
        setup();
        let a = attached(41, 79, 1);
        let b = peer(79, 41, false);
        assert_eq!(activate_at(&a, 1000), 0);
        let (_, held, initiation) = poll(&a, 1000, 1472, 4096);
        assert_eq!(sent(&a, &held), 0);
        let response = legacy_read(&b, &initiation);
        owner(&a, |o| {
            o.set_entropy(Box::new(TwoThenNoEntropy { calls: 0 }))
        });
        let (rc, r, keepalive) = read(&a, &response, 2);
        assert_eq!(
            (rc, r.kind, r.input_consumed, keepalive.len()),
            (0, 1, 1, 32)
        );
        assert_eq!(r.event_flags & (4 | 8), 4 | 8);
        assert_eq!(
            owner(&a, |o| (o.stopped(), o.codec_enabled(), o.answers_lost())),
            (false, true, 0)
        );
    }

    struct TwoThenNoEntropy {
        calls: usize,
    }
    impl crate::noise::pmtu_control::ControlEntropy for TwoThenNoEntropy {
        fn fill(&mut self, b: &mut [u8]) -> Result<(), crate::noise::pmtu_control::EntropyFailure> {
            self.calls += 1;
            if self.calls <= 2 {
                b.fill(0x5a + self.calls as u8);
                Ok(())
            } else {
                Err(crate::noise::pmtu_control::EntropyFailure)
            }
        }
    }

    // F2: an Activate's handshake survives a producer refusal and is
    // produced, without another Activate or write, once the cap allows it;
    // F3: an unproducible owed Activate is retried 250 ms after the poll
    // that could not produce it, never "now" again.
    #[test]
    fn indfix_f2_f3_activate_demand_survives_refusals_on_a_bounded_retry() {
        for policy in [1, 2] {
            // Control cap below the initiation (F2).
            setup();
            let a = attached(41, 79, policy);
            assert_eq!(activate_at(&a, 1000), 0);
            let (rc, r, _) = poll(&a, 1000, 147, 4096);
            assert_eq!(
                (rc, r.kind, r.next_deadline_ms.get()),
                (0, 5, 1250),
                "policy {}",
                policy
            );
            assert_eq!(owner(&a, |o| o.activation_pending()), Some(1000));
            // An early poll or status does not postpone the owed retry.
            at(1100);
            let (rc, r, _) = poll(&a, 1100, 147, 4096);
            assert_eq!((rc, r.kind, r.next_deadline_ms.get()), (1, 0, 1250));
            assert_eq!(status_at(&a, 1100).next_deadline_ms.get(), 1250);
            // Still refused at the retry: the next one is one interval on.
            at(1250);
            let (rc, r, _) = poll(&a, 1250, 147, 4096);
            assert_eq!((rc, r.next_deadline_ms.get()), (1, 1500));
            // A repeated Activate keeps the first one's lapse time.
            assert_eq!(activate_at(&a, 1250), 0);
            assert_eq!(owner(&a, |o| o.activation_pending()), Some(1000));
            // The cap restored, the advertised retry produces the same
            // Activate's handshake; Noise owns the cycle from then on.
            at(1500);
            let (rc, r, b) = poll(&a, 1500, 1472, 4096);
            assert_eq!((rc, r.kind, b.len()), (0, 1, 148));
            assert_eq!(owner(&a, |o| o.activation_pending()), None);
            assert_eq!(event_at(&a, 1, &r, 1500, 0, 0), 0);
            let (rc, _, _) = poll(&a, 1500, 1472, 4096);
            assert_eq!(rc, 1, "no duplicate handshake");
        }

        // A write starts the cycle while the Activate is owed: Noise owns it
        // from then on -- no duplicate, and the advertised deadline is its
        // retransmission, not "now".
        setup();
        let a = attached(41, 79, 1);
        assert_eq!(activate_at(&a, 1000), 0);
        let (_, r, _) = poll(&a, 1000, 1472, 0);
        assert_eq!(r.next_deadline_ms.get(), 1250);
        let mut pkt = [0u8; 100];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&100u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 17;
        let inner = wgp_inner_v1 {
            hdr: h::<wgp_inner_v1>(),
            ..Default::default()
        };
        let mut w = rec();
        let mut out = vec![0u8; 4096];
        let rc = unsafe {
            wireguard_pmtu_write_v1(
                a.c,
                pkt.as_ptr(),
                100,
                &inner,
                &lim(1472),
                wgp_u64::new(1000),
                out.as_mut_ptr(),
                4096,
                &mut w,
            )
        };
        assert_eq!((rc, w.kind, w.output_len, w.input_consumed), (0, 1, 148, 0));
        assert_eq!(event_at(&a, 1, &w, 1000, 0, 0), 0);
        // Before any poll, the advertised deadline is already Noise's
        // retransmission: an Activate whose cycle Noise runs is not owed.
        let before = status_at(&a, 1000).next_deadline_ms.get();
        assert!((6000..=6400).contains(&before), "not now: {}", before);
        let (rc, r, _) = poll(&a, 1000, 1472, 4096);
        assert_eq!(rc, 1, "no duplicate initiation");
        assert_eq!(owner(&a, |o| o.activation_pending()), None);
        let due = r.next_deadline_ms.get();
        assert!(
            (6000..=6400).contains(&due),
            "Noise's retransmission: {}",
            due
        );

        // No storage, and too little (F3): the same 250 ms retry.
        for storage in [0usize, 100] {
            setup();
            let a = attached(41, 79, 1);
            assert_eq!(activate_at(&a, 1000), 0);
            let mut deadlines = Vec::new();
            for _ in 0..3 {
                let (_, r, _) = poll(&a, 1000, 1472, storage);
                deadlines.push(r.next_deadline_ms.get());
            }
            let (rc, r, _) = poll(&a, 1000, 1472, storage);
            assert_eq!(
                (rc, r.kind, r.required_len),
                (1, 0, 148),
                "storage {}",
                storage
            );
            assert_eq!(r.event_flags & 16, 16, "more work remains");
            deadlines.push(r.next_deadline_ms.get());
            assert_eq!(deadlines, [1250, 1250, 1250, 1250], "storage {}", storage);
            at(1250);
            let (_, r, _) = poll(&a, 1250, 1472, storage);
            assert_eq!(
                r.next_deadline_ms.get(),
                1500,
                "from the due service instant"
            );
            at(1500);
            let (rc, r, b) = poll(&a, 1500, 1472, 4096);
            assert_eq!((rc, r.kind, b.len()), (0, 1, 148));
        }
    }

    #[test]
    fn indfix_f2_activate_demand_ends_with_its_bounded_cycle() {
        // A permanent cap outage: retried every 250 ms, never produced, and
        // released when one handshake cycle's time is up -- no endless
        // wakes and no new cycle afterwards.
        setup();
        let a = attached(41, 79, 1);
        assert_eq!(activate_at(&a, 1000), 0);
        let mut now = 1000;
        let mut wakes = 0;
        loop {
            let (rc, r, b) = poll(&a, now, 147, 4096);
            assert!(!(rc == 0 && r.kind == 1), "nothing fits the cap");
            assert!(b.is_empty());
            let next = r.next_deadline_ms.get();
            if next == 0 || next > now + 250 {
                break;
            }
            assert!(next > now, "no spin");
            wakes += 1;
            assert!(wakes < 1000, "the demand never lapsed");
            now = next;
            at(now);
        }
        assert!(
            (1000 + 90_000..=1000 + 90_250).contains(&now),
            "lapsed at {}",
            now
        );
        assert_eq!(owner(&a, |o| o.activation_pending()), None);
        // Caps restored after the lapse: no stale cycle starts.
        let (rc, _, _) = poll(&a, now, 1472, 4096);
        assert_eq!(rc, 1);

        // A pending burst owns the demand: Jc=3 junk 100 ms apart. The
        // initiation does not fit the cap, but the cycle is Noise's from its
        // first junk datagram; the restored cap releases the initiation.
        setup();
        let secret = StaticSecret::from([41; 32]);
        let public = PublicKey::from(&StaticSecret::from([79; 32]));
        let sk = CString::new(BASE64.encode(secret.to_bytes())).unwrap();
        let pk = CString::new(BASE64.encode(public.as_bytes())).unwrap();
        let params = wireguard_awg_params {
            size: AWG_PARAMS_SIZE_VER2 as u32,
            junk_packet_count: 3,
            junk_packet_size_min: 40,
            junk_packet_size_max: 60,
            junk_packet_delay_ms: 100,
            ..Default::default()
        };
        let t = unsafe {
            new_tunnel_with_awg_params(
                sk.as_ptr(),
                pk.as_ptr(),
                ptr::null(),
                0,
                41,
                &params,
                ptr::null(),
            )
        };
        assert!(!t.is_null());
        let a = Peer {
            t,
            c: ptr::null_mut(),
        };
        let cfg = wgp_config_v1 {
            hdr: h::<wgp_config_v1>(),
            policy: 1,
            family: 4,
            host_features: 7,
            profile_id: 1,
            ..Default::default()
        };
        let mut a = a;
        assert_eq!(
            unsafe { wireguard_pmtu_create_v1(a.t, &cfg, &facts(1), wgp_u64::new(1000), &mut a.c) },
            0
        );
        assert_eq!(activate_at(&a, 1000), 0);
        let mut now = 1000;
        let mut sizes = Vec::new();
        for _ in 0..200 {
            let (rc, r, b) = poll(&a, now, 100, 4096);
            if rc == 0 && r.kind == 1 {
                sizes.push(b.len());
                assert_eq!(event_at(&a, 1, &r, now, 0, 0), 0);
                assert_eq!(
                    owner(&a, |o| o.activation_pending()),
                    None,
                    "Noise owns the cycle"
                );
                continue;
            }
            if rc == 0 {
                continue;
            }
            let next = r.next_deadline_ms.get();
            assert!(next > now, "no spin at {}", now);
            if sizes.len() == 3 {
                break;
            }
            now = next;
            at(now);
        }
        assert_eq!(sizes.len(), 3, "three junk datagrams: {:?}", sizes);
        assert!(sizes.iter().all(|&u| (40..=60).contains(&u)));
        // The initiation is due but over the cap: a bounded retry, then the
        // restored cap releases it -- exactly once.
        let (rc, r, _) = poll(&a, now, 100, 4096);
        assert_eq!(rc, 1);
        let retry = r.next_deadline_ms.get();
        assert!(retry > now && retry <= now + 250, "{} -> {}", now, retry);
        at(retry);
        let (rc, r, b) = poll(&a, retry, 1472, 4096);
        assert_eq!((rc, r.kind, b.len()), (0, 1, 148));
        assert_eq!(event_at(&a, 1, &r, retry, 0, 0), 0);
        let (rc, _, _) = poll(&a, retry, 1472, 4096);
        assert_eq!(rc, 1, "one initiation only");
    }

    // F4: a numeric local bound invalidates every unsent output above it,
    // whatever produced it, at once -- before any poll or status.

    /// The v6 sequence up to the refusal: A holds independent data (1200)
    /// and a padded completing keepalive (1032) while the old session lives.
    fn padded_pair() -> (Peer, Peer, wgp_result_v1, wgp_result_v1) {
        let (a, b, data, response) = padded_pair_until_response();
        let (rc, answer, bytes) = read(&a, &response, 1);
        assert_eq!((rc, answer.kind, bytes.len()), (0, 1, 1032));
        (a, b, data, answer)
    }

    /// [`padded_pair`] up to B's rekey response, unread: A holds its 1200
    /// data output; the response's completing keepalive is still to come.
    fn padded_pair_until_response() -> (Peer, Peer, wgp_result_v1, Vec<u8>) {
        padded_pair_until_response_with(0)
    }

    /// [`padded_pair_until_response`] with A configured with `fallback_u`.
    fn padded_pair_until_response_with(fallback_u: u32) -> (Peer, Peer, wgp_result_v1, Vec<u8>) {
        setup();
        let mut a = peer_padding(41, 79, false, 1000);
        let b = peer(79, 41, false);
        let i = init(&a);
        let response = legacy_read(&b, &i);
        let ka = legacy_read(&a, &response);
        let mut scratch = vec![0; 4096];
        let done = unsafe {
            wireguard_read(
                b.t,
                ka.as_ptr(),
                ka.len() as u32,
                scratch.as_mut_ptr(),
                4096,
            )
        };
        assert_eq!(done.op as u32, 0);
        mock_instant::thread_local::MockClock::advance(Duration::from_millis(50));
        let rekey = init(&a);
        let cfg = wgp_config_v1 {
            hdr: h::<wgp_config_v1>(),
            policy: 1,
            family: 4,
            fallback_u,
            host_features: 7,
            profile_id: 1,
            ..Default::default()
        };
        assert_eq!(
            unsafe { wireguard_pmtu_create_v1(a.t, &cfg, &facts(1), wgp_u64::new(1000), &mut a.c) },
            0
        );
        let mut pkt = vec![0u8; 1000];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&1000u16.to_be_bytes());
        pkt[6] = 0x40;
        pkt[8] = 64;
        pkt[9] = 17;
        pkt[12..16].copy_from_slice(&[10, 0, 0, 1]);
        pkt[16..20].copy_from_slice(&[10, 0, 0, 2]);
        let sum: u32 = pkt[..20]
            .chunks(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]) as u32)
            .sum();
        let sum = (sum & 65535) + (sum >> 16);
        pkt[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
        let inner = wgp_inner_v1 {
            hdr: h::<wgp_inner_v1>(),
            ..Default::default()
        };
        let mut data = rec();
        let rc = unsafe {
            wireguard_pmtu_write_v1(
                a.c,
                pkt.as_ptr(),
                1000,
                &inner,
                &lim(1472),
                wgp_u64::new(1000),
                scratch.as_mut_ptr(),
                4096,
                &mut data,
            )
        };
        assert_eq!((rc, data.kind, data.output_len), (0, 1, 1200));
        let response = legacy_read(&b, &rekey);
        (a, b, data, response)
    }

    /// A read on tentative candidate `cand` from an IPv6 source, under a
    /// call limit of `t` for transport and control.
    fn read_moving(p: &Peer, b: &[u8], cand: wgp_path_v1, t: u32) -> (i32, wgp_result_v1, Vec<u8>) {
        let mut x = wgp_rx_v1 {
            hdr: h::<wgp_rx_v1>(),
            candidate_path: cand,
            source_family: cand.family,
            source_port: 51820,
            original_u: b.len() as u32,
            ..Default::default()
        };
        if cand.family == 6 {
            x.source_address = [0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x99];
        } else {
            x.source_address[..4].copy_from_slice(&[198, 51, 100, 77]);
        }
        let l = wgp_limits_v1 {
            transport_u: t,
            control_u: t,
            ..lim(1472)
        };
        let mut d = vec![0; 4096];
        let mut r = rec();
        let rc = unsafe {
            wireguard_pmtu_read_v1(
                p.c,
                b.as_ptr(),
                b.len() as u32,
                &x,
                &l,
                wgp_u64::new(1000),
                d.as_mut_ptr(),
                d.len() as u32,
                &mut r,
            )
        };
        d.truncate(r.output_len as usize);
        (rc, r, d)
    }

    /// PR126 R2 follow-up: the answer of a move is budgeted on the ordinary
    /// cap the candidate has once adopted, which the controller's own policy
    /// decides -- on an unqualified IPv4 candidate (no cache bypass), Error
    /// and so the bootstrap cap U548 without a fallback, or a configured
    /// Preferred fallback U900 -- not on the U1200 configured initial size.
    /// A's current cap is U1200 (its 1200-byte data) and the old path's
    /// padded answer is U1032 (positive control). On the move: a mandatory
    /// budget one below the minimal answer is refused before the commit and
    /// the same response is then answered; the answer's bytes fit the cap the
    /// status shows after adoption; the result names the adopted path and
    /// Sent succeeds; the minimal answer fits exactly; the unqualified path
    /// runs no discovery (the R1 controls).
    #[test]
    fn pr126_r2_unqualified_move_answers_within_the_policy_cap() {
        let (_a, _b, _data, answer) = padded_pair();
        assert_eq!(answer.output_len, 1032, "the old path pads to 1032");
        let unqualified = wgp_path_v1 {
            qualification_bits: 31 & !4,
            ..facts(2)
        };
        for (label, fallback, cap, operational) in [
            ("error, bootstrap", 0u32, 548u32, 0u32),
            ("preferred fallback", 900, 900, 900),
        ] {
            let (a, _b, data, response) = padded_pair_until_response_with(fallback);
            assert_eq!(
                status_at(&a, 1000).operational_u,
                1200,
                "{}: a large cap",
                label
            );
            assert_eq!(sent(&a, &data), 0);
            // An insufficient mandatory budget: refused before the commit.
            let (rc, r, _) = read_moving(&a, &response, unqualified, 31);
            assert!(!(rc == 0 && r.kind == 1), "{}: no answer", label);
            assert_eq!(r.event_flags & 4, 0, "{}: nothing adopted", label);
            assert_eq!(status_at(&a, 1000).path_generation.get(), 1, "{}", label);
            // The same response, retried with room.
            let (rc, r, bytes) = read_moving(&a, &response, unqualified, 1472);
            assert_eq!((rc, r.kind), (0, 1), "{}: answered", label);
            assert_ne!(r.event_flags & 4, 0, "{}: adopted", label);
            let s = status_at(&a, 1000);
            assert_eq!(s.path_generation.get(), 2, "{}", label);
            assert_eq!(s.operational_u, operational, "{}: the adopted cap", label);
            assert!(
                bytes.len() <= cap as usize && bytes.len() > 32,
                "{}: {} bytes within U{} (padding shrank)",
                label,
                bytes.len(),
                cap
            );
            assert_eq!(r.path_generation.get(), 2, "{}: the adopted path", label);
            assert_eq!(sent(&a, &r), 0, "{}: Sent", label);
            let (q, negotiating, ready, queued, _, _) = owner(&a, |o| o.codec_state());
            assert_eq!(
                (q, negotiating, ready, queued),
                (false, false, false, false),
                "{}: no discovery on the unqualified path",
                label
            );
            // Exact fit: the minimal answer under a budget of exactly it.
            let (a, _b, data, response) = padded_pair_until_response_with(fallback);
            assert_eq!(sent(&a, &data), 0);
            let (rc, r, bytes) = read_moving(&a, &response, unqualified, 32);
            assert_eq!(
                (rc, r.kind, bytes.len()),
                (0, 1, 32),
                "{}: exact fit",
                label
            );
            assert_ne!(r.event_flags & 4, 0, "{}", label);
            assert_eq!(sent(&a, &r), 0, "{}", label);
        }
    }

    /// The valid IPv6 candidate of the review: 400 header bytes, hard U1092,
    /// so it starts at U872 (1280 - 400 - 8).
    fn v6_candidate(token: u64) -> wgp_path_v1 {
        wgp_path_v1 {
            family: 6,
            ip_header_bytes: 400,
            hard_u: 1092,
            ..facts(token)
        }
    }

    /// PR126 R2: a mandatory handshake answer that moves A to a valid IPv6
    /// candidate is budgeted on that candidate's starting cap (U872), not
    /// only on the current operational cap (U1200) and the hard ceilings
    /// (U1092). The old path's positive control produces a U1032 padded
    /// completing keepalive from the same response; on the move its
    /// optional padding shrinks, the bytes fit U872, the result names the
    /// adopted path and Sent succeeds on that handle. Exact fit: a call
    /// limit of exactly the minimal answer is admitted at that size. Too
    /// small by one: refused before the commit (no adoption, no session),
    /// and the same response is then answered validly.
    #[test]
    fn pr126_r2_moving_answer_fits_the_candidate_starting_cap() {
        // Positive control on the old path.
        let (_a, _b, _data, answer) = padded_pair();
        assert_eq!(answer.output_len, 1032, "the old path pads to 1032");
        // The move, under an open call limit.
        let (a, _b, data, response) = padded_pair_until_response();
        // The unsent data would hold an adopting answer (R2 is not about
        // that hold): it is sent first.
        assert_eq!(sent(&a, &data), 0);
        let (rc, r, bytes) = read_moving(&a, &response, v6_candidate(2), 1472);
        assert_eq!((rc, r.kind), (0, 1), "answered");
        assert_ne!(r.event_flags & 4, 0, "adopted");
        assert!(bytes.len() <= 872, "fits the starting cap: {}", bytes.len());
        assert_eq!(r.path_generation.get(), 2, "bound to the adopted path");
        assert_eq!(sent(&a, &r), 0, "Sent on the adopted handle");
        let min = 32;
        // Exact fit.
        let (a, _b, data, response) = padded_pair_until_response();
        // The unsent data would hold an adopting answer (R2 is not about
        // that hold): it is sent first.
        assert_eq!(sent(&a, &data), 0);
        let (rc, r, bytes) = read_moving(&a, &response, v6_candidate(2), min);
        assert_eq!((rc, r.kind, bytes.len()), (0, 1, min as usize), "exact fit");
        assert_ne!(r.event_flags & 4, 0);
        assert_eq!(sent(&a, &r), 0);
        // One byte too small: refused before the commit, then a valid retry.
        let (a, _b, data, response) = padded_pair_until_response();
        // The unsent data would hold an adopting answer (R2 is not about
        // that hold): it is sent first.
        assert_eq!(sent(&a, &data), 0);
        let path_before = status_at(&a, 1000).path_generation.get();
        let (rc, r, _) = read_moving(&a, &response, v6_candidate(2), min - 1);
        assert!(!(rc == 0 && r.kind == 1), "no answer over the budget");
        assert_eq!(r.event_flags & 4, 0, "nothing adopted");
        assert_eq!(status_at(&a, 1000).path_generation.get(), path_before);
        let (rc, r, bytes) = read_moving(&a, &response, v6_candidate(2), 1472);
        assert_eq!((rc, r.kind), (0, 1), "the same response retried");
        assert!(bytes.len() <= 872);
        assert_eq!(r.path_generation.get(), 2);
        assert_eq!(sent(&a, &r), 0);
    }

    #[test]
    fn indfix_f4_lowered_ceiling_invalidates_retained_output_at_once() {
        // Direct Sent right after the bound event, no poll or status between.
        let (a, _b, data, answer) = padded_pair();
        assert_eq!(
            event_at(&a, 3, &data, 1000, 2, 600),
            0,
            "numeric local bound"
        );
        assert_eq!(
            owner(&a, |o| o.pending_cancellations()),
            1,
            "queued by the refusal itself"
        );
        assert_eq!(sent(&a, &answer), -7, "stale before any poll");
        let (rc, c, _) = poll(&a, 1000, 1472, 4096);
        assert_eq!(
            (rc, c.kind, c.handle.get(), c.reason),
            (0, 6, answer.handle.get(), 10)
        );
        // A larger call limit later never revives it; nothing was confirmed.
        let (rc, r, _) = poll(&a, 1000, 65507, 4096);
        assert!(!(rc == 0 && r.kind == 6), "no further record");
        assert_eq!(sent(&a, &answer), -7);
        assert_eq!(
            status_at(&a, 1000).value_flags & 4,
            0,
            "no confirmation from a bound"
        );

        // The WouldBlock/Writable route.
        let (a, _b, data, answer) = padded_pair();
        assert_eq!(event_at(&a, 2, &answer, 1000, 0, 0), 0, "WouldBlock");
        assert_eq!(event_at(&a, 3, &data, 1000, 2, 600), 0);
        assert_eq!(
            event_at(&a, 5, &answer, 1000, 0, 0),
            -7,
            "Writable is stale"
        );
        assert_eq!(sent(&a, &answer), -7);

        // A bound the retained output still fits keeps it valid.
        let (a, _b, data, answer) = padded_pair();
        assert_eq!(event_at(&a, 3, &data, 1000, 2, 1100), 0);
        assert_eq!(status_at(&a, 1000).operational_u, 1100);
        assert_eq!(owner(&a, |o| o.pending_cancellations()), 0);
        assert_eq!(sent(&a, &answer), 0, "fits the new bound");
    }

    // ---------------------------------------------------------- coordinator C1/C2

    // The coordinator's two follow-up diagnostics on 9be34f1 (final fixture),
    // with their triggers and assertions unchanged.

    #[test]
    fn coordinator_indfix_fresh_activate_after_lapse_starts_a_new_demand() {
        let mut observations = Vec::new();
        for mode in ["direct", "status_first", "poll_first_control"] {
            setup();
            let a = peer(41, 79, true);
            activate(&a);
            let mut now = 1000;
            let (_, mut r, _) = poll(&a, now, 147, 4096);
            assert_eq!(r.next_deadline_ms.get(), 1250);
            // Service every advertised deadline until the old demand's lapse.
            // At equality the new explicit event can arrive before the timer poll.
            while r.next_deadline_ms.get() < 91000 {
                let next = r.next_deadline_ms.get();
                assert!(next > now && next <= now + 250);
                mock_instant::thread_local::MockClock::advance(Duration::from_millis(next - now));
                now = next;
                let (rc, next_result, bytes) = poll(&a, now, 147, 4096);
                assert!(rc >= 0 && bytes.is_empty());
                r = next_result;
            }
            assert_eq!(r.next_deadline_ms.get(), 91000);
            mock_instant::thread_local::MockClock::advance(Duration::from_millis(91000 - now));
            if mode == "status_first" {
                let mut s = wgp_status_v1 {
                    hdr: h::<wgp_status_v1>(),
                    ..Default::default()
                };
                assert_eq!(
                    unsafe { wireguard_pmtu_status_v1(a.c, wgp_u64::new(91000), &mut s) },
                    0
                );
            } else if mode == "poll_first_control" {
                let _ = poll(&a, 91000, 147, 4096);
            }
            let e = wgp_event_v1 {
                hdr: h::<wgp_event_v1>(),
                kind: 6,
                path_generation: wgp_u64::new(1),
                profile_generation: wgp_u64::new(1),
                ..Default::default()
            };
            assert_eq!(
                unsafe { wireguard_pmtu_event_v1(a.c, &e, wgp_u64::new(91000)) },
                0
            );
            let pending = unsafe { seams::owner(a.c, |o| o.activation_pending()) };
            let mut produced = false;
            for _ in 0..4 {
                let (rc, result, bytes) = poll(&a, 91000, 1472, 4096);
                println!(
                    "{mode}: pending_after_activate={pending:?} rc={rc} kind={} U={} deadline={}",
                    result.kind,
                    bytes.len(),
                    result.next_deadline_ms.get()
                );
                produced |= rc == 0 && result.kind == 1 && bytes.len() == 148;
                if produced {
                    break;
                }
            }
            observations.push((mode, pending, produced));
        }
        println!("lapse ordering observations={observations:?}");
        assert!(observations.iter().all(|(_,_,produced)|*produced),"new explicit Activate must survive old-demand expiry regardless of an unrelated preceding poll: {:?}", observations);
    }

    #[test]
    fn coordinator_indfix_read_report_debug_redacts_prepared_nonces() {
        use crate::noise::pmtu_control::ReadReport;
        let nonce = [0x5a_u8; 16]; // Fixed synthetic test-only input.
        let report = ReadReport {
            nonces: [Some(nonce), None],
            ..Default::default()
        };
        let rendered = format!("{:?}", report);
        println!("synthetic report debug={rendered}");
        assert!(
            !rendered.contains(&format!("{:?}", nonce)),
            "ReadReport Debug exposes the raw prepared epoch nonce"
        );
    }

    // ---------------------------------------------------------- strengthened C1/C2

    /// Activate at 1000 under a control cap below the initiation, then the
    /// host follows every advertised deadline (or, with `skip`, none) until
    /// `until`; returns the time it reached.
    fn refuse_until(a: &Peer, until: u64, skip: bool) -> u64 {
        assert_eq!(activate_at(a, 1000), 0);
        let mut now = 1000;
        let (_, mut r, _) = poll(a, now, 147, 4096);
        assert_eq!(r.next_deadline_ms.get(), 1250);
        if skip {
            // A host that services nothing after the first refusal.
            at(until);
            return until;
        }
        while r.next_deadline_ms.get() < until {
            let next = r.next_deadline_ms.get();
            assert!(next > now && next <= now + 250, "{} -> {}", now, next);
            at(next);
            now = next;
            let (rc, nr, b) = poll(a, now, 147, 4096);
            assert!(rc >= 0 && b.is_empty());
            r = nr;
        }
        at(until);
        until
    }

    // C1: a new explicit Activate at or after the old request's lapse gets
    // a new bounded request -- the same whether the host polled, read status
    // or did nothing at that time first -- and is produced without another
    // Activate or write.
    #[test]
    fn indfix_c1_fresh_activate_is_judged_against_settled_state() {
        // Serviced: every deadline through the lapse (91001 is reached via a
        // poll at 91000). Unserviced: nothing since 1000, so the ended
        // request is still stored when the call at equality, just after or
        // long after the lapse arrives.
        let cases = [
            (91000, false),
            (91001, false),
            (91000, true),
            (91001, true),
            (95000, true),
        ];
        for (at_time, skip) in cases {
            for mode in ["direct", "status_first", "poll_first"] {
                setup();
                let a = attached(41, 79, 1);
                let now = refuse_until(&a, at_time, skip);
                match mode {
                    "status_first" => {
                        let _ = status_at(&a, now);
                    }
                    "poll_first" => {
                        let (rc, _, b) = poll(&a, now, 147, 4096);
                        assert!(rc >= 0 && b.is_empty());
                    }
                    _ => {}
                }
                assert_eq!(activate_at(&a, now), 0);
                let case = format!("{} at {} (skip {})", mode, now, skip);
                assert_eq!(owner(&a, |o| o.activation_pending()), Some(now), "{}", case);
                // Observable at once: the new request is due now.
                assert_eq!(status_at(&a, now).next_deadline_ms.get(), now, "{}", case);
                let (rc, r, b) = poll(&a, now, 1472, 4096);
                assert_eq!((rc, r.kind, b.len()), (0, 1, 148), "{}", case);
                assert_eq!(owner(&a, |o| o.activation_pending()), None, "{}", case);
            }
        }

        // A true repeat before the lapse keeps the first request's time: the
        // demand still lapses at 91000, and nothing restarts on its own.
        setup();
        let a = attached(41, 79, 1);
        let now = refuse_until(&a, 60000, false);
        assert_eq!(activate_at(&a, now), 0);
        assert_eq!(owner(&a, |o| o.activation_pending()), Some(1000));
        let now = {
            let mut now = now;
            let (_, mut r, _) = poll(&a, now, 147, 4096);
            while r.next_deadline_ms.get() != 0 && r.next_deadline_ms.get() <= now + 250 {
                now = r.next_deadline_ms.get();
                at(now);
                r = poll(&a, now, 147, 4096).1;
            }
            now
        };
        assert_eq!(now, 91000, "the first request's lapse");
        assert_eq!(owner(&a, |o| o.activation_pending()), None);
        let (rc, _, _) = poll(&a, now, 1472, 4096);
        assert_eq!(rc, 1, "no new cycle without a new Activate");
        let after = status_at(&a, now).next_deadline_ms.get();
        assert!(
            after == 0 || after > now + 250,
            "no 250 ms cadence: {}",
            after
        );
    }

    // C2: ReadReport's Debug, compact and pretty, keeps its metadata and
    // shows each prepared nonce only as present -- never its bytes.
    #[test]
    fn indfix_c2_read_report_debug_never_prints_nonce_bytes() {
        use crate::noise::pmtu_control::{AnswerRefusal, ReadReport};
        let first = [0xa7_u8; 16]; // 167: test-only values, distinct
        let second = [0xc3_u8; 16]; // 195: from every other field
        for (nonces, shown) in [
            ([None, None], "[None, None]"),
            ([Some(first), None], "[Some(<redacted>), None]"),
            (
                [Some(first), Some(second)],
                "[Some(<redacted>), Some(<redacted>)]",
            ),
        ] {
            let report = ReadReport {
                peer_authenticated: true,
                path_adopted: true,
                answer_refused: Some(AnswerRefusal::Entropy),
                nonces,
                ..Default::default()
            };
            let compact = format!("{:?}", report);
            let pretty = format!("{:#?}", report);
            for rendered in [&compact, &pretty] {
                assert!(
                    !rendered.contains("167") && !rendered.contains("195"),
                    "{}",
                    rendered
                );
                assert!(!rendered.contains(&format!("{:?}", first)), "{}", rendered);
                assert!(rendered.contains("answer_refused") && rendered.contains("Entropy"));
                assert_eq!(
                    rendered.matches("<redacted>").count(),
                    nonces.iter().flatten().count(),
                    "{}",
                    rendered
                );
            }
            assert!(compact.contains("path_adopted: true"), "{}", compact);
            assert!(
                compact.contains(&format!("nonces: {}", shown)),
                "{}",
                compact
            );
        }
    }
}

// ------------------------------------------------------------------ Task 6 repair (T6-F2)

/// AWG parameters with the given handshake and transport junk sizes.
fn t6_awg(s1: u32, s2: u32, s4: u32) -> wireguard_awg_params {
    wireguard_awg_params {
        size: AWG_PARAMS_SIZE_VER2 as u32,
        s1_init_junk: s1,
        s2_response_junk: s2,
        s4_transport_junk: s4,
        ..Default::default()
    }
}

/// T6-F2 through the exported functions: a context whose initiation (148 +
/// S1) or response (92 + S2) is larger than its CAP_REQ (160 + S4) still
/// requests capability with exactly 160 + S4, negotiates and confirms, in
/// preferred and required mode; no CAP_REQ of any other size is emitted.
#[test]
fn t6_f2_ffi_capability_request_ignores_larger_handshake_datagrams() {
    for (s1, s2, s4) in [
        (12, 0, 0),
        (13, 0, 0),
        (15, 18, 0),
        (0, 80, 0),
        (200, 120, 64),
    ] {
        for policy in [1u32, 2] {
            let what = format!("s1={} s2={} s4={} policy={}", s1, s2, s4, policy);
            let mut net = Net::with_awg(policy, policy, 1472, Some(t6_awg(s1, s2, s4)));
            let pkt = net.app(A, 200);
            let _ = net.send_app(A, &pkt);
            assert!(
                net.run_until(60_000, 100, |n| n.confirmed(A)),
                "{}: {:?}",
                what,
                net.status(A)
            );
            let cap_u = 160 + s4;
            let caps = net
                .outputs
                .iter()
                .filter(|o| o.0 == A && o.1 == cap_u)
                .count();
            assert!(caps >= 1, "{}: no CAP_REQ of U {}", what, cap_u);
            assert_eq!(net.status(A).capability_outcome, 2, "{}", what);
        }
    }
}

/// T6-F2: separating the CAP_REQ size from the mandatory maximum does not
/// make an unfit profile eligible: a bootstrap cap below the initiation
/// (148 + S1 = 348) is refused at create, before anything is attached.
#[test]
fn t6_f2_ffi_oversized_mandatory_profile_is_still_refused() {
    let acct = Arc::new(Accounting::with_manual_clock(1_000));
    install(&acct);
    let (ka, kb) = (keys(), keys());
    let t = awg_tunnel(&ka, &kb, 1, &t6_awg(200, 120, 64));
    let mut cfg = config(1);
    cfg.bootstrap_u = 300;
    let (ret, ctx) = create(t, &cfg, &path(10, 100, 1472), 1_000);
    assert_ne!(ret, 0, "an unfit bootstrap cap is refused");
    assert!(ctx.is_null() || ctx == 8usize as *mut wireguard_pmtu_v1);
    cfg.bootstrap_u = 348;
    let (ret, ctx) = create(t, &cfg, &path(10, 100, 1472), 1_000);
    assert_eq!(ret, 0, "the exact initiation size fits");
    unsafe {
        wireguard_pmtu_destroy_v1(ctx);
        tunnel_free(t);
    }
}

/// A's next network output or deferral, past any non-network records.
fn t6_f3_poll(n: &mut Net) -> (i32, wgp_result_v1) {
    for _ in 0..8 {
        let (ret, r, _) = n.poll(A);
        if ret != 0 || r.kind == 1 {
            return (ret, r);
        }
    }
    panic!("records without end");
}

/// T6-F3 at the C ABI: one accounting authority, eleven contexts that each
/// have a CAP_REQ to send while the initiation budget is empty. The first
/// ten to ask hold the process queue's window; the eleventh waits outside
/// it and, polled first when the next token refills, does not take that
/// token from the ten waiting ahead of it -- the first of them the host
/// polls does. With the queue bypassed (the negative control, as before the
/// repair) the eleventh takes it; restored, it does not. Destroyed contexts
/// leave nothing queued.
#[test]
fn t6_f3_ffi_waiting_context_cannot_take_a_refill_ahead_of_older_ones() {
    for (run, bypass) in [false, true, false].iter().copied().enumerate() {
        let acct = Arc::new(Accounting::with_manual_clock(1_000));
        acct.set_init_bypass(bypass);
        let mut nets: Vec<Net> = (0..11)
            .map(|_| Net::shared(1, 1, 1472, None, Arc::clone(&acct)))
            .collect();
        for n in &mut nets {
            n.handshake_by_hand();
        }
        acct.admission().exhaust_initiation(acct.now());
        for (i, n) in nets.iter_mut().enumerate() {
            let (ret, r) = t6_f3_poll(n);
            assert_eq!(
                ret, 1,
                "run {} context {}: deferred, nothing to send: kind {} len {}",
                run, i, r.kind, r.output_len
            );
            let d = r.next_deadline_ms.get();
            assert!(
                d > n.now && d <= n.now + 100,
                "run {} context {}: retry within one token interval, got {}",
                run,
                i,
                d
            );
        }
        if !bypass {
            assert_eq!(acct.init_waiting(), 11, "run {}: all eleven queued", run);
        }
        for n in &mut nets {
            n.advance(100);
        }
        let (ret, r) = t6_f3_poll(&mut nets[10]);
        let late_took = ret == 0 && r.kind == 1 && r.output_len == 160;
        assert_eq!(
            late_took, bypass,
            "run {}: the eleventh context took the refill ahead of ten waiting",
            run
        );
        if !bypass {
            let (ret, r) = t6_f3_poll(&mut nets[0]);
            assert_eq!(
                (ret, r.kind, r.output_len),
                (0, 1, 160),
                "run {}: the oldest waiting context gets the token",
                run
            );
            assert_eq!(acct.init_waiting(), 10, "run {}: the granted one left", run);
        }
        drop(nets);
        assert_eq!(
            acct.init_waiting(),
            0,
            "run {}: destroyed contexts left the queue",
            run
        );
    }
}

/// The frozen Task 6 capture of the two v1 records below (cec3ec3,
/// `ffi-bindings,mock-instant`): 192 status bytes and 96 result bytes.
const V1_GOLDEN_STATUS: &str = "c0000000010000000000000000000000010000000100000001000000010000000a00000000000000000000000000000064000000000000000100000000000000b0040000c00500000000000000000000900400000000000000000000000000004841080000000000b1000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000";
const V1_GOLDEN_RESULT: &str = "60000000010000000000000000000000000000000300000000000000000000000a000000000000000000000000000000640000000000000001000000000000000000000000000000000000000000000048410800000000000000000001000000";
/// `next_deadline_ms` in each record: the only bytes that follow time.
const V1_STATUS_DEADLINE: std::ops::Range<usize> = 96..104;
const V1_RESULT_DEADLINE: std::ops::Range<usize> = 80..88;
/// The fixture's fixed host time.
const V1_HOST_NOW: u64 = 1000;
/// Noise's own wait in this fixture, on its clock from the tunnel's start:
/// with no session, its earliest service instant is the key material's
/// absolute bound, 3 x 180 s. The owner advertises the host time plus that
/// wait as Noise reports it at the sampling instant, rounded up to whole
/// milliseconds (`noise_wake_at`), so the capture holds 1000 + 540000.
const V1_NOISE_WAIT: std::time::Duration = std::time::Duration::from_millis(540_000);

/// A record's whole little-endian `next_deadline_ms` field.
fn deadline_field(bytes: &[u8], span: std::ops::Range<usize>) -> u64 {
    let mut le = [0u8; 8];
    le.copy_from_slice(&bytes[span]);
    u64::from_le_bytes(le)
}

/// The owner's rounding: a remaining wait in whole milliseconds, upward.
fn wait_ms(wait: std::time::Duration) -> u64 {
    u64::try_from(wait.as_nanos().div_ceil(1_000_000)).expect("a finite wait")
}

/// The range of deadlines a correct owner can publish when Noise's clock
/// advanced by at most `elapsed` between the tunnel's start and the sample:
/// none elapsed gives the captured value, and the most elapsed the earliest.
#[cfg_attr(feature = "mock-instant", allow(dead_code))]
fn v1_deadline_bounds(elapsed: std::time::Duration) -> std::ops::RangeInclusive<u64> {
    let earliest = V1_HOST_NOW + wait_ms(V1_NOISE_WAIT.saturating_sub(elapsed));
    earliest..=V1_HOST_NOW + wait_ms(V1_NOISE_WAIT)
}

#[cfg_attr(feature = "mock-instant", allow(dead_code))]
fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

/// A v1 record taken on the native clock: every byte outside `deadline`
/// equals the capture, and the deadline field, decoded whole and
/// little-endian, lies in [`v1_deadline_bounds`] for the observed `elapsed`.
/// Returns the decoded deadline.
#[cfg_attr(feature = "mock-instant", allow(dead_code))]
fn check_native_v1_record(
    name: &str,
    actual: &[u8],
    golden: &[u8],
    deadline: std::ops::Range<usize>,
    elapsed: std::time::Duration,
) -> Result<u64, String> {
    if actual.len() != golden.len() {
        return Err(format!(
            "{name}: {} bytes, captured {}",
            actual.len(),
            golden.len()
        ));
    }
    for (i, (a, g)) in actual.iter().zip(golden).enumerate() {
        if !deadline.contains(&i) && a != g {
            return Err(format!(
                "{name}: static byte {i} is {a:02x}, captured {g:02x}"
            ));
        }
    }
    let field = |b: &[u8]| deadline_field(b, deadline.clone());
    let bounds = v1_deadline_bounds(elapsed);
    if field(golden) != *bounds.end() {
        return Err(format!(
            "{name}: the capture holds {}, not {}",
            field(golden),
            bounds.end()
        ));
    }
    let value = field(actual);
    if !bounds.contains(&value) {
        return Err(format!(
            "{name}: deadline {value} outside {bounds:?} for {elapsed:?} of native time"
        ));
    }
    Ok(value)
}

#[test]
fn pmtu_ffi_v1_records_unchanged_by_7_0() {
    // On the native clock, Noise keeps its own time while the host clock
    // stays at 1000: the tunnel's start (inside `lone`) is no earlier than
    // `start`, and each record's deadline was sampled no later than the
    // return of the call that published it (possibly cached by an earlier
    // call, which is earlier still).
    #[cfg(not(feature = "mock-instant"))]
    let start = crate::sleepyinstant::Instant::now();
    let s = lone(1);
    let now = wgp_u64::new(V1_HOST_NOW);
    let mut status = status_rec();
    let mut result = result();
    let packet = ipv4(s.local, Ipv4Addr::new(10, 9, 0, 2), 100, true);
    let mut output = [0; 2048];
    unsafe {
        assert_eq!(wireguard_pmtu_status_v1(s.ctx, now, &mut status), 0);
        #[cfg(not(feature = "mock-instant"))]
        let status_elapsed = start.elapsed();
        assert_eq!(
            wireguard_pmtu_write_v1(
                s.ctx,
                packet.as_ptr(),
                packet.len() as u32,
                &inner(s.local),
                &limits(0, 1472, 1472),
                now,
                output.as_mut_ptr(),
                output.len() as u32,
                &mut result,
            ),
            -3
        );
        #[cfg(not(feature = "mock-instant"))]
        let result_elapsed = start.elapsed();
        let status_bytes = std::slice::from_raw_parts(ptr_u8(&status), size_of::<wgp_status_v1>());
        let result_bytes = std::slice::from_raw_parts(ptr_u8(&result), size_of::<wgp_result_v1>());
        // Under the mock clock no time passes: every byte is the capture.
        #[cfg(feature = "mock-instant")]
        {
            let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
            assert_eq!(hex(status_bytes), V1_GOLDEN_STATUS);
            assert_eq!(hex(result_bytes), V1_GOLDEN_RESULT);
            let captured = V1_HOST_NOW + wait_ms(V1_NOISE_WAIT);
            assert_eq!(deadline_field(status_bytes, V1_STATUS_DEADLINE), captured);
            assert_eq!(deadline_field(result_bytes, V1_RESULT_DEADLINE), captured);
        }
        #[cfg(not(feature = "mock-instant"))]
        {
            let (golden_status, golden_result) = (unhex(V1_GOLDEN_STATUS), unhex(V1_GOLDEN_RESULT));
            let check_status = |bytes: &[u8]| {
                check_native_v1_record(
                    "status",
                    bytes,
                    &golden_status,
                    V1_STATUS_DEADLINE,
                    status_elapsed,
                )
            };
            let check_result = |bytes: &[u8]| {
                check_native_v1_record(
                    "result",
                    bytes,
                    &golden_result,
                    V1_RESULT_DEADLINE,
                    result_elapsed,
                )
            };
            let status_deadline = check_status(status_bytes).unwrap_or_else(|e| panic!("{}", e));
            let result_deadline = check_result(result_bytes).unwrap_or_else(|e| panic!("{}", e));
            println!(
                "native v1 deadlines: status {status_deadline} in {:?} ({status_elapsed:?}), \
                 result {result_deadline} in {:?} ({result_elapsed:?})",
                v1_deadline_bounds(status_elapsed),
                v1_deadline_bounds(result_elapsed),
            );
            // The checks are not vacuous on these very records: a changed
            // static byte and a deadline just outside either bound fail.
            type Check<'a> = &'a dyn Fn(&[u8]) -> Result<u64, String>;
            let records: [(&[u8], Check, std::time::Duration, std::ops::Range<usize>); 2] = [
                (
                    status_bytes,
                    &check_status,
                    status_elapsed,
                    V1_STATUS_DEADLINE,
                ),
                (
                    result_bytes,
                    &check_result,
                    result_elapsed,
                    V1_RESULT_DEADLINE,
                ),
            ];
            for (bytes, check, elapsed, span) in records {
                let bounds = v1_deadline_bounds(elapsed);
                let mut flipped = bytes.to_vec();
                flipped[span.start - 1] ^= 1;
                assert!(check(&flipped).is_err(), "a static byte change passed");
                for outside in [*bounds.start() - 1, *bounds.end() + 1] {
                    let mut moved = bytes.to_vec();
                    moved[span.clone()].copy_from_slice(&outside.to_le_bytes());
                    assert!(check(&moved).is_err(), "deadline {} passed", outside);
                }
            }
        }
    }
}

#[test]
fn pmtu_ffi_v1_cannot_express_secondary() {
    let (ka, kb) = (keys(), keys());
    let tunnel = plain_tunnel(&ka, &kb, 7);
    let p = path(10, 100, 1472);
    for policy in [0, 1, 2] {
        for tier in [2, 3] {
            let requested = wgp_config_v1 {
                reserved: [tier, 0],
                ..config(policy)
            };
            let (ret, ctx) = create(tunnel, &requested, &p, 1000);
            assert_eq!(ret, WGP_E_UNSUPPORTED);
            assert!(ctx.is_null());
            assert!(!attached(tunnel));
        }
    }
    unsafe {
        tunnel_free(tunnel);
    }
}

#[test]
fn pmtu_ffi_sent_retirement_rejects_timely_receipt_without_kind_six() {
    for retire in [false, true] {
        let mut net = Net::new(1, 1);
        net.handshake_by_hand();
        let data = net.data_sent(B, 100);
        assert_eq!(net.read(A, &data).0, 0);
        let (cap, request) = net.take_len(A, 160).expect("CAP_REQ");
        assert_eq!(net.sent(A, &cap, request.len()), 0);
        assert_eq!(net.read(B, &request).0, 1);
        let (cap_ack, bytes) = net.take_len(B, 136).expect("CAP_ACK");
        assert_eq!(net.sent(B, &cap_ack, bytes.len()), 0);
        assert_eq!(net.read(A, &bytes).0, 1);
        let (probe, bytes) = (0..40)
            .find_map(|_| {
                net.advance(100);
                net.take(A)
            })
            .expect("live Base output");
        assert!(is_probe(&probe));
        assert_eq!(net.sent(A, &probe, bytes.len()), 0);
        assert_eq!(net.read(B, &bytes).0, 1);
        let (ack, bytes) = net.take_len(B, 136).expect("PROBE_ACK");
        assert_eq!(net.sent(B, &ack, bytes.len()), 0);
        let live_time = net.t().get();
        if retire {
            let patch = update(1, 1280, 0, 0, 101);
            assert_eq!(
                unsafe { wireguard_pmtu_update_v1(net.a.ctx, &patch, net.t()) },
                0
            );
            net.a.path.profile_generation = wgp_u64::new(101);
            assert_eq!(net.sent_at(A, &probe, probe.output_len, live_time), -7);
            assert_eq!(
                unsafe { seams::owner(net.a.ctx, |owner| owner.pending_cancellations()) },
                0
            );
        }
        assert_eq!(net.read(A, &bytes).0, 1);
        assert_eq!(net.confirmed(A), !retire);
        let (_, result, _) = net.poll(A);
        assert_ne!(result.kind, 6);
        assert!(!net
            .a
            .canceled
            .iter()
            .any(|&(handle, _)| handle == probe.handle.get()));
    }
}

/// A same-path recovery `base_u` below the profile's base, and a `floor_u`
/// above its floor, attach (`docs/DPLPMTUD_FFI.md`, Units and Replacement);
/// values outside the profile are refused with -3, attach nothing and spend
/// no attachment token. Configured IPv6 values follow a later path whose
/// header bytes shrink the profile, and the controller keeps that path.
#[test]
fn pmtu_ffi_configured_base_and_floor_attach() {
    let acct = Arc::new(Accounting::with_manual_clock(1_000));
    install(&acct);
    let (ka, kb) = (keys(), keys());
    let p = path(10, 100, 1472);
    // (base_u, floor_u, result, the controller's (initial, floor, bootstrap)).
    // A base_u below the floor is raised to it; the bootstrap cap defaults
    // to the floor in use.
    for (base_u, floor_u, expect, sizes) in [
        (1100, 600, 0, (1100, 600, 600)),
        (1100, 0, 0, (1100, 548, 548)),
        (0, 600, 0, (1200, 600, 600)),
        (0, 1200, 0, (1200, 1200, 1200)),
        (1200, 1200, 0, (1200, 1200, 1200)),
        (548, 548, 0, (548, 548, 548)),
        (500, 0, 0, (548, 548, 548)),
        (1208, 0, -3, (0, 0, 0)),
        (0, 540, -3, (0, 0, 0)),
        (700, 800, -3, (0, 0, 0)),
        (0, 1201, -3, (0, 0, 0)),
        (0, 1300, -3, (0, 0, 0)),
    ] {
        let t = plain_tunnel(&ka, &kb, 7);
        let cfg = wgp_config_v1 {
            base_u,
            floor_u,
            ..config(1)
        };
        acct.set_next_attachment(77);
        let (r, ctx) = create(t, &cfg, &p, 1_000);
        assert_eq!(r, expect, "base_u {base_u} floor_u {floor_u}");
        assert_eq!(attached(t), r == 0, "base_u {base_u} floor_u {floor_u}");
        let ctx = if r == 0 {
            unsafe {
                assert_eq!(
                    seams::owner(ctx, |o| o.controller_sizes()),
                    sizes,
                    "base_u {base_u} floor_u {floor_u}: sizes"
                );
                // A raised local floor bounds what this side sends, never
                // the inbound gate for the peer's base: that stays the
                // family's.
                assert_eq!(
                    seams::owner(ctx, |o| o.codec_family_floor()),
                    548,
                    "base_u {base_u} floor_u {floor_u}: inbound gate"
                );
            }
            ctx
        } else {
            // A refused configuration spent no attachment token.
            let (r, ctx) = create(t, &config(1), &p, 1_000);
            assert_eq!(r, 0);
            ctx
        };
        unsafe {
            assert_eq!(
                seams::owner(ctx, |o| o.token()),
                77,
                "base_u {base_u} floor_u {floor_u}: token"
            );
            wireguard_pmtu_destroy_v1(ctx);
            tunnel_free(t);
        }
    }
    // IPv6 values configured on 40 header bytes follow each later IPv6
    // path's profile, in either direction, and come back after an IPv4
    // path; the controller accepts every change.
    let t = plain_tunnel(&ka, &kb, 7);
    let cfg = wgp_config_v1 {
        family: 6,
        base_u: 1232,
        floor_u: 1232,
        ..config(1)
    };
    let p6 = |token: u64, headers: u32| wgp_path_v1 {
        family: 6,
        ip_header_bytes: headers,
        ..path(token, 100, 1472)
    };
    let (r, ctx) = create(t, &cfg, &p6(10, 40), 1_000);
    assert_eq!(r, 0);
    let errors = unsafe { seams::owner(ctx, |o| o.controller_errors()) };
    let steps = [
        (p6(11, 48), 1224, 1224),
        (p6(12, 40), 1232, 1232),
        (path(13, 100, 1472), 1200, 548),
        (p6(14, 56), 1216, 1216),
    ];
    for (at, (next, initial, floor)) in (1_001u64..).zip(steps) {
        let what = format!("family {} headers {}", next.family, next.ip_header_bytes);
        unsafe {
            assert_eq!(
                wireguard_pmtu_path_v1(ctx, &next, wgp_u64::new(at)),
                0,
                "{what}"
            );
            assert_eq!(
                seams::owner(ctx, |o| o.controller_errors()),
                errors,
                "{what}: the controller refused the path"
            );
            assert_eq!(
                seams::owner(ctx, |o| o.controller_sizes()),
                (initial, floor, floor),
                "{what}: sizes"
            );
            let family_floor = if next.family == 6 { floor } else { 548 };
            assert_eq!(
                seams::owner(ctx, |o| o.codec_family_floor()),
                family_floor,
                "{what}: inbound gate"
            );
        }
    }
    unsafe {
        wireguard_pmtu_destroy_v1(ctx);
        tunnel_free(t);
    }
}

/// A numeric local-interface refusal of a cookie reply, an output bound to
/// an observed candidate path that was never adopted, completes that output
/// only: the active path keeps its token and hard ceiling, nothing is
/// canceled and its held output stays eligible. The same refusal of an
/// output on the active path still lowers that path's ceiling.
#[test]
fn pmtu_ffi_candidate_refusal_keeps_active_path() {
    let f = cookie_under_load(false);
    let ctx = f.ctx;
    let now = wgp_u64::new(f.at);
    let active = unsafe { seams::owner(ctx, |o| o.active_path()) };
    assert_eq!(active, (f.adopted, 1472));
    assert_eq!(f.res.path_generation.get(), f.token);
    assert_ne!(f.token, f.adopted);
    // A held output on the active path: the initiation a write produces.
    let pkt = ipv4(
        Ipv4Addr::new(10, 9, 0, 1),
        Ipv4Addr::new(10, 9, 0, 2),
        100,
        false,
    );
    let mut out = vec![0u8; 2048];
    let mut held = result();
    let ret = unsafe {
        wireguard_pmtu_write_v1(
            ctx,
            pkt.as_ptr(),
            pkt.len() as u32,
            &inner(Ipv4Addr::new(10, 9, 0, 1)),
            &open_limits(),
            now,
            out.as_mut_ptr(),
            2048,
            &mut held,
        )
    };
    assert_eq!(
        (ret, held.kind, held.path_generation.get()),
        (0, 1, f.adopted)
    );
    assert!(held.output_len > 60);
    let mut before = status_rec();
    assert_eq!(
        unsafe { wireguard_pmtu_status_v1(ctx, now, &mut before) },
        0
    );
    // The cookie, refused on its candidate route below every held output.
    let mut e = event(3, f.res.handle.get(), &path(f.token, 200, 1472));
    e.path_generation = f.res.path_generation;
    e.profile_generation = f.res.profile_generation;
    e.code = 2;
    e.numeric_limit_u = 60;
    assert_eq!(unsafe { wireguard_pmtu_event_v1(ctx, &e, now) }, 0);
    assert_eq!(
        unsafe { wireguard_pmtu_event_v1(ctx, &e, now) },
        -7,
        "the cookie is complete"
    );
    let mut after = status_rec();
    assert_eq!(unsafe { wireguard_pmtu_status_v1(ctx, now, &mut after) }, 0);
    assert_eq!(
        unsafe { seams::owner(ctx, |o| (o.active_path(), o.pending_cancellations())) },
        ((f.adopted, 1472), 0),
        "the active path, its ceiling and its outputs are untouched"
    );
    for (name, b, a) in [
        (
            "path",
            before.path_generation.get(),
            after.path_generation.get(),
        ),
        (
            "operational",
            u64::from(before.operational_u),
            u64::from(after.operational_u),
        ),
        (
            "hinted",
            u64::from(before.hinted_u),
            u64::from(after.hinted_u),
        ),
        (
            "inner MPS",
            u64::from(before.inner_mps),
            u64::from(after.inner_mps),
        ),
        ("state", u64::from(before.state), u64::from(after.state)),
        ("reason", u64::from(before.reason), u64::from(after.reason)),
    ] {
        assert_eq!(b, a, "{} changed", name);
    }
    let mut p = result();
    let mut buf = vec![0u8; 2048];
    let ret =
        unsafe { wireguard_pmtu_poll_v1(ctx, &open_limits(), now, buf.as_mut_ptr(), 2048, &mut p) };
    assert!(
        ret == 1 || p.kind != 6,
        "no cancellation record: {} {}",
        ret,
        p.kind
    );
    // The held output is still live: its own numeric refusal on the active
    // path is accepted, and lowers that path's ceiling.
    let mut e = event(3, held.handle.get(), &path(f.adopted, 200, 1472));
    e.path_generation = held.path_generation;
    e.profile_generation = held.profile_generation;
    e.code = 2;
    e.numeric_limit_u = 100;
    assert_eq!(unsafe { wireguard_pmtu_event_v1(ctx, &e, now) }, 0);
    assert_eq!(
        unsafe { seams::owner(ctx, |o| o.active_path()) },
        (f.adopted, 100),
        "a refusal on the active path lowers it"
    );
    let mut lowered = status_rec();
    assert_eq!(
        unsafe { wireguard_pmtu_status_v1(ctx, now, &mut lowered) },
        0
    );
    assert_eq!(lowered.hinted_u, 100);
    unsafe {
        wireguard_pmtu_destroy_v1(ctx);
        tunnel_free(f.tb);
        tunnel_free(f.x);
    }
}

/// PR126 R8 at the owner boundary: two FFI hosts whose clocks start at 0
/// share an accounting authority whose clock reads 5000 ms when both shared
/// classes are depleted and 10000 ms when the hosts next call. The CAP_REQ
/// (initiation) and the CAP_ACK (response) are admitted from host time 0 on
/// the credit the accounting clock earned; afterwards the shared balance on
/// the accounting clock is that credit minus exactly these two grants. A
/// later independent owner sees that balance, and a deferral it meets names
/// its retry on its own host clock.
#[test]
fn pr126_r8_owner_credit_from_hosts_starting_at_zero() {
    let acct = Arc::new(Accounting::with_manual_clock(5_000));
    let mut x = Net::shared_awg_at(1, 1, 1472, None, Arc::clone(&acct), 0);
    x.handshake_by_hand();
    acct.admission()
        .exhaust_initiation(crate::pmtu::MonotonicMillis(5_000));
    acct.admission()
        .exhaust_response(crate::pmtu::MonotonicMillis(5_000));
    acct.set_manual(10_000);
    assert_eq!(
        acct.admission()
            .packets_at(crate::pmtu::MonotonicMillis(10_000)),
        (10, 100),
        "the direct refill on the accounting clock"
    );
    let (r, req) = x
        .take_len(A, 160)
        .expect("the CAP_REQ is admitted at host time 0");
    assert_eq!(x.sent(A, &r, req.len()), 0);
    let (ret, r, out) = x.read(B, &req);
    // B runs E too: its own CAP_REQ may come first (an initiation grant);
    // the CAP_ACK is the response grant.
    let mut pending = (ret == 0 && r.kind == 1).then_some((r, out));
    let mut b_requests = 0;
    let mut acked = false;
    for _ in 0..4 {
        let Some((r, bytes)) = pending.take().or_else(|| x.take(B)) else {
            break;
        };
        assert_eq!(x.sent(B, &r, bytes.len()), 0);
        if is_cap_req(&r, &bytes, 0) {
            b_requests += 1;
        } else {
            acked = true;
            break;
        }
    }
    assert!(acked, "the CAP_ACK is admitted at host time 0");
    assert_eq!(
        acct.admission()
            .packets_at(crate::pmtu::MonotonicMillis(10_000)),
        (10 - 1 - b_requests, 99),
        "both classes keep their credit, minus exactly the grants made"
    );
    // A later independent owner, its host clock also at 0.
    let mut y = Net::shared_awg_at(1, 1, 1472, None, Arc::clone(&acct), 0);
    y.handshake_by_hand();
    let before = acct
        .admission()
        .packets_at(crate::pmtu::MonotonicMillis(10_000))
        .0;
    assert!(y.take_len(A, 160).is_some(), "it sees the shared balance");
    assert_eq!(
        acct.admission()
            .packets_at(crate::pmtu::MonotonicMillis(10_000))
            .0,
        before - 1
    );
    let mut z = Net::shared_awg_at(1, 1, 1472, None, Arc::clone(&acct), 0);
    z.handshake_by_hand();
    acct.admission()
        .exhaust_initiation(crate::pmtu::MonotonicMillis(10_000));
    let mut polled = z.poll(A);
    for _ in 0..8 {
        let (ret, r, ref bytes) = polled;
        if ret != 0 {
            break;
        }
        assert!(!is_cap_req(&r, bytes, 0), "no CAP_REQ without credit");
        if r.kind == 1 {
            assert_eq!(z.sent(A, &r, bytes.len()), 0);
        }
        polled = z.poll(A);
    }
    let (ret, r, _) = polled;
    assert_eq!(ret, 1, "deferred");
    assert!(
        r.next_deadline_ms.get() <= 100,
        "the retry is on the host clock (0 + 100 ms), not the accounting clock: {}",
        r.next_deadline_ms.get()
    );
}

// ------------------------------------------------------------------ PR126 R1/R3

use crate::pmtu::owner::{QUAL_ALL, QUAL_CACHE_BYPASS};

/// `path` with the given qualification bits.
fn qpath(generation: u64, profile: u64, hard_u: u32, bits: u32) -> wgp_path_v1 {
    wgp_path_v1 {
        qualification_bits: bits,
        ..path(generation, profile, hard_u)
    }
}

/// A's codec: (qualified, inbound negotiation, inbound ready, response
/// queued, unqualified control consumed, local send bound).
fn codec(net: &mut Net, which: bool) -> (bool, bool, bool, bool, u64, u32) {
    unsafe { seams::owner(net.side(which).ctx, |o| o.codec_state()) }
}

/// A required, B preferred: B's discovery has made A's inbound side ready,
/// so B's data reaches A's TUN.
fn ready_pair() -> Net {
    let mut net = Net::new(2, 1);
    net.handshake_by_hand();
    let pkt = net.app(B, 120);
    net.send_app(B, &pkt);
    assert!(
        net.run_until(60_000, 100, |n| codec(n, A).2),
        "A's inbound side ready"
    );
    net
}

/// B moves to a fresh trusted path of its own, so it negotiates again; its
/// next CAP_REQ is reported Sent and returned undelivered.
fn renegotiating_cap_req(net: &mut Net, generation: u64) -> (wgp_result_v1, Vec<u8>) {
    let p = path(generation, 200, 1472);
    assert_eq!(unsafe { wireguard_pmtu_path_v1(net.b.ctx, &p, net.t()) }, 0);
    net.b.path = p;
    for _ in 0..40 {
        if let Some((r, bytes)) = net.take(B) {
            if is_cap_req(&r, &bytes, 0) {
                assert_eq!(net.sent(B, &r, bytes.len()), 0);
                return (r, bytes);
            }
            assert_eq!(net.sent(B, &r, bytes.len()), 0);
        }
        net.advance(100);
    }
    panic!("B never asked again");
}

/// One B data datagram read by A: whether it reached A's TUN.
fn b_data_delivered(net: &mut Net) -> bool {
    let d = net.data_sent(B, 100);
    let (ret, r, _) = net.read(A, &d);
    ret == 0 && r.kind == 2
}

/// An E datagram: a PROBE, or control of at least the 160-byte CAP_REQ
/// size (CAP_REQ, CAP_ACK, PROBE_ACK) -- not a 32-byte keepalive.
fn is_e_output(len: u32, flags: u32) -> bool {
    flags & 64 != 0 || (flags & 128 != 0 && len >= 160)
}

/// The E outputs (CAP_ACK, PROBE_ACK, CAP_REQ, PROBE) A emitted since
/// `mark` in the Net's record.
fn a_control_since(net: &Net, mark: usize) -> usize {
    net.outputs[mark..]
        .iter()
        .filter(|(side, len, flags, _)| *side == A && is_e_output(*len, *flags))
        .count()
}

/// PR126 R1: losing any one transport qualification bit -- by a trusted path
/// change or by authenticated adoption -- turns discovery off on that path
/// before anything received on it is dispatched, the adopting CAP_REQ
/// included: no CAP_ACK, no inbound negotiation or observation, a queued
/// answer and the old negotiation discarded, and required-mode inbound
/// delivery stays closed while ordinary WireGuard keeps working. A fresh,
/// fully qualified path -- through the same route -- restores discovery,
/// and delivery reopens only after fresh negotiation and base evidence.
#[test]
fn pr126_r1_unqualified_path_suppresses_discovery_until_fresh_qualified_path() {
    for adopt in [false, true] {
        let route = if adopt { "adoption" } else { "trusted" };
        for bit in [1u32, 2, 4, 8, 16] {
            let label = format!("{} without bit {}", route, bit);
            let mut net = ready_pair();
            assert!(
                b_data_delivered(&mut net),
                "{}: delivery open before",
                label
            );
            let unqualified = qpath(40, 100, 1472, QUAL_ALL & !bit);
            if !adopt {
                assert_eq!(
                    unsafe { wireguard_pmtu_path_v1(net.a.ctx, &unqualified, net.t()) },
                    0,
                    "{}",
                    label
                );
                net.a.path = unqualified;
            }
            let state = codec(&mut net, A);
            if !adopt {
                assert_eq!(
                    (state.0, state.1, state.2, state.3),
                    (false, false, false, false),
                    "{}: the old negotiation is gone",
                    label
                );
            }
            let mark = net.outputs.len();
            let (_, req) = renegotiating_cap_req(&mut net, 50);
            let (ret, r, _) = if adopt {
                let roamed: SocketAddr = "198.51.100.40:40400".parse().unwrap();
                let got = net.read_as(A, &req, &rx(&unqualified, roamed, req.len()));
                assert_eq!(got.1.event_flags & 4, 4, "{}: adopted", label);
                net.a.path = unqualified;
                net.b.addr = roamed;
                got
            } else {
                net.read(A, &req)
            };
            assert!(
                !(ret == 0 && r.kind == 1),
                "{}: the CAP_REQ is not answered",
                label
            );
            let (q, negotiating, ready, queued, consumed, _) = codec(&mut net, A);
            assert_eq!(
                (q, negotiating, ready, queued),
                (false, false, false, false),
                "{}: nothing negotiated or queued",
                label
            );
            assert!(consumed >= 1, "{}: consumed unanswered", label);
            // Ordinary WireGuard goes on; the required inbound gate stays shut.
            assert!(!b_data_delivered(&mut net), "{}: delivery closed", label);
            net.run_until(20_000, 100, |_| false);
            let e_out: Vec<_> = net.outputs[mark..]
                .iter()
                .filter(|(side, len, flags, _)| *side == A && is_e_output(*len, *flags))
                .map(|(_, len, flags, _)| (*len, *flags))
                .collect();
            assert_eq!(e_out, vec![], "{}: no E output", label);
            assert!(!codec(&mut net, A).1, "{}: still no negotiation", label);
            assert!(!b_data_delivered(&mut net), "{}: still closed", label);
            // Restoration on a fresh qualified path, through the same route.
            let fresh = qpath(60, 100, 1472, QUAL_ALL);
            if adopt {
                net.a.path = fresh;
                net.b.addr = "198.51.100.60:40600".parse().unwrap();
                let d = net.data_sent(B, 100);
                let (_, r, _) = net.read(A, &d);
                assert_eq!(r.event_flags & 4, 4, "{}: fresh path adopted", label);
                assert_ne!(r.kind, 2, "{}: not yet delivered", label);
            } else {
                assert_eq!(
                    unsafe { wireguard_pmtu_path_v1(net.a.ctx, &fresh, net.t()) },
                    0
                );
                net.a.path = fresh;
                assert!(
                    !b_data_delivered(&mut net),
                    "{}: closed until negotiated",
                    label
                );
            }
            assert!(codec(&mut net, A).0, "{}: qualified again", label);
            let pkt = net.app(B, 120);
            net.send_app(B, &pkt);
            assert!(
                net.run_until(120_000, 100, |n| codec(n, A).2),
                "{}: fresh negotiation and base evidence",
                label
            );
            assert!(
                a_control_since(&net, mark) > 0,
                "{}: A answers again",
                label
            );
            assert!(b_data_delivered(&mut net), "{}: delivery reopened", label);
        }
    }
}

/// PR126 R3: a roaming CAP_REQ adopts a candidate whose effective codec
/// sizes differ from the current path's. The adopted sizes are the codec's
/// before the CAP_REQ is dispatched, so this first request creates the
/// inbound negotiation, its CAP_ACK is returned or queued and reaches B,
/// and B goes on (its first PROBE) without asking again. Controls: the
/// same sizes, the old binding invalidated (the old token is retired), and
/// an unqualified candidate whose adopting CAP_REQ R1 suppresses instead.
#[test]
fn pr126_r3_roaming_cap_req_answered_under_adopted_sizes() {
    for (label, hard, bits) in [
        ("smaller ceiling", 1300u32, QUAL_ALL),
        ("same sizes", 1472, QUAL_ALL),
        ("unqualified", 1300, QUAL_ALL & !QUAL_CACHE_BYPASS),
    ] {
        let mut net = ready_pair();
        let before = codec(&mut net, A).5;
        let old = net.a.path;
        let (_, req) = renegotiating_cap_req(&mut net, 50);
        let cand = qpath(70, 100, hard, bits);
        let roamed: SocketAddr = "198.51.100.70:40700".parse().unwrap();
        let (ret, r, out) = net.read_as(A, &req, &rx(&cand, roamed, req.len()));
        assert_eq!(r.event_flags & 4, 4, "{}: adopted", label);
        net.a.path = cand;
        net.b.addr = roamed;
        let (q, negotiating, _, queued, _, local) = codec(&mut net, A);
        if bits != QUAL_ALL {
            assert!(!q && !negotiating && !queued, "{}: suppressed (R1)", label);
            assert!(!(ret == 0 && r.kind == 1), "{}: no answer", label);
            continue;
        }
        if hard != old.hard_u {
            assert_ne!(local, before, "{}: the sizes differ", label);
        }
        assert!(negotiating, "{}: this first CAP_REQ negotiates", label);
        // The CAP_ACK, returned by the read or queued for A's poll.
        let ack = if ret == 0 && r.kind == 1 {
            Some((r, out))
        } else {
            assert!(queued, "{}: the CAP_ACK is queued", label);
            net.take(A)
        };
        let (r, ack) = ack.expect("the CAP_ACK");
        assert_ne!(r.event_flags & 128, 0, "{}: a control output", label);
        assert_eq!(net.sent(A, &r, ack.len()), 0);
        let (ret, r, out) = net.read(B, &ack);
        net.act(B, ret, &r, out);
        // B goes on to confirm before its CAP_REQ could time out (16 s) and
        // be sent again: this first request was enough.
        assert!(
            net.run_until(15_000, 100, |n| n.confirmed(B)),
            "{}: B confirms on the first CAP_REQ",
            label
        );
        // The old binding is invalidated: its token is retired.
        let d = net.data_sent(B, 100);
        let (ret, r, _) = net.read_as(A, &d, &rx(&old, roamed, d.len()));
        assert_eq!(
            (ret, r.input_consumed, r.event_flags & 3),
            (1, 1, 0),
            "{}",
            label
        );
    }
}

// ------------------------------------------------------------------ PR126 R4

/// A's retained original: (emitted, count, final piece out, reserved).
fn retained(net: &mut Net) -> Option<(u32, u32, bool, usize)> {
    unsafe { seams::owner(net.a.ctx, |o| o.retained_state()) }
}

/// A writes a non-DF 3000-byte inner packet and sends its fragments until
/// `stop` fragments are out; the last one is returned unsent (Ready).
fn fragments_until(net: &mut Net, stop: Option<u32>) -> (wgp_result_v1, usize) {
    net.handshake_by_hand();
    net.settle();
    let (ret, mut f, fb) = net.write(A, &ipv4(net.a.local, net.b.local, 3000, false));
    assert_eq!((ret, f.kind, f.input_consumed), (0, 1, 1), "first fragment");
    let mut len = fb.len();
    loop {
        let (emitted, count, final_out, _) = retained(net).expect("retained");
        assert!(count >= 3, "{} fragments", count);
        if Some(emitted) == stop || final_out {
            return (f, len);
        }
        assert_eq!(net.sent(A, &f, len), 0);
        let mut next = None;
        for _ in 0..8 {
            let (r, b) = net.take(A).expect("an output");
            if r.event_flags & 256 != 0 {
                next = Some((r, b.len()));
                break;
            }
            assert_eq!(net.sent(A, &r, b.len()), 0, "other output sent");
        }
        let (r, l) = next.expect("the next fragment");
        f = r;
        len = l;
    }
}

/// Every record A's polls give until it has none: (kind, handle, reason),
/// network outputs reported sent.
fn drain_records(net: &mut Net) -> Vec<(u32, u64, u32)> {
    let mut v = Vec::new();
    for _ in 0..16 {
        let (ret, r, b) = net.poll(A);
        if ret != 0 {
            break;
        }
        if r.kind == 1 {
            assert_eq!(r.event_flags & 256, 0, "no fragment replayed");
            assert_eq!(net.sent(A, &r, b.len()), 0);
        }
        v.push((r.kind, r.handle.get(), r.reason));
    }
    v
}

/// PR126 R4: the final IPv4 fragment of a retained original is held Ready
/// or WouldBlock and then canceled -- by a trusted path change or by a
/// lowered host cap -- after earlier fragments went out. The host gets the
/// kind-6 cancellation and exactly one terminal reason-18 partial drop (as
/// feedback when eligible, else a status), the stale handle is refused, no
/// fragment is replayed, and the retained reservation is released exactly
/// once. A successful final Sent releases it with no drop; a middle
/// fragment's cancellation is the comparison.
#[test]
fn pr126_r4_final_fragment_cancel_reports_one_partial_drop() {
    for (label, blocked, by_cap) in [
        ("ready, path change", false, false),
        ("would-block, path change", true, false),
        ("ready, cap reduction", false, true),
        ("would-block, cap reduction", true, true),
    ] {
        let mut net = Net::new(1, 1);
        let (fin, len) = fragments_until(&mut net, None);
        let reserved = retained(&mut net).unwrap().3;
        assert!(
            reserved > 0 && net.acct.pool_used() >= reserved,
            "{}",
            label
        );
        if blocked {
            assert_eq!(net.simple(A, 2, &fin), 0, "{}: WouldBlock", label);
        }
        if by_cap {
            net.lim = limits(len as u32 - 1, 1472, 1472);
        } else {
            let p = path(11, 100, 1472);
            assert_eq!(unsafe { wireguard_pmtu_path_v1(net.a.ctx, &p, net.t()) }, 0);
            net.a.path = p;
        }
        let records = drain_records(&mut net);
        assert_eq!(
            records
                .iter()
                .filter(|r| r.0 == 6 && r.1 == fin.handle.get())
                .count(),
            1,
            "{}: one cancellation: {:?}",
            label,
            records
        );
        assert_eq!(
            records
                .iter()
                .filter(|r| (r.0 == 4 || r.0 == 5) && r.2 == 18)
                .count(),
            1,
            "{}: exactly one partial drop: {:?}",
            label,
            records
        );
        assert_eq!(
            net.sent_at(A, &fin, len as u32, net.now),
            -7,
            "{}: stale",
            label
        );
        assert!(retained(&mut net).is_none(), "{}", label);
        assert_eq!(net.acct.pool_used(), 0, "{}: released once", label);
        assert!(
            drain_records(&mut net).is_empty(),
            "{}: nothing more",
            label
        );
    }
    // The final piece Sent: released, no drop.
    let mut net = Net::new(1, 1);
    let (fin, len) = fragments_until(&mut net, None);
    assert_eq!(net.sent(A, &fin, len), 0);
    assert!(retained(&mut net).is_none());
    assert_eq!(net.acct.pool_used(), 0, "released at the final Sent");
    let records = drain_records(&mut net);
    assert!(
        records.iter().all(|r| r.2 != 18),
        "no partial drop: {:?}",
        records
    );
    // A middle fragment canceled: the same one drop, from the draining cursor.
    let mut net = Net::new(1, 1);
    let (mid, _) = fragments_until(&mut net, Some(1));
    let p = path(11, 100, 1472);
    assert_eq!(unsafe { wireguard_pmtu_path_v1(net.a.ctx, &p, net.t()) }, 0);
    let records = drain_records(&mut net);
    assert_eq!(
        records
            .iter()
            .filter(|r| r.0 == 6 && r.1 == mid.handle.get())
            .count(),
        1
    );
    assert_eq!(
        records.iter().filter(|r| r.2 == 18).count(),
        1,
        "{:?}",
        records
    );
    assert_eq!(net.acct.pool_used(), 0);
}

// ------------------------------------------------------------------ version 2

mod v2 {
    //! The seven `wireguard_pmtu_*_v2` entry points. The expected values are
    //! the secondary contract's (sections 9.4a, 9.4b, 11 and 13), not read
    //! back from the implementation. The target's kernel echo is a literal
    //! type-8 to type-0 rewrite here, and the responder is
    //! `pmtu::responder::tests::Service`, written from section 8 alone.

    use super::*;
    use crate::pmtu::responder::tests::Service;
    use std::mem::size_of_val;
    use std::time::Duration;

    pub(super) const KEY: (u32, [u8; 32]) = (7, [0x21; 32]);
    const KEY2: (u32, [u8; 32]) = (8, [0x43; 32]);
    const SOURCE: [u8; 4] = [10, 77, 0, 2];
    const TARGET: [u8; 4] = [10, 77, 0, 1];
    const OTHER: [u8; 4] = [10, 77, 0, 9];
    const PORT: u32 = 4797;
    const R: u32 = 2;
    const I: u32 = 3;

    pub(super) fn hdr2(size: usize) -> wgp_hdr {
        wgp_hdr {
            abi_version: 2,
            ..hdr_of(size)
        }
    }

    pub(super) fn result2() -> wgp_result_v2 {
        wgp_result_v2 {
            hdr: hdr2(112),
            ..Default::default()
        }
    }

    fn status_rec2() -> wgp_status_v2 {
        wgp_status_v2 {
            hdr: hdr2(272),
            ..Default::default()
        }
    }

    /// The version 1 prefix of a v2 result or status, byte for byte.
    pub(super) fn prefix<T: Copy, U: Copy + Default>(v2: &T) -> U {
        assert!(size_of::<U>() <= size_of::<T>());
        let mut v1 = U::default();
        unsafe {
            ptr::copy_nonoverlapping(ptr_u8(v2), &mut v1 as *mut U as *mut u8, size_of::<U>());
        }
        v1
    }

    fn raw<T>(v: &T) -> Vec<u8> {
        unsafe { std::slice::from_raw_parts(ptr_u8(v), size_of::<T>()) }.to_vec()
    }

    fn v4(a: [u8; 4]) -> [u8; 16] {
        let mut b = [0; 16];
        b[..4].copy_from_slice(&a);
        b
    }

    /// Preferred (or `policy`), IPv4, with a secondary of `tier` (0: none).
    pub(super) fn config2(policy: u32, tier: u32) -> wgp_config_v2 {
        let base = wgp_config_v2 {
            hdr: hdr2(120),
            policy,
            family: 4,
            host_features: 7,
            profile_id: 1,
            ..Default::default()
        };
        if tier == 0 {
            return base;
        }
        wgp_config_v2 {
            host_features: 15,
            secondary_tier: tier,
            secondary_scope: 1,
            inner_family: 4,
            target_port: if tier == R { PORT } else { 0 },
            target_address: v4(TARGET),
            source_address: v4(SOURCE),
            ..base
        }
    }

    /// `config2` with host size reports enabled.
    fn hinted(policy: u32, tier: u32) -> wgp_config_v2 {
        wgp_config_v2 {
            hint_features: 1,
            ..config2(policy, tier)
        }
    }

    pub(super) fn credential(key: (u32, [u8; 32])) -> wgp_credential_v2 {
        wgp_credential_v2 {
            hdr: hdr2(64),
            key_id: key.0,
            secret: key.1,
            ..Default::default()
        }
    }

    fn needs(tier: u32) -> Option<wgp_credential_v2> {
        (tier == R).then(|| credential(KEY))
    }

    fn secondary(mask: u32, tier: u32, target: [u8; 4]) -> wgp_secondary_v2 {
        let base = wgp_secondary_v2 {
            hdr: hdr2(80),
            update_mask: mask,
            ..Default::default()
        };
        if mask & 1 == 0 {
            return base;
        }
        wgp_secondary_v2 {
            secondary_tier: tier,
            secondary_scope: 1,
            inner_family: 4,
            target_port: if tier == R { PORT } else { 0 },
            target_address: v4(target),
            source_address: v4(SOURCE),
            ..base
        }
    }

    fn opt_ptr<T>(v: &Option<T>) -> *const T {
        v.as_ref().map_or(ptr::null(), |v| v)
    }

    /// A slot value no library call produced: only ever compared.
    fn sentinel() -> *mut wireguard_pmtu_v1 {
        8usize as *mut wireguard_pmtu_v1
    }

    pub(super) fn create2(
        t: Tunnel,
        cfg: &wgp_config_v2,
        cred: &Option<wgp_credential_v2>,
        p: &wgp_path_v1,
        now: u64,
    ) -> (i32, *mut wireguard_pmtu_v1) {
        let mut out = sentinel();
        let r = unsafe {
            wireguard_pmtu_create_v2(t, cfg, opt_ptr(cred), p, wgp_u64::new(now), &mut out)
        };
        (r, out)
    }

    /// The echo of an IPv4 request, as a kernel answers it.
    fn echo_of(request: &[u8]) -> Vec<u8> {
        let mut x = request.to_vec();
        x[12..16].copy_from_slice(&request[16..20]);
        x[16..20].copy_from_slice(&request[12..16]);
        x[10..12].copy_from_slice(&[0, 0]);
        let c = checksum(&x[..20]);
        x[10..12].copy_from_slice(&c.to_be_bytes());
        x[20] = 0;
        x[22..24].copy_from_slice(&[0, 0]);
        let c = checksum(&x[20..]);
        x[22..24].copy_from_slice(&c.to_be_bytes());
        x
    }

    /// The configured target's answer to `request`.
    fn answer_of(request: &[u8]) -> Vec<u8> {
        match request[9] {
            1 => echo_of(request),
            _ => Service::new(KEY.0, &KEY.1)
                .reply(request)
                .expect("a well-formed responder request"),
        }
    }

    fn is_request(x: &[u8]) -> bool {
        x.len() >= 60 && x[12..16] == SOURCE && matches!((x[9], x[20]), (1, 8) | (17, _))
    }

    /// The wire loses A's E requests (CAP_REQ, PROBE), so E stays silent for
    /// A; B's own discovery and every secondary request pass.
    fn silent_e(from: bool, r: &wgp_result_v1, bytes: &[u8]) -> bool {
        from == A
            && r.event_flags & (64 | 128) != 0
            && r.event_flags & 512 == 0
            && bytes.len() >= 160
    }

    impl Net {
        pub(super) fn v2_result(
            &mut self,
            ret: i32,
            r: wgp_result_v2,
            mut dst: Vec<u8>,
        ) -> (i32, wgp_result_v1, Vec<u8>) {
            dst.truncate(r.output_len as usize);
            assert_eq!(r.reserved, [0; 3]);
            assert_eq!(
                r.event_flags & 1024 != 0,
                r.secondary_disposition != 0,
                "a disposition exactly with its flag: {:?}",
                r
            );
            if r.secondary_disposition != 0 {
                self.dispositions.push(r.secondary_disposition);
                assert_eq!(
                    (ret, r.kind, r.input_consumed),
                    (1, 0, 1),
                    "never delivered"
                );
            }
            (ret, prefix(&r), dst)
        }

        /// A is v2-created with `cfg`; B is a v1 preferred context.
        fn v2_at(cfg: &wgp_config_v2, start: u64) -> Net {
            Net::v2_awg(cfg, start, None)
        }

        fn v2_awg(cfg: &wgp_config_v2, start: u64, awg: Option<wireguard_awg_params>) -> Net {
            let mut net = Net::shared_awg_at(
                1,
                1,
                1472,
                awg,
                Arc::new(Accounting::with_manual_clock(start)),
                start,
            );
            unsafe { wireguard_pmtu_destroy_v1(net.a.ctx) };
            let cred = needs(cfg.secondary_tier);
            let (ret, ctx) = create2(net.a.tunnel, cfg, &cred, &net.a.path, start);
            assert_eq!(ret, 0);
            net.a.ctx = ctx;
            net
        }

        fn v2(cfg: &wgp_config_v2) -> Net {
            Net::v2_at(cfg, 1_000)
        }

        /// [`Net::v2`] toward a peer whose E answers never arrive, after the
        /// first application packet.
        fn silent(cfg: &wgp_config_v2) -> Net {
            let mut net = Net::v2(cfg);
            net.drop = silent_e;
            let pkt = net.app(A, 200);
            net.send_app(A, &pkt);
            net
        }

        pub(super) fn status2(&mut self) -> wgp_status_v2 {
            let mut st = status_rec2();
            let ret = unsafe { wireguard_pmtu_status_v2(self.a.ctx, self.t(), &mut st) };
            assert_eq!(ret, 0);
            assert_eq!((st.reserved0, st.reserved), ([0; 4], [0; 3]));
            st
        }

        fn update2(&mut self, u: &wgp_secondary_v2, c: &Option<wgp_credential_v2>) -> i32 {
            let ret = unsafe { wireguard_pmtu_secondary_v2(self.a.ctx, u, opt_ptr(c), self.t()) };
            if ret == 0 {
                self.outputs.clear();
            }
            ret
        }

        /// An ICMP size report (type 3 code 4) of `mtu` from A's socket.
        fn report(&self, mtu: u32) -> wgp_hint_v2 {
            let (ip, port) = match self.b.addr {
                SocketAddr::V4(a) => (a.ip().octets(), a.port()),
                _ => unreachable!(),
            };
            wgp_hint_v2 {
                hdr: hdr2(96),
                origin: 2,
                icmp_type: 3,
                icmp_code: 4,
                kind: 1,
                mtu,
                path_generation: self.a.path.path_generation,
                received_at_ms: self.t(),
                dst_family: 4,
                dst_port: u32::from(port),
                dst_address: v4(ip),
                ..Default::default()
            }
        }

        fn hint2(&mut self, h: &wgp_hint_v2, quote: &[u8]) -> i32 {
            let h = wgp_hint_v2 {
                quote_flags: u32::from(!quote.is_empty()),
                ..*h
            };
            let q = match quote.is_empty() {
                true => ptr::null(),
                false => quote.as_ptr(),
            };
            unsafe { wireguard_pmtu_hint_v2(self.a.ctx, &h, q, quote.len() as u32, self.t()) }
        }

        /// Secondary requests that reached B's stack since the last call.
        fn requests(&mut self) -> Vec<Vec<u8>> {
            let (asked, other) = std::mem::take(&mut self.b.delivered)
                .into_iter()
                .partition(|x| is_request(x));
            self.b.delivered = other;
            asked
        }

        /// Run as [`Net::run_until`]; `answered`: the target answers.
        fn run2(
            &mut self,
            limit: u64,
            answered: bool,
            mut pred: impl FnMut(&mut Net) -> bool,
        ) -> bool {
            let end = self.now + limit;
            loop {
                self.settle();
                if answered {
                    for q in self.requests() {
                        let reply = answer_of(&q);
                        self.send_app(B, &reply);
                    }
                    self.settle();
                }
                if pred(self) {
                    return true;
                }
                if self.now >= end {
                    return false;
                }
                self.advance(100);
            }
        }

        /// Step until A returns an output that `want` picks; it is held.
        fn hold(
            &mut self,
            answered: bool,
            want: impl Fn(&wgp_result_v1, &[u8]) -> bool,
        ) -> (wgp_result_v1, Vec<u8>) {
            for _ in 0..1_500 {
                for _ in 0..8 {
                    let (ret, r, bytes) = self.poll(A);
                    if (ret, r.kind) == (0, 1) && want(&r, &bytes) {
                        return (r, bytes);
                    }
                    if ret != 0 {
                        break;
                    }
                    self.act(A, ret, &r, bytes);
                }
                let (ret, r, bytes) = self.poll(B);
                if ret == 0 {
                    self.act(B, ret, &r, bytes);
                }
                if answered {
                    for q in self.requests() {
                        let reply = answer_of(&q);
                        self.send_app(B, &reply);
                    }
                }
                self.advance(100);
            }
            panic!("no such output: {:?}", self.status2());
        }

        /// The secondary request inside `datagram`, as B's stack gets it.
        fn asked(&mut self, datagram: &[u8]) -> Vec<u8> {
            let (ret, r, inner) = self.read(B, datagram);
            assert_eq!((ret, r.kind), (0, 2), "the request reaches B's stack");
            assert!(is_request(&inner));
            inner
        }

        fn sealed(&mut self, inner: &[u8]) -> Vec<u8> {
            let (ret, r, bytes) = self.write(B, inner);
            assert_eq!((ret, r.kind, r.input_consumed), (0, 1, 1), "{:?}", r);
            assert_eq!(self.sent(B, &r, bytes.len()), 0);
            bytes
        }
    }

    // -------------------------------------------------------------- ABI

    macro_rules! layout {
        ($t:ident, $size:expr, { $($f:ident: $o:expr, $w:expr;)+ }) => {{
            let v = $t::default();
            assert_eq!(size_of::<$t>(), $size, stringify!($t));
            assert_eq!(std::mem::align_of::<$t>(), 4, stringify!($t));
            let mut end = 0;
            $(
                let at = ptr_u8(&v.$f) as usize - ptr_u8(&v) as usize;
                assert_eq!(
                    (at, size_of_val(&v.$f)),
                    ($o, $w),
                    "{}.{}", stringify!($t), stringify!($f)
                );
                assert_eq!(at, end, "no padding before {}", stringify!($f));
                end = at + size_of_val(&v.$f);
            )+
            assert_eq!(end, $size, "{} has no tail padding", stringify!($t));
        }};
    }

    #[test]
    fn pmtu_ffi_v2_layout_is_pinned() {
        // Literals from the contract's section 13.2 tables.
        layout!(wgp_config_v2, 120, {
            hdr: 0, 16;
            policy: 16, 4;
            family: 20, 4;
            base_u: 24, 4;
            floor_u: 28, 4;
            maximum_u: 32, 4;
            fallback_u: 36, 4;
            bootstrap_u: 40, 4;
            receive_max_u: 44, 4;
            host_features: 48, 4;
            profile_id: 52, 4;
            secondary_tier: 56, 4;
            secondary_scope: 60, 4;
            inner_family: 64, 4;
            target_port: 68, 4;
            target_address: 72, 16;
            source_address: 88, 16;
            hint_features: 104, 4;
            reserved: 108, 12;
        });
        layout!(wgp_credential_v2, 64, {
            hdr: 0, 16;
            key_id: 16, 4;
            reserved0: 20, 4;
            secret: 24, 32;
            reserved: 56, 8;
        });
        layout!(wgp_secondary_v2, 80, {
            hdr: 0, 16;
            update_mask: 16, 4;
            secondary_tier: 20, 4;
            secondary_scope: 24, 4;
            inner_family: 28, 4;
            target_port: 32, 4;
            target_address: 36, 16;
            source_address: 52, 16;
            reserved: 68, 12;
        });
        layout!(wgp_hint_v2, 96, {
            hdr: 0, 16;
            origin: 16, 4;
            icmp_type: 20, 4;
            icmp_code: 24, 4;
            kind: 28, 4;
            mtu: 32, 4;
            path_generation: 36, 8;
            received_at_ms: 44, 8;
            dst_family: 52, 4;
            dst_port: 56, 4;
            dst_address: 60, 16;
            quote_flags: 76, 4;
            reserved: 80, 16;
        });
        layout!(wgp_result_v2, 112, {
            hdr: 0, 16;
            kind: 16, 4;
            code: 20, 4;
            handle: 24, 8;
            path_generation: 32, 8;
            session_generation: 40, 8;
            profile_generation: 48, 8;
            evidence_generation: 56, 8;
            output_len: 64, 4;
            required_len: 68, 4;
            allowed_len: 72, 4;
            input_consumed: 76, 4;
            next_deadline_ms: 80, 8;
            event_flags: 88, 4;
            reason: 92, 4;
            secondary_disposition: 96, 4;
            reserved: 100, 12;
        });
        layout!(wgp_status_v2, 272, {
            hdr: 0, 16;
            state: 16, 4;
            tier: 20, 4;
            capability_outcome: 24, 4;
            reason: 28, 4;
            path_generation: 32, 8;
            session_generation: 40, 8;
            profile_generation: 48, 8;
            evidence_generation: 56, 8;
            operational_u: 64, 4;
            configured_u: 68, 4;
            hinted_u: 72, 4;
            confirmed_u: 76, 4;
            inner_mps: 80, 4;
            upper_u: 84, 4;
            confirmation_age_ms: 88, 8;
            next_deadline_ms: 96, 8;
            value_flags: 104, 4;
            attempts: 108, 4;
            queued_inner_bytes: 112, 4;
            pending_count: 116, 4;
            confirmation_due_ms: 120, 8;
            evidence_expiry_ms: 128, 8;
            activation_deadline_ms: 136, 8;
            readiness_deadline_ms: 144, 8;
            evidence_scope: 152, 4;
            upper_provenance: 156, 4;
            operational_provenance: 160, 4;
            observed_u: 164, 4;
            outstanding_outputs: 168, 4;
            inbound_base_seen: 172, 4;
            reserved0: 176, 16;
            secondary_outcome: 192, 4;
            rr_upper_u: 196, 4;
            local_bound_u: 200, 4;
            os_hint_u: 204, 4;
            os_hint_grade: 208, 4;
            value_flags2: 212, 4;
            os_hint_age_ms: 216, 8;
            secondary_generation: 224, 8;
            reverse_envelope_u: 232, 4;
            hints_applied: 236, 4;
            hints_ignored: 240, 4;
            claimed_unmatched: 244, 4;
            secondary_scope_asserted: 248, 4;
            search_bound_u: 252, 4;
            l_hint_cap_u: 256, 4;
            reserved: 260, 12;
        });
        assert_eq!((WGP_ABI_VERSION, WGP_ABI_VERSION_2), (1, 2));
        assert_eq!(WGP_HOST_TARGET_ROUTED, 8);
        assert_eq!((WGP_HINT_HOST_REPORTS, WGP_QUOTE_UDP_PAYLOAD), (1, 1));
        assert_eq!(
            (
                WGP_SEC_UPDATE_TARGET,
                WGP_SEC_UPDATE_CREDENTIAL,
                WGP_SEC_DISABLE
            ),
            (1, 2, 4)
        );
        use crate::pmtu::event_flags;
        assert_eq!(event_flags::SECONDARY_OUTPUT, 512);
        assert_eq!(event_flags::SECONDARY_CONSUMED, 1024);
        // The first 96 and 192 bytes are the version 1 records'.
        let r = wgp_result_v2::default();
        assert_eq!(offsets_of(&r, &[ptr_u8(&r.secondary_disposition)]), [96]);
        assert!(size_of::<wgp_result_v1>() == 96 && size_of::<wgp_status_v1>() == 192);
        // The secret is never formatted.
        let shown = format!("{:?}", credential(KEY));
        assert!(
            shown.contains("redacted") && !shown.contains("33"),
            "{}",
            shown
        );
    }

    #[test]
    fn pmtu_ffi_v1_unchanged_with_v2_present() {
        // A live v2 context elsewhere in the process.
        let mut other = Net::silent(&hinted(1, R));
        assert_eq!(other.status2().tier, 1);
        // The version 1 records of a v1 context are the captured bytes. The
        // golden test itself runs unchanged beside this one.
        pmtu_ffi_v1_records_unchanged_by_7_0();
        // Version 1 doors still refuse everything version 2 added.
        let t = plain_tunnel(&keys(), &keys(), 7);
        let p = path(10, 100, 1472);
        let routed = wgp_config_v1 {
            host_features: 15,
            ..config(1)
        };
        assert_eq!(create(t, &routed, &p, 1_000), (-2, ptr::null_mut()));
        let abi2 = wgp_config_v1 {
            hdr: hdr2(64),
            ..config(1)
        };
        assert_eq!(create(t, &abi2, &p, 1_000), (-2, ptr::null_mut()));
        unsafe { tunnel_free(t) };
        let mut net = Net::new(1, 1);
        let now = net.t();
        let mut st = wgp_status_v1 {
            hdr: hdr2(192),
            ..Default::default()
        };
        assert_eq!(
            unsafe { wireguard_pmtu_status_v1(net.a.ctx, now, &mut st) },
            -2
        );
        // And a v1 pair still confirms with no v2 bit anywhere.
        let pkt = net.app(A, 200);
        net.send_app(A, &pkt);
        assert!(net.run_until(60_000, 100, |n| n.confirmed(A)));
        assert!(net.outputs.iter().all(|o| o.2 & (512 | 1024) == 0));
        assert!(net.dispositions.is_empty());
    }

    #[test]
    fn pmtu_ffi_v1_result_calls_refused_on_v2_context() {
        for tier in [0, R, I] {
            let mut net = Net::silent(&hinted(1, tier));
            let now = net.t();
            let print = net.fingerprint(A);
            let ctx = net.a.ctx;
            let (lim, i) = (open_limits(), inner(net.a.local));
            let pkt = net.app(A, 100);
            let from = net.b.addr;
            let x = rx(&net.a.path, from, 64);
            let mut dst = vec![0xa5u8; 4096];
            let mut res = wgp_result_v1 {
                kind: 0x5a5a_5a5a,
                reason: 0x5a5a_5a5a,
                ..result()
            };
            let mut st = wgp_status_v1 {
                state: 0x5a5a_5a5a,
                ..status_rec()
            };
            let before = (raw(&res), raw(&st));
            let d = dst.as_mut_ptr();
            unsafe {
                let w = wireguard_pmtu_write_v1(
                    ctx,
                    pkt.as_ptr(),
                    100,
                    &i,
                    &lim,
                    now,
                    d,
                    4096,
                    &mut res,
                );
                let datagram = [0u8; 64];
                let rd = wireguard_pmtu_read_v1(
                    ctx,
                    datagram.as_ptr(),
                    64,
                    &x,
                    &lim,
                    now,
                    d,
                    4096,
                    &mut res,
                );
                let pl = wireguard_pmtu_poll_v1(ctx, &lim, now, d, 4096, &mut res);
                let s = wireguard_pmtu_status_v1(ctx, now, &mut st);
                assert_eq!((w, rd, pl, s), (-2, -2, -2, -2), "tier {}", tier);
            }
            assert_eq!((raw(&res), raw(&st)), before, "records untouched");
            assert!(dst.iter().all(|&b| b == 0xa5), "dst untouched");
            assert_eq!(net.fingerprint(A), print, "owner untouched");
            // The code-only v1 calls stay valid on it.
            assert_eq!(net.event_on(A, &event(6, 0, &net.a.path)), 0);
            let patch = update(1, 1280, 0, 0, 101);
            assert_eq!(unsafe { wireguard_pmtu_update_v1(ctx, &patch, now) }, 0);
            let mut p = path(11, 101, 1472);
            assert_eq!(unsafe { wireguard_pmtu_path_v1(ctx, &p, now) }, 0);
            p.path_generation = wgp_u64::new(11);
            net.a.path = p;
            assert_eq!(net.status2().path_generation.get(), 11);
        }
    }

    #[test]
    fn pmtu_ffi_v2_result_calls_on_v1_context() {
        let mut net = Net::new(1, 1);
        let lim = open_limits();
        let i = inner(net.a.local);
        let pkt = net.app(A, 200);
        let mut dst = vec![0u8; 65535];
        let mut r = result2();
        // The same write through v1 on an identical twin and v2 here.
        let (ret, r) = unsafe {
            let ret = wireguard_pmtu_write_v2(
                net.a.ctx,
                pkt.as_ptr(),
                200,
                &i,
                &lim,
                net.t(),
                dst.as_mut_ptr(),
                65535,
                &mut r,
            );
            (ret, r)
        };
        let mut twin = Net::new(1, 1);
        let (ret1, r1, out1) = twin.write(A, &pkt);
        assert_eq!(
            (ret, r.kind, r.code, r.output_len, r.event_flags, r.reason),
            (
                ret1,
                r1.kind,
                r1.code,
                r1.output_len,
                r1.event_flags,
                r1.reason
            )
        );
        dst.truncate(r.output_len as usize);
        assert_eq!(dst.len(), out1.len());
        assert_eq!(net.sent(A, &prefix(&r), dst.len()), 0);
        // Read: B's response completes the handshake through read_v2.
        let (ret, rb, resp) = net.read(B, &dst);
        assert_eq!((ret, rb.kind), (0, 1));
        assert_eq!(net.sent(B, &rb, resp.len()), 0);
        let from = net.b.addr;
        let x = rx(&net.a.path, from, resp.len());
        let mut out = vec![0u8; 65535];
        let mut r = result2();
        let ret = unsafe {
            wireguard_pmtu_read_v2(
                net.a.ctx,
                resp.as_ptr(),
                resp.len() as u32,
                &x,
                &lim,
                net.t(),
                out.as_mut_ptr(),
                65535,
                &mut r,
            )
        };
        assert_eq!((ret, r.kind, r.input_consumed), (0, 1, 1), "{:?}", r);
        assert_eq!(r.secondary_disposition, 0);
        assert_eq!(net.sent(A, &prefix(&r), r.output_len as usize), 0);
        assert_eq!(net.read(B, &out[..r.output_len as usize]).0, 1);
        // The first write only began the handshake: the packet goes now.
        let mut r = result2();
        let ret = unsafe {
            wireguard_pmtu_write_v2(
                net.a.ctx,
                pkt.as_ptr(),
                200,
                &i,
                &lim,
                net.t(),
                out.as_mut_ptr(),
                65535,
                &mut r,
            )
        };
        assert_eq!((ret, r.kind, r.input_consumed), (0, 1, 1), "{:?}", r);
        let bytes = out[..r.output_len as usize].to_vec();
        net.act(A, ret, &prefix(&r), bytes);
        assert_eq!(net.b.delivered, std::slice::from_ref(&pkt));
        // Every later poll and status through v2, to a confirmation.
        for _ in 0..400 {
            let mut r = result2();
            let ret = unsafe {
                wireguard_pmtu_poll_v2(net.a.ctx, &lim, net.t(), out.as_mut_ptr(), 65535, &mut r)
            };
            assert_eq!((r.secondary_disposition, r.event_flags & 1536), (0, 0));
            assert!(r.reason <= 21);
            if ret == 0 {
                let bytes = out[..r.output_len as usize].to_vec();
                net.act(A, ret, &prefix(&r), bytes);
            }
            net.settle();
            if net.confirmed(A) {
                break;
            }
            net.advance(100);
        }
        assert!(net.confirmed(A), "{:?}", net.status(A));
        let now = net.t();
        let mut s2 = status_rec2();
        assert_eq!(
            unsafe { wireguard_pmtu_status_v2(net.a.ctx, now, &mut s2) },
            0
        );
        let s1 = net.status(A);
        assert_eq!(raw(&s2)[16..192], raw(&s1)[16..192], "the same 176 bytes");
        assert!(
            raw(&s2)[192..].iter().all(|&b| b == 0),
            "no extension value"
        );
        assert!(s2.reason <= 21 && s2.evidence_scope <= 1);
        // U2 and the hint gate: this context has neither.
        let c = Some(credential(KEY));
        for (u, c) in [
            (secondary(1, I, TARGET), &None),
            (secondary(3, R, TARGET), &c),
            (secondary(2, 0, TARGET), &c),
            (secondary(4, 0, TARGET), &None),
        ] {
            assert_eq!(net.update2(&u, c), -10, "mask {}", u.update_mask);
        }
        let h = net.report(1400);
        assert_eq!(net.hint2(&h, &[]), -10);
    }

    /// One `create_v2` call, as data.
    #[derive(Clone)]
    struct Create {
        cfg: wgp_config_v2,
        cred: Option<wgp_credential_v2>,
        path: wgp_path_v1,
        s1: u32,
        s4: u32,
        busy: bool,
        no_entropy: bool,
    }

    impl Create {
        fn of(policy: u32, tier: u32) -> Self {
            Self {
                cfg: config2(policy, tier),
                cred: needs(tier),
                path: path(10, 100, 1472),
                s1: 0,
                s4: 0,
                busy: false,
                no_entropy: false,
            }
        }

        /// The return, on a fresh tunnel. Everything but 0 leaves the tunnel
        /// unattached; the slot is NULL past the memory phase and untouched
        /// within it (`early`).
        fn run(&self, label: &str, early: bool) -> i32 {
            install(&Arc::new(Accounting::with_manual_clock(1_000)));
            let (ka, kb) = (keys(), keys());
            let t = match (self.s1, self.s4) {
                (0, 0) => plain_tunnel(&ka, &kb, 7),
                (s1, s4) => awg_tunnel(&ka, &kb, 7, &t6_awg(s1, 0, s4)),
            };
            let holder = self.busy.then(|| {
                let p = wgp_path_v1 {
                    qualification_bits: 31,
                    ..path(3, 5, 1472)
                };
                let roomy = wgp_config_v1 {
                    bootstrap_u: 1200,
                    ..config(1)
                };
                let (ret, c) = create(t, &roomy, &p, 1_000);
                assert_eq!(ret, 0);
                c
            });
            FAIL_ENTROPY.with(|f| f.set(self.no_entropy));
            let (ret, out) = create2(t, &self.cfg, &self.cred, &self.path, 1_000);
            FAIL_ENTROPY.with(|f| f.set(false));
            match (ret, early) {
                (0, _) => assert!(!out.is_null() && out != sentinel(), "{}", label),
                (_, true) => assert_eq!(out, sentinel(), "{}: slot preserved", label),
                (_, false) => assert!(out.is_null(), "{}: slot NULL", label),
            }
            assert_eq!(attached(t), ret == 0 || self.busy, "{}", label);
            unsafe {
                if ret == 0 {
                    assert_eq!(seams::created_by(out), 2);
                    wireguard_pmtu_destroy_v1(out);
                }
                if let Some(c) = holder {
                    wireguard_pmtu_destroy_v1(c);
                }
                tunnel_free(t);
            }
            ret
        }
    }

    type Edit<T> = Box<dyn Fn(&mut T)>;

    fn edit(f: impl Fn(&mut Create) + 'static) -> Edit<Create> {
        Box::new(f)
    }

    fn edit_u(f: impl Fn(&mut wgp_secondary_v2) + 'static) -> Edit<wgp_secondary_v2> {
        Box::new(f)
    }

    /// Section 7.1's refused targets, IPv4 then IPv6.
    fn refused_addresses() -> Vec<(u32, [u8; 16])> {
        let mut v: Vec<(u32, [u8; 16])> = [
            [0, 0, 0, 0],
            [127, 0, 0, 1],
            [224, 0, 0, 1],
            [239, 255, 255, 255],
            [240, 0, 0, 1],
            [255, 255, 255, 255],
            [169, 254, 1, 1],
        ]
        .iter()
        .map(|&a| (4, v4(a)))
        .collect();
        for a in [
            "::",
            "::1",
            "ff02::1",
            "fe80::1",
            "febf::1",
            "::ffff:10.0.0.1",
        ] {
            let a: std::net::Ipv6Addr = a.parse().unwrap();
            v.push((6, a.octets()));
        }
        v
    }

    fn v6(a: &str) -> [u8; 16] {
        a.parse::<std::net::Ipv6Addr>().unwrap().octets()
    }

    #[test]
    fn pmtu_ffi_create_v2_validation_table() {
        // (row, tier, edit, code). Every row holds under preferred and,
        // through C4, identically under disabled.
        let mut rows: Vec<(String, u32, Edit<Create>, i32)> = Vec::new();
        let mut row = |name: &str, tier: u32, code: i32, e: Edit<Create>| {
            rows.push((name.to_string(), tier, e, code));
        };
        // Records: -2.
        row("config abi 1", I, -2, edit(|c| c.cfg.hdr.abi_version = 1));
        row("config flags", I, -2, edit(|c| c.cfg.hdr.flags = 1));
        row(
            "config hdr reserved",
            I,
            -2,
            edit(|c| c.cfg.hdr.reserved = 1),
        );
        for i in 0..3 {
            row(
                "config reserved",
                I,
                -2,
                edit(move |c| c.cfg.reserved[i] = 1),
            );
        }
        row("host bit 16", I, -2, edit(|c| c.cfg.host_features |= 16));
        row("hint bit 2", I, -2, edit(|c| c.cfg.hint_features = 2));
        row("profile 0", I, -2, edit(|c| c.cfg.profile_id = 0));
        row("profile 2", I, -2, edit(|c| c.cfg.profile_id = 2));
        let cred = |f: fn(&mut wgp_credential_v2)| -> Edit<Create> {
            Box::new(move |c| f(c.cred.as_mut().unwrap()))
        };
        row("credential abi", R, -2, cred(|c| c.hdr.abi_version = 1));
        row("credential flags", R, -2, cred(|c| c.hdr.flags = 1));
        row("credential reserved0", R, -2, cred(|c| c.reserved0 = 1));
        row("credential reserved", R, -2, cred(|c| c.reserved[1] = 1));
        row("path abi 2", I, -2, edit(|c| c.path.hdr.abi_version = 2));
        row("path reserved", I, -2, edit(|c| c.path.reserved[0] = 1));
        row(
            "path bits",
            I,
            -2,
            edit(|c| c.path.qualification_bits |= 32),
        );
        // C1: -1.
        row("R without credential", R, -1, edit(|c| c.cred = None));
        row(
            "I with credential",
            I,
            -1,
            edit(|c| c.cred = Some(credential(KEY))),
        );
        row(
            "none with credential",
            0,
            -1,
            edit(|c| c.cred = Some(credential(KEY))),
        );
        // C2: -3.
        row("policy 3", I, -3, edit(|c| c.cfg.policy = 3));
        row("family 5", I, -3, edit(|c| c.cfg.family = 5));
        row("families differ", I, -3, edit(|c| c.cfg.family = 6));
        row(
            "path generation 0",
            I,
            -3,
            edit(|c| c.path.path_generation = wgp_u64::new(0)),
        );
        row(
            "profile generation 0",
            I,
            -3,
            edit(|c| c.path.profile_generation = wgp_u64::new(0)),
        );
        row("ip header 0", I, -3, edit(|c| c.path.ip_header_bytes = 0));
        row("hard 0", I, -3, edit(|c| c.path.hard_u = 0));
        row("base above profile", I, -3, edit(|c| c.cfg.base_u = 1208));
        for tier in [1, 4, 5] {
            // An unknown tier is a value error, with or without a credential.
            row(
                "unknown tier",
                I,
                -3,
                edit(move |c| c.cfg.secondary_tier = tier),
            );
            row(
                "unknown tier + credential",
                R,
                -3,
                edit(move |c| c.cfg.secondary_tier = tier),
            );
        }
        for tier in [I, R] {
            row("scope 0", tier, -3, edit(|c| c.cfg.secondary_scope = 0));
            row("scope 3", tier, -3, edit(|c| c.cfg.secondary_scope = 3));
            row("inner family 0", tier, -3, edit(|c| c.cfg.inner_family = 0));
            row("inner family 5", tier, -3, edit(|c| c.cfg.inner_family = 5));
            row(
                "target tail",
                tier,
                -3,
                edit(|c| c.cfg.target_address[4] = 1),
            );
            row(
                "source tail",
                tier,
                -3,
                edit(|c| c.cfg.source_address[15] = 1),
            );
            row(
                "source is target",
                tier,
                -3,
                edit(|c| c.cfg.source_address = c.cfg.target_address),
            );
        }
        for (family, a) in refused_addresses() {
            row(
                "refused target",
                I,
                -3,
                edit(move |c| {
                    c.cfg.inner_family = family;
                    c.cfg.target_address = a;
                    if family == 6 {
                        c.cfg.source_address = v6("fd00::2");
                    }
                }),
            );
            row(
                "refused source",
                I,
                -3,
                edit(move |c| {
                    c.cfg.inner_family = family;
                    c.cfg.source_address = a;
                    if family == 6 {
                        c.cfg.target_address = v6("fd00::1");
                    }
                }),
            );
        }
        row("I with a port", I, -3, edit(|c| c.cfg.target_port = 1));
        row("R port 0", R, -3, edit(|c| c.cfg.target_port = 0));
        row("R port 65536", R, -3, edit(|c| c.cfg.target_port = 65536));
        row("key 0", R, -3, cred(|c| c.key_id = 0));
        row("zero secret", R, -3, cred(|c| c.secret = [0; 32]));
        row("tier 0 scope", 0, -3, edit(|c| c.cfg.secondary_scope = 1));
        row("tier 0 family", 0, -3, edit(|c| c.cfg.inner_family = 4));
        row("tier 0 port", 0, -3, edit(|c| c.cfg.target_port = 1));
        row(
            "tier 0 target",
            0,
            -3,
            edit(|c| c.cfg.target_address[0] = 1),
        );
        row(
            "tier 0 source",
            0,
            -3,
            edit(|c| c.cfg.source_address[15] = 1),
        );
        // C3: -10.
        for bit in [1, 2, 4, 8] {
            for tier in [I, R] {
                row(
                    "host bit missing",
                    tier,
                    -10,
                    edit(move |c| c.cfg.host_features &= !bit),
                );
            }
        }
        for bit in [1, 2, 4] {
            row(
                "hints without a host bit",
                0,
                -10,
                edit(move |c| {
                    c.cfg.hint_features = 1;
                    c.cfg.host_features &= !bit;
                }),
            );
        }
        row(
            "R over inner IPv6",
            R,
            -10,
            edit(|c| {
                c.cfg.inner_family = 6;
                c.cfg.target_address = v6("fd00::1");
                c.cfg.source_address = v6("fd00::2");
            }),
        );
        // C4: U_ready is 32 + S4 + 172 (R) or 60 + 32 + S4, grid 8: S4=1064.
        row("SZ-ACCEPT I", I, -10, edit(|c| c.s4 = 1064));
        row("SZ-ACCEPT R", R, -10, edit(|c| c.s4 = 1064));
        for (name, tier, e, code) in &rows {
            for policy in [1, 0] {
                let mut c = Create::of(policy, *tier);
                e(&mut c);
                let label = format!("{} (tier {}, policy {})", name, tier, policy);
                assert_eq!(c.run(&label, false), *code, "{}", label);
            }
        }
        // C5, and the attachment's own refusals in the accepted owner order.
        assert_eq!(Create::of(2, I).run("required I", false), -10);
        assert_eq!(Create::of(2, R).run("required R", false), -10);
        for tier in [0, I, R] {
            for (bit, code) in [(1, -10), (2, -5), (4, -5), (8, -5), (16, -5)] {
                let mut c = Create::of(1, tier);
                c.path.qualification_bits &= !bit;
                assert_eq!(c.run("unqualified", false), code, "bit {}", bit);
            }
            let mut c = Create::of(1, tier);
            c.s1 = 500;
            assert_eq!(c.run("mandatory fit", false), -6);
            let mut c = Create::of(1, tier);
            c.busy = true;
            assert_eq!(c.run("busy", false), -4);
            let mut c = Create::of(1, tier);
            c.no_entropy = true;
            assert_eq!(c.run("entropy", false), -9);
            assert_eq!(Create::of(1, tier).run("valid", false), 0);
            assert_eq!(Create::of(0, tier).run("disabled", false), 1);
        }
        let mut c = Create::of(1, I);
        c.cfg.inner_family = 6;
        c.cfg.target_address = v6("fd00::1");
        c.cfg.source_address = v6("fd00::2");
        assert_eq!(c.run("I over inner IPv6", false), 0);
        // Header sizes: the memory phase, the slot preserved.
        for size in [0, 15, 119, 1025, u32::MAX] {
            let mut c = Create::of(1, I);
            c.cfg.hdr.struct_size = size;
            assert_eq!(c.run("config size", true), -1, "size {}", size);
        }
        for size in [63, 1025] {
            let mut c = Create::of(1, R);
            c.cred.as_mut().unwrap().hdr.struct_size = size;
            assert_eq!(c.run("credential size", true), -1, "size {}", size);
            // Read and refused even where its presence is an error too.
            c.cfg = config2(1, I);
            assert_eq!(c.run("unexpected credential size", true), -1);
        }
        let mut c = Create::of(1, I);
        c.path.hdr.struct_size = 55;
        assert_eq!(c.run("path size", true), -1);
    }

    #[test]
    fn pmtu_ffi_v2_pointers_ranges_and_extensions() {
        // Memory phase over aligned caller storage: NULL, misaligned and
        // overlapping arguments. An overlapping slot is compared through the
        // bytes of the record it lies in.
        let (ka, kb) = (keys(), keys());
        install(&Arc::new(Accounting::with_manual_clock(1_000)));
        let t = plain_tunnel(&ka, &kb, 7);
        let (cfg, cred, p) = (config2(1, R), credential(KEY), path(10, 100, 1472));
        let now = wgp_u64::new(1_000);
        let mut out = sentinel();
        unsafe {
            let odd = |p: *const u8| p.add(1);
            let call = |c: *const wgp_config_v2,
                        k: *const wgp_credential_v2,
                        p: *const wgp_path_v1,
                        o: *mut *mut wireguard_pmtu_v1| {
                wireguard_pmtu_create_v2(t, c, k, p, now, o)
            };
            let o: *mut _ = &mut out;
            assert_eq!(
                wireguard_pmtu_create_v2(ptr::null(), &cfg, &cred, &p, now, o),
                -1
            );
            assert_eq!(call(ptr::null(), &cred, &p, o), -1);
            assert_eq!(call(&cfg, &cred, ptr::null(), o), -1);
            assert_eq!(call(&cfg, &cred, &p, ptr::null_mut()), -1);
            assert_eq!(call(odd(ptr_u8(&cfg)) as *const _, &cred, &p, o), -1);
            assert_eq!(call(&cfg, odd(ptr_u8(&cred)) as *const _, &p, o), -1);
            assert_eq!(call(&cfg, &cred, odd(ptr_u8(&p)) as *const _, o), -1);
            // Alignment of an unexpected credential is checked all the same.
            let echo = config2(1, I);
            assert_eq!(call(&echo, odd(ptr_u8(&cred)) as *const _, &p, o), -1);
            assert_eq!(out, sentinel(), "slot preserved");
            // The slot inside the config, credential and path.
            let mut shared = (cfg, cred, p);
            let before = (raw(&shared.0), raw(&shared.1), raw(&shared.2));
            let (c, k, q): (*mut wgp_config_v2, *mut wgp_credential_v2, *mut wgp_path_v1) =
                (&mut shared.0, &mut shared.1, &mut shared.2);
            for base in [c as *mut u8, k as *mut u8, q as *mut u8] {
                let at = base.add(16 + (8 - (base as usize + 16) % 8) % 8);
                assert_eq!(call(c, k, q, at as *mut *mut wireguard_pmtu_v1), -1);
            }
            // The credential inside the config's declared extension.
            let mut big = vec![0u64; 64];
            let b = big.as_mut_ptr() as *mut u8;
            let mut long = cfg;
            long.hdr.struct_size = 256;
            ptr::write(b as *mut wgp_config_v2, long);
            ptr::write(b.add(160) as *mut wgp_credential_v2, cred);
            assert_eq!(call(b as *const _, b.add(160) as *const _, &p, o), -1);
            assert_eq!((raw(&shared.0), raw(&shared.1), raw(&shared.2)), before);
            assert!(!attached(t));
            // A record tail past the known size: zero accepted, nonzero -2,
            // now with the slot NULL.
            ptr::write_bytes(b.add(120), 0, 136);
            assert_eq!(call(b as *const _, &cred, &p, o), 0);
            wireguard_pmtu_destroy_v1(out);
            *b.add(255) = 1;
            out = sentinel();
            assert_eq!(call(b as *const _, &cred, &p, &mut out), -2);
            assert!(out.is_null());
            tunnel_free(t);
        }
        // Every other v2 record: header and extension variants, version 2.
        let net = Net::silent(&hinted(1, R));
        let ctx = net.a.ctx;
        let now = net.t();
        let lim = open_limits();
        check_v2("status_v2", &status_rec2(), &mut |r| unsafe {
            wireguard_pmtu_status_v2(ctx, now, r as *mut _)
        });
        check_v2("result_v2", &result2(), &mut |r| unsafe {
            wireguard_pmtu_poll_v2(ctx, &lim, now, ptr::null_mut(), 0, r as *mut _)
        });
        let h = wgp_hint_v2 {
            mtu: 1000,
            ..net.report(1000)
        };
        check_v2("hint_v2", &h, &mut |r| unsafe {
            wireguard_pmtu_hint_v2(ctx, r as *const _, ptr::null(), 0, now)
        });
        let c = credential(KEY2);
        check_v2("secondary_v2", &secondary(2, 0, TARGET), &mut |r| unsafe {
            wireguard_pmtu_secondary_v2(ctx, r as *const _, &c, now)
        });
        let u = secondary(2, 0, TARGET);
        check_v2("credential_v2", &c, &mut |r| unsafe {
            wireguard_pmtu_secondary_v2(ctx, &u, r as *const _, now)
        });
        // I/O: src and dst over the result and each other; quote rules.
        let mut res = result2();
        let i = inner(net.a.local);
        let base = &mut res as *mut _ as *mut u8;
        let buf = [0u8; 64];
        unsafe {
            let w = |src: *const u8, sl, dst: *mut u8, dl, r| {
                wireguard_pmtu_write_v2(ctx, src, sl, &i, &lim, now, dst, dl, r)
            };
            assert_eq!(w(base.add(100), 4, ptr::null_mut(), 0, base as *mut _), -1);
            assert_eq!(w(buf.as_ptr(), 64, base.add(108), 8, base as *mut _), -1);
            assert_eq!(
                w(
                    buf.as_ptr(),
                    64,
                    buf.as_ptr() as *mut u8,
                    64,
                    base as *mut _
                ),
                -1
            );
            assert_eq!(w(ptr::null(), 4, ptr::null_mut(), 0, base as *mut _), -1);
            assert_eq!(w(buf.as_ptr(), 64, ptr::null_mut(), 4, base as *mut _), -1);
            assert_eq!(raw(&res), raw(&result2()), "nothing written");
            let q = |q: *const u8, n| wireguard_pmtu_hint_v2(ctx, &h, q, n, now);
            assert_eq!(q(buf.as_ptr(), 0), -1, "non-NULL with length 0");
            assert_eq!(q(ptr::null(), 64), -1, "NULL with a length");
            assert_eq!(q(ptr_u8(&h).add(90), 8), -1, "quote over the hint");
            // The embedded path's size is a memory fact: -1 even with an
            // unsupported version beside it.
            let mut x = rx(&net.a.path, net.b.addr, 64);
            x.candidate_path.hdr.struct_size = 60;
            x.hdr.abi_version = 9;
            let rd = |x: &wgp_rx_v1, r| {
                wireguard_pmtu_read_v2(ctx, buf.as_ptr(), 64, x, &lim, now, ptr::null_mut(), 0, r)
            };
            assert_eq!(rd(&x, &mut res), -1);
            x.candidate_path.hdr.struct_size = 56;
            assert_eq!(rd(&x, &mut res), -2);
            x.hdr.abi_version = 1;
            x.candidate_path.hdr.abi_version = 2;
            assert_eq!(rd(&x, &mut res), -2);
        }
        assert_eq!(raw(&res), raw(&result2()), "nothing written");
    }

    /// [`check_record`] for a version 2 record.
    fn check_v2<T: Copy>(name: &str, record: &T, call: &mut dyn FnMut(*mut u8) -> i32) {
        let known = size_of::<T>();
        let mut run = |size: usize, edit: &dyn Fn(&mut [u8])| {
            let mut v = laid(record, size);
            edit(bytes_of(&mut v));
            call(v.as_mut_ptr() as *mut u8)
        };
        let word =
            |at: usize, v: u32| move |b: &mut [u8]| b[at..at + 4].copy_from_slice(&v.to_ne_bytes());
        let none = |_: &mut [u8]| {};
        for size in [known, known + 8, 1024] {
            let ret = run(size, &none);
            assert!(ret != -1 && ret != -2, "{}: size {} -> {}", name, size, ret);
        }
        for size in [4, known - 1, 1025] {
            assert_eq!(run(size, &none), -1, "{}: size {}", name, size);
        }
        for v in [0, 1, 3, u32::MAX] {
            assert_eq!(run(known, &word(4, v)), -2, "{}: abi {}", name, v);
        }
        for bit in 0..32 {
            assert_eq!(run(known, &word(8, 1 << bit)), -2, "{}: flags", name);
            assert_eq!(run(known, &word(12, 1 << bit)), -2, "{}: reserved", name);
        }
        let at = move |i: usize| move |b: &mut [u8]| b[i] = 0x80;
        assert_eq!(run(known + 8, &at(known)), -2, "{}: tail", name);
        assert_eq!(run(1024, &at(1023)), -2, "{}: tail end", name);
    }

    #[test]
    fn pmtu_ffi_create_v2_error_precedence() {
        // The ordered faults of one R create; any two together give the
        // earlier one's code. C3, C4 and C5 share -10, so their order among
        // themselves has no observable.
        let faults: Vec<(&str, i32, Edit<Create>)> = vec![
            ("memory", -1, edit(|c| c.cfg.hdr.struct_size = 119)),
            ("record", -2, edit(|c| c.path.hdr.abi_version = 9)),
            ("C1", -1, edit(|c| c.cred = None)),
            ("C2", -3, edit(|c| c.cfg.secondary_scope = 3)),
            ("C3", -10, edit(|c| c.cfg.host_features = 7)),
            ("C4", -10, edit(|c| c.s4 = 380)),
            ("C5", -10, edit(|c| c.cfg.policy = 2)),
            ("direct UDP", -10, edit(|c| c.path.qualification_bits &= !1)),
            (
                "qualification",
                -5,
                edit(|c| c.path.qualification_bits &= !2),
            ),
            ("mandatory fit", -6, edit(|c| c.s1 = 500)),
            ("busy", -4, edit(|c| c.busy = true)),
            ("entropy", -9, edit(|c| c.no_entropy = true)),
        ];
        for (i, (first, code, a)) in faults.iter().enumerate() {
            let mut c = Create::of(1, R);
            a(&mut c);
            assert_eq!(c.run(first, i == 0), *code, "{} alone", first);
            for (second, _, b) in &faults[i + 1..] {
                let mut c = Create::of(1, R);
                b(&mut c);
                a(&mut c);
                let label = format!("{} + {}", first, second);
                assert_eq!(c.run(&label, i == 0), *code, "{}", label);
            }
        }
    }

    #[test]
    fn pmtu_ffi_create_v2_policy_matrix() {
        // Contract section 9.4a, the C table. (policy, tier, result).
        for (policy, tier, want) in [
            (0, 0, 1),
            (0, R, 1),
            (0, I, 1),
            (1, 0, 0),
            (1, R, 0),
            (1, I, 0),
            (2, 0, 0),
            (2, R, -10),
            (2, I, -10),
        ] {
            let c = Create::of(policy, tier);
            assert_eq!(
                c.run("matrix", false),
                want,
                "policy {} tier {}",
                policy,
                tier
            );
        }
        // Disabled validates as preferred would: one row per rule.
        let faults: [(u32, i32, Edit<Create>); 5] = [
            (R, -1, edit(|c| c.cred = None)),
            (R, -3, edit(|c| c.cred.as_mut().unwrap().secret = [0; 32])),
            (I, -3, edit(|c| c.cfg.target_address = v4([224, 0, 0, 1]))),
            (I, -10, edit(|c| c.cfg.host_features = 7)),
            (R, -10, edit(|c| c.s4 = 1064)),
        ];
        for (tier, code, e) in &faults {
            let mut c = Create::of(0, *tier);
            e(&mut c);
            assert_eq!(c.run("disabled fault", false), *code);
        }
        // Nothing is attached or kept: legacy operation, no claim filter.
        let (ka, kb) = (keys(), keys());
        let t = plain_tunnel(&ka, &kb, 7);
        let p = path(10, 100, 1472);
        let (ret, out) = create2(t, &config2(0, R), &needs(R), &p, 1_000);
        assert_eq!((ret, out), (1, ptr::null_mut()));
        assert!(!attached(t));
        assert_eq!(legacy_write(t).0, 1);
        // A later preferred create on the same tunnel starts clean.
        let (ret, out) = create2(t, &config2(1, 0), &None, &p, 1_000);
        assert_eq!(ret, 0);
        unsafe {
            assert_eq!(seams::owner(out, |o| o.held_key()), None);
            wireguard_pmtu_destroy_v1(out);
            tunnel_free(t);
        }
    }

    #[test]
    fn pmtu_ffi_target_routed_feature_required() {
        for tier in [I, R] {
            let mut c = Create::of(1, tier);
            c.cfg.host_features = 7;
            assert_eq!(c.run("unrouted", false), -10);
        }
        // Without the assertion at create no later target can be set, and
        // nothing changes; clearing a credential stays a value error.
        let mut net = Net::silent(&config2(1, 0));
        let print = net.fingerprint(A);
        assert_eq!(net.update2(&secondary(1, I, TARGET), &None), -10);
        let c = Some(credential(KEY));
        assert_eq!(net.update2(&secondary(3, R, TARGET), &c), -10);
        assert_eq!(net.update2(&secondary(4, 0, TARGET), &None), -3);
        assert_eq!(net.fingerprint(A), print);
        // With it, a context without a secondary accepts one later.
        let routed = wgp_config_v2 {
            host_features: 15,
            ..config2(1, 0)
        };
        let mut net = Net::silent(&routed);
        assert_eq!(net.update2(&secondary(1, I, TARGET), &None), 0);
        assert_eq!(net.status2().secondary_scope_asserted, 1);
        // The assertion is no evidence: nothing is ready or confirmed.
        let s = net.status2();
        assert_eq!((s.secondary_outcome, s.confirmed_u, s.tier), (0, 0, 1));
    }

    // ------------------------------------------------------- updates

    /// A routed preferred context with `tier` configured.
    fn routed(tier: u32) -> wgp_config_v2 {
        wgp_config_v2 {
            host_features: 15,
            ..config2(1, tier)
        }
    }

    #[test]
    fn pmtu_ffi_secondary_v2_mask_rules() {
        let k = || Some(credential(KEY2));
        for tier in [0, I, R] {
            // (mask, new tier, credential, result)
            let rows: Vec<(u32, u32, Option<wgp_credential_v2>, i32)> = vec![
                (0, 0, None, -3),
                (1, I, None, 0),
                (1, R, None, -3),
                (1, I, k(), -1),
                (2, 0, None, -1),
                (2, 0, k(), if tier == R { 0 } else { -3 }),
                (3, R, k(), 0),
                (3, I, k(), -3),
                (3, R, None, -1),
                (4, 0, None, if tier == 0 { -3 } else { 0 }),
                (4, 0, k(), -1),
                (5, I, None, -3),
                (6, 0, k(), -3),
                (7, R, k(), -3),
                (8, 0, None, -2),
                (1 << 31, 0, None, -2),
            ];
            for (mask, new, cred, want) in rows {
                let mut net = Net::silent(&routed(tier));
                let print = net.fingerprint(A);
                let ret = net.update2(&secondary(mask, new, OTHER), &cred);
                let label = format!("configured {} mask {} new {}", tier, mask, new);
                assert_eq!(ret, want, "{}", label);
                assert_eq!(net.fingerprint(A) == print, want != 0, "{}", label);
            }
        }
        // Fields outside the mask are zero; fields inside obey C2.
        let mut net = Net::silent(&routed(R));
        let print = net.fingerprint(A);
        let outside: [Edit<wgp_secondary_v2>; 6] = [
            edit_u(|u| u.secondary_tier = R),
            edit_u(|u| u.secondary_scope = 1),
            edit_u(|u| u.inner_family = 4),
            edit_u(|u| u.target_port = 1),
            edit_u(|u| u.target_address[3] = 1),
            edit_u(|u| u.source_address[15] = 1),
        ];
        for e in &outside {
            for (mask, cred) in [(2, k()), (4, None)] {
                let mut u = secondary(mask, 0, OTHER);
                e(&mut u);
                assert_eq!(net.update2(&u, &cred), -3, "mask {}", mask);
            }
        }
        let mut inside: Vec<Edit<wgp_secondary_v2>> = vec![
            edit_u(|u| u.secondary_tier = 0),
            edit_u(|u| u.secondary_tier = 1),
            edit_u(|u| u.secondary_tier = 4),
            edit_u(|u| u.secondary_scope = 0),
            edit_u(|u| u.secondary_scope = 3),
            edit_u(|u| u.inner_family = 0),
            edit_u(|u| u.target_port = 0),
            edit_u(|u| u.target_port = 65536),
            edit_u(|u| u.target_address[4] = 1),
            edit_u(|u| u.source_address = u.target_address),
        ];
        for (family, a) in refused_addresses() {
            if family == 4 {
                inside.push(edit_u(move |u| u.target_address = a));
            }
        }
        for e in &inside {
            let mut u = secondary(3, R, OTHER);
            e(&mut u);
            assert_eq!(net.update2(&u, &k()), -3, "{:?}", u);
        }
        for bad in [(0, KEY2.1), (8, [0; 32])] {
            let c = Some(credential(bad));
            assert_eq!(net.update2(&secondary(3, R, OTHER), &c), -3);
            assert_eq!(net.update2(&secondary(2, 0, OTHER), &c), -3);
        }
        let mut u = secondary(3, R, OTHER);
        u.reserved[2] = 1;
        assert_eq!(net.update2(&u, &k()), -2);
        assert_eq!(net.fingerprint(A), print, "nothing changed");
    }

    #[test]
    fn pmtu_ffi_secondary_v2_policy_matrix() {
        let k = || Some(credential(KEY2));
        // Required: any mask enabling a tier is -10, the mask-4 row -3.
        let required = wgp_config_v2 {
            host_features: 15,
            ..config2(2, 0)
        };
        let mut net = Net::v2(&required);
        let print = net.fingerprint(A);
        assert_eq!(net.update2(&secondary(1, I, TARGET), &None), -10);
        assert_eq!(net.update2(&secondary(3, R, TARGET), &k()), -10);
        assert_eq!(net.update2(&secondary(2, 0, TARGET), &k()), -10);
        assert_eq!(net.update2(&secondary(4, 0, TARGET), &None), -3);
        assert_eq!(net.fingerprint(A), print);
        // Preferred: each valid update is one committed change of E.
        for (tier, mask, new, cred) in [
            (0, 1, I, None),
            (0, 3, R, k()),
            (I, 1, I, None),
            (I, 3, R, k()),
            (R, 1, I, None),
            (R, 2, 0, k()),
            (R, 3, R, k()),
            (I, 4, 0, None),
            (R, 4, 0, None),
        ] {
            let mut net = Net::silent(&routed(tier));
            let before = net.status2();
            assert_eq!(net.update2(&secondary(mask, new, OTHER), &cred), 0);
            let s = net.status2();
            let label = format!("tier {} mask {}", tier, mask);
            assert_eq!((s.tier, s.state), (1, 1), "{}", label);
            assert_eq!(
                s.secondary_generation.get(),
                before.secondary_generation.get() + 1,
                "{}",
                label
            );
            assert_eq!(
                s.evidence_generation.get(),
                before.evidence_generation.get() + 1,
                "{}",
                label
            );
            assert_eq!(
                s.secondary_scope_asserted,
                u32::from(mask != 4),
                "{}",
                label
            );
        }
        // Preferred without a secondary: nothing to disable.
        let mut net = Net::silent(&routed(0));
        let print = net.fingerprint(A);
        assert_eq!(net.update2(&secondary(4, 0, TARGET), &None), -3);
        assert_eq!(net.fingerprint(A), print);
    }

    const SECONDARY: u32 = 512;

    fn is_secondary(r: &wgp_result_v1, _: &[u8]) -> bool {
        r.event_flags & SECONDARY != 0
    }

    /// The state one committed update leaves (section 9.4b).
    fn assert_updated(n: &mut Net, before: &wgp_status_v2, reason: u32, what: &str) {
        let s = n.status2();
        assert_eq!(
            (s.tier, s.state, s.reason),
            (1, 1, reason),
            "{}: {:?}",
            what,
            s
        );
        let gens = |s: &wgp_status_v2| (s.secondary_generation.get(), s.evidence_generation.get());
        let (sg, eg) = gens(before);
        assert_eq!(gens(&s), (sg + 1, eg + 1), "{}: one of each", what);
        assert_eq!((s.confirmed_u, s.evidence_scope), (0, 0), "{}", what);
        assert!(s.operational_u != 0, "{}", what);
        if before.operational_u != 0 {
            assert!(
                s.operational_u <= before.operational_u,
                "{}: never raised",
                what
            );
        }
        assert_eq!(s.secondary_outcome, 0, "{}: configured, not selected", what);
        assert!(
            s.activation_deadline_ms.get() != 0,
            "{}: a live demand",
            what
        );
    }

    /// From an update on: the time of A's first CAP_REQ. No secondary output
    /// precedes E's terminal failure, which `then` (tier, state) follows.
    fn e_first(n: &mut Net, then: (u32, u32), what: &str) -> u64 {
        n.drop = silent_e;
        let mut first = None;
        let ended = n.run2(140_000, false, |n| {
            let caps = n
                .outputs
                .iter()
                .filter(|o| o.0 == A && o.1 == 160 && o.2 & 512 == 0);
            if first.is_none() && caps.count() > 0 {
                first = Some(n.now);
            }
            let s = n.status2();
            let early = s.tier == 1 && n.outputs.iter().any(|o| o.0 == A && o.2 & 512 != 0);
            assert!(!early, "{}: secondary work before E failed", what);
            (s.tier, s.state) == then
        });
        assert!(ended, "{}: {:?}", what, n.status2());
        let caps = n
            .outputs
            .iter()
            .filter(|o| o.0 == A && o.1 == 160 && o.2 & 512 == 0);
        assert!(caps.count() >= 3, "{}: E's three attempts first", what);
        first.expect("a CAP_REQ")
    }

    /// An E-confirmed pair with A's candidate 1472 returned and held.
    fn e_candidate(cfg: &wgp_config_v2) -> (Net, wgp_result_v1, Vec<u8>) {
        let mut n = Net::v2(cfg);
        let pkt = n.app(A, 200);
        n.send_app(A, &pkt);
        let (r, probe) = n.hold(false, |_, b| b.len() == 1472);
        let s = n.status2();
        assert_eq!((s.tier, s.state, s.confirmed_u), (1, 3, 1200), "E Search");
        (n, r, probe)
    }

    #[test]
    fn pmtu_ffi_secondary_v2_update_effects() {
        su1_e_active_enable();
        su2_e_active_change();
        su3_selected_pending_change();
        su3r_mask3_one_transition();
        su4_selected_disable();
        su5_unselected_disable();
        su6_rejected_atomic();
        su7_error_retry_anchor();
        ct2_reduced_cap_carried();
        ct3_second_update_no_raise();
        ct7a_local_bound_then_update_1000();
        ct7b_below_floor_unavailable();
    }

    fn su1_e_active_enable() {
        // The candidate is fully Sent and B's answer is still under way.
        let (mut n, r, probe) = e_candidate(&routed(0));
        assert_eq!(n.sent(A, &r, probe.len()), 0);
        assert_eq!(n.read(B, &probe).0, 1);
        let (ra, ack) = n.take_len(B, 136).expect("B's ACK");
        assert_eq!(n.sent(B, &ra, ack.len()), 0);
        let before = n.status2();
        assert_eq!(n.update2(&secondary(1, I, TARGET), &None), 0);
        assert_updated(&mut n, &before, 23, "su1");
        assert_eq!(n.sent(A, &r, probe.len()), -7, "su1: retired");
        let (ret, x, _) = n.read(A, &ack);
        assert_eq!((ret, x.input_consumed), (1, 1), "su1: the old ACK");
        let s = n.status2();
        assert_eq!((s.confirmed_u, s.state), (0, 1), "su1: no evidence from it");
        n.settle();
        assert!(n.a.canceled.is_empty(), "su1: no kind 6 for a Sent request");
        e_first(&mut n, (I, 1), "su1");
        // Held unsent instead: one kind 6 with the update's reason, first.
        let (mut n, r, probe) = e_candidate(&routed(0));
        let before = n.status2();
        assert_eq!(n.update2(&secondary(1, I, TARGET), &None), 0);
        assert_eq!(n.sent(A, &r, probe.len()), -7, "su1: canceled");
        let (ret, c, _) = n.poll(A);
        assert_eq!((ret, c.kind, c.reason), (0, 6, 23));
        assert_eq!(c.handle.get(), r.handle.get());
        assert_updated(&mut n, &before, 23, "su1 unsent");
        n.settle();
        assert!(n.a.canceled.is_empty(), "su1: exactly one");
    }

    fn su2_e_active_change() {
        for (mask, reason) in [(2, 24), (3, 23)] {
            let mut n = Net::v2(&routed(R));
            let pkt = n.app(A, 200);
            n.send_app(A, &pkt);
            assert!(n.run2(60_000, false, |n| n.status2().state == 4));
            let before = n.status2();
            assert_eq!((before.tier, before.confirmed_u), (1, 1472));
            let held = |n: &Net| unsafe { seams::owner(n.a.ctx, |o| o.held_key()) };
            assert_eq!(held(&n), Some(7));
            let c = Some(credential(KEY2));
            n.drop = silent_e;
            assert_eq!(n.update2(&secondary(mask, R, OTHER), &c), 0);
            assert_updated(&mut n, &before, reason, "su2");
            assert_eq!(held(&n), Some(8), "su2: key 7 dropped");
            n.settle();
            assert!(n.a.canceled.is_empty(), "su2: nothing was pending");
            e_first(&mut n, (R, 1), "su2");
        }
    }

    /// SU-3 and SU-3R: a selected secondary's Base request is fully Sent
    /// when its target changes.
    fn selected_change(tier: u32, mask: u32, cred: Option<wgp_credential_v2>, what: &str) {
        let mut n = Net::silent(&routed(tier));
        let (r, request) = n.hold(true, |r, b| is_secondary(r, b) && b.len() == 1200);
        assert_eq!(n.status2().tier, tier);
        assert_eq!(n.sent(A, &r, request.len()), 0);
        let q = n.asked(&request);
        assert_eq!(q[16..20], TARGET);
        let (early, late) = (n.sealed(&answer_of(&q)), n.sealed(&answer_of(&q)));
        n.dispositions.clear();
        let before = n.status2();
        assert_eq!(n.update2(&secondary(mask, tier, OTHER), &cred), 0);
        assert_updated(&mut n, &before, 23, what);
        assert_eq!(n.sent(A, &r, request.len()), -7, "{}: retired", what);
        // Its exact reply is claimed as stale and is no evidence.
        assert_eq!(n.read(A, &early).0, 1);
        assert_eq!(n.dispositions, [4], "{}", what);
        let s = n.status2();
        assert_eq!((s.tier, s.state, s.confirmed_u), (1, 1, 0), "{}", what);
        assert_eq!(
            s.evidence_generation.get(),
            before.evidence_generation.get() + 1
        );
        n.settle();
        assert!(n.a.canceled.is_empty(), "{}: no kind 6", what);
        e_first(&mut n, (tier, 1), what);
        // Readiness, at its own size, to the new target.
        let (r, ready) = n.hold(false, is_secondary);
        assert_eq!(ready.len(), if tier == I { 96 } else { 208 }, "{}", what);
        assert_eq!(n.sent(A, &r, ready.len()), 0);
        let q = n.asked(&ready);
        assert_eq!(q[16..20], OTHER, "{}: the new target", what);
        if tier == R {
            assert!(
                Service::new(KEY2.0, &KEY2.1).reply(&q).is_some(),
                "the new key"
            );
            assert!(
                Service::new(KEY.0, &KEY.1).reply(&q).is_none(),
                "not the old"
            );
        }
        // The replaced epoch's window has passed: its other reply is ordinary.
        let (ret, x, _) = n.read(A, &late);
        assert_eq!((ret, x.kind), (0, 2), "{}: ordinary traffic", what);
    }

    fn su3_selected_pending_change() {
        selected_change(I, 1, None, "su3");
    }

    fn su3r_mask3_one_transition() {
        selected_change(R, 3, Some(credential(KEY2)), "su3r");
    }

    fn su4_selected_disable() {
        for tier in [I, R] {
            let mut n = Net::silent(&routed(tier));
            // The search upward needs ordinary traffic after the lease.
            assert!(n.run2(60_000, true, |n| n.status2().confirmed_u == 1200));
            let pkt = n.app(A, 100);
            n.send_app(A, &pkt);
            let (r, request) = n.hold(true, |r, b| is_secondary(r, b) && b.len() == 1472);
            assert_eq!(n.sent(A, &r, request.len()), 0);
            let q = n.asked(&request);
            let before = n.status2();
            assert_eq!(
                (before.tier, before.state, before.confirmed_u),
                (tier, 3, 1200)
            );
            // B's own discovery lets it send the full-size reply in time.
            let now = n.now;
            while n.status(B).confirmed_u < 1472 {
                let pkt = n.app(B, 100);
                n.send_app(B, &pkt);
                n.settle();
                n.advance(100);
                assert!(n.now < now + 10_000);
            }
            let reply = n.sealed(&answer_of(&q));
            n.dispositions.clear();
            let before = n.status2();
            assert_eq!(n.update2(&secondary(4, 0, TARGET), &None), 0);
            assert_updated(&mut n, &before, 1, "su4");
            assert_eq!(n.status2().secondary_scope_asserted, 0);
            assert_eq!(n.sent(A, &r, request.len()), -7);
            let (ret, x, inner) = n.read(A, &reply);
            assert_eq!((ret, x.kind), (0, 2), "su4: ordinary at once");
            assert_eq!(inner, answer_of(&q));
            assert!(n.dispositions.is_empty());
            assert_eq!(n.status2().confirmed_u, 0);
            n.settle();
            assert!(n.a.canceled.is_empty(), "su4: no kind 6");
            e_first(&mut n, (0, 6), "su4");
            assert!(n.outputs.iter().all(|o| o.2 & SECONDARY == 0));
        }
    }

    fn su5_unselected_disable() {
        let (mut n, r, probe) = e_candidate(&routed(I));
        let before = n.status2();
        assert_eq!(n.update2(&secondary(4, 0, TARGET), &None), 0);
        assert_eq!(n.sent(A, &r, probe.len()), -7);
        let (ret, c, _) = n.poll(A);
        assert_eq!((ret, c.kind, c.reason), (0, 6, 1));
        assert_eq!(c.handle.get(), r.handle.get());
        assert_updated(&mut n, &before, 1, "su5");
        e_first(&mut n, (0, 6), "su5");
        assert!(n.a.canceled.is_empty(), "su5: exactly one");
        assert!(n.outputs.iter().all(|o| o.2 & SECONDARY == 0));
    }

    fn su6_rejected_atomic() {
        for tier in [I, R] {
            let mut n = Net::silent(&routed(tier));
            let (r, request) = n.hold(true, |r, b| is_secondary(r, b) && b.len() == 1200);
            // In this order: a status call may move the owner's wakeup, which
            // follows WireGuard's own clock.
            let before = raw(&n.status2());
            let print = n.fingerprint(A);
            let good = match tier {
                R => (secondary(3, R, OTHER), Some(credential(KEY2))),
                _ => (secondary(1, I, OTHER), None),
            };
            let without = secondary(1, R, OTHER);
            assert_eq!(n.update2(&without, &None), -3);
            assert_eq!(n.update2(&secondary(5, I, OTHER), &None), -3);
            // An otherwise valid update one millisecond in the past.
            let past = wgp_u64::new(n.now - 1);
            let ret =
                unsafe { wireguard_pmtu_secondary_v2(n.a.ctx, &good.0, opt_ptr(&good.1), past) };
            assert_eq!(ret, -3);
            assert_eq!(n.fingerprint(A), print, "su6");
            assert_eq!(raw(&n.status2()), before, "su6: the clock did not move");
            // The held request is still the live one: Sent, answered, evidence.
            assert_eq!(n.sent(A, &r, request.len()), 0);
            let q = n.asked(&request);
            let reply = n.sealed(&answer_of(&q));
            n.dispositions.clear();
            assert_eq!(n.read(A, &reply).0, 1);
            assert_eq!(n.dispositions, [1]);
            assert_eq!(n.status2().confirmed_u, 1200);
        }
    }

    fn su7_error_retry_anchor() {
        let mut n = Net::silent(&routed(I));
        assert!(n.run2(120_000, false, |n| n.status2().state == 6));
        let before = n.status2();
        assert_eq!((before.reason, before.secondary_outcome), (22, 3));
        assert_eq!(before.operational_u, 0);
        let retry = before.next_deadline_ms.get();
        assert!(retry > n.now);
        n.advance(2_000);
        assert_eq!(n.update2(&secondary(1, I, OTHER), &None), 0);
        assert_updated(&mut n, &before, 23, "su7");
        assert!(n.status2().operational_u <= 1200);
        let first = e_first(&mut n, (I, 1), "su7");
        assert!(first >= retry, "su7: {} before {}", first, retry);
    }

    /// CT-1: E failed to L at 1200 (fallback 1300), then a Matched report of
    /// MTU 1128 lowered L to 1096. Also the retry time.
    fn ct1() -> (Net, u64) {
        let cfg = wgp_config_v2 {
            fallback_u: 1300,
            host_features: 15,
            ..hinted(1, 0)
        };
        let mut n = Net::silent(&cfg);
        assert!(n.run2(60_000, false, |n| n.status2().tier == 4));
        let s = n.status2();
        assert_eq!((s.state, s.operational_u), (7, 1200), "CT-0");
        let retry = s.next_deadline_ms.get();
        let sent = n.data_sent(A, 1168);
        assert_eq!(sent.len(), 1200);
        n.advance(500);
        let h = n.report(1128);
        assert_eq!(n.hint2(&h, &sent[..64]), 0);
        let s = n.status2();
        assert_eq!((s.state, s.tier, s.operational_u), (7, 4, 1096), "CT-1");
        assert_eq!((s.l_hint_cap_u, s.value_flags2 & 64), (1096, 64));
        assert_eq!((s.os_hint_u, s.os_hint_grade), (1100, 1));
        (n, retry)
    }

    fn ct2_reduced_cap_carried() {
        let (mut n, retry) = ct1();
        n.advance(1_000);
        let before = n.status2();
        assert_eq!(n.update2(&secondary(1, I, TARGET), &None), 0);
        assert_updated(&mut n, &before, 23, "ct2");
        assert_eq!(n.status2().operational_u, 1096, "CT-2: not 1200");
        let first = e_first(&mut n, (I, 1), "ct2");
        assert!(first >= retry, "ct2: {} before {}", first, retry);
    }

    fn ct3_second_update_no_raise() {
        let (mut n, _) = ct1();
        for target in [TARGET, OTHER] {
            n.advance(1_000);
            let before = n.status2();
            assert_eq!(n.update2(&secondary(1, I, target), &None), 0);
            assert_updated(&mut n, &before, 23, "ct3");
            assert_eq!(n.status2().operational_u, 1096, "CT-3");
        }
        // CT-3b: carried across E and I to L again.
        e_first(&mut n, (I, 1), "ct3");
        assert_eq!(n.status2().operational_u, 1096);
        assert!(n.run2(60_000, false, |n| n.status2().tier == 4));
        let s = n.status2();
        assert_eq!((s.operational_u, s.l_hint_cap_u), (1096, 1096), "CT-3b");
    }

    /// A numeric local refusal of A's next ordinary output.
    fn local_bound(n: &mut Net, limit: u32) {
        let (r, _) = n.data(A, 900);
        assert_eq!(n.refuse_numeric(A, &r, limit), 0);
    }

    fn ct7a_local_bound_then_update_1000() {
        let (mut n, _) = ct1();
        local_bound(&mut n, 1000);
        let before = n.status2();
        assert_eq!((before.tier, before.operational_u), (4, 1000), "CT-7a");
        assert_eq!((before.local_bound_u, before.l_hint_cap_u), (1000, 1096));
        assert_eq!(n.update2(&secondary(1, I, TARGET), &None), 0);
        n.a.canceled.clear();
        assert_updated(&mut n, &before, 23, "ct7a");
        let s = n.status2();
        assert_eq!((s.operational_u, s.value_flags & 1), (1000, 1), "CT-7a'");
        assert_eq!((s.l_hint_cap_u, s.value_flags2 & 64), (1096, 64));
    }

    fn ct7b_below_floor_unavailable() {
        let (mut n, _) = ct1();
        local_bound(&mut n, 500);
        let before = n.status2();
        assert_eq!((before.state, before.operational_u), (6, 0), "CT-7b");
        assert_eq!(n.update2(&secondary(1, I, TARGET), &None), 0);
        let s = n.status2();
        assert_eq!((s.state, s.tier, s.reason), (6, 1, 9), "CT-7b'");
        assert_eq!((s.operational_u, s.value_flags & 1), (0, 0));
        assert_eq!(
            s.secondary_generation.get(),
            before.secondary_generation.get() + 1
        );
        assert_eq!(
            s.evidence_generation.get(),
            before.evidence_generation.get() + 1
        );
        assert_eq!(unsafe { seams::owner(n.a.ctx, |o| o.recovery_cap()) }, 500);
    }

    #[test]
    fn pmtu_ffi_secondary_v2_time_limit() {
        // A fresh demand is anchored at now and lasts 9T = 144000: it fits at
        // MAX-144000 and not one millisecond later.
        for (n0, want) in [(u64::MAX - 144_000, 0), (u64::MAX - 143_999, -11)] {
            let mut n = Net::v2_at(&routed(I), n0 - 116_000);
            n.drop = silent_e;
            let pkt = n.app(A, 200);
            n.send_app(A, &pkt);
            assert!(n.run2(100_000, false, |n| n.status2().state == 6));
            let before = n.status2();
            assert!(before.next_deadline_ms.get() <= n0);
            n.advance(n0 - n.now);
            assert_eq!(n.update2(&secondary(1, I, OTHER), &None), want, "at {}", n0);
            let s = n.status2();
            // The configuration and both generations stay committed.
            assert_eq!(
                s.secondary_generation.get(),
                before.secondary_generation.get() + 1
            );
            assert_eq!(
                s.evidence_generation.get(),
                before.evidence_generation.get() + 1
            );
            match want {
                0 => assert_eq!((s.state, s.tier), (1, 1)),
                _ => assert_eq!((s.state, s.operational_u, s.confirmed_u), (6, 0, 0)),
            }
            assert_eq!(s.reason, 23);
        }
    }

    // --------------------------------------------- update precedence, atomicity

    #[test]
    fn pmtu_ffi_secondary_v2_error_precedence() {
        const FAULTS: [(&str, i32); 11] = [
            ("memory", -1),
            ("unknown mask bit", -2),
            ("U1 credential presence", -1),
            ("U2 feature", -10),
            ("U3 required", -10),
            ("U4 fields", -3),
            ("U5 size", -10),
            ("U6 clock", -3),
            ("U7 stopped", -11),
            ("U7 generation", -4),
            ("U7 nonce", -9),
        ];
        // A U4 fault already seen while the fields are read.
        const ENCODING: usize = FAULTS.len();
        // An otherwise valid mask 3 on a context without a secondary.
        let run = |faults: &[usize]| {
            let has = |i: usize| faults.contains(&i);
            install(&Arc::new(Accounting::with_manual_clock(1_000)));
            let (ka, kb) = (keys(), keys());
            let t = match has(6) {
                true => awg_tunnel(&ka, &kb, 7, &t6_awg(0, 0, 380)),
                false => plain_tunnel(&ka, &kb, 7),
            };
            let cfg = wgp_config_v2 {
                host_features: if has(3) { 7 } else { 15 },
                ..config2(if has(4) { 2 } else { 1 }, 0)
            };
            let (ret, ctx) = create2(t, &cfg, &None, &path(10, 100, 1472), 1_000);
            assert_eq!(ret, 0);
            let mut u = secondary(3, R, TARGET);
            let mut c = Some(credential(KEY));
            if has(0) {
                u.hdr.struct_size = 79;
            }
            if has(1) {
                u.update_mask |= 8;
            }
            if has(2) {
                c = None;
            }
            if has(5) {
                u.target_address = v4([239, 1, 2, 3]);
            }
            if has(ENCODING) {
                u.secondary_scope = 9;
            }
            unsafe {
                seams::owner(ctx, |o| {
                    if has(8) {
                        o.set_entropy(Box::new(FailingEntropy));
                        o.stop_for_test();
                    }
                    if has(9) {
                        o.set_controller_counter("evidence", u64::MAX);
                    }
                    if has(10) {
                        o.set_entropy(Box::new(FailingEntropy));
                    }
                });
                let print = seams::owner(ctx, |o| o.fingerprint());
                let now = wgp_u64::new(if has(7) { 999 } else { 1_000 });
                let ret = wireguard_pmtu_secondary_v2(ctx, &u, opt_ptr(&c), now);
                let same = seams::owner(ctx, |o| o.fingerprint()) == print;
                assert_eq!(same, ret != 0, "{:?}", faults);
                wireguard_pmtu_destroy_v1(ctx);
                tunnel_free(t);
                ret
            }
        };
        assert_eq!(run(&[]), 0);
        for (i, (first, code)) in FAULTS.iter().enumerate() {
            assert_eq!(run(&[i]), *code, "{} alone", first);
            for (j, (second, _)) in FAULTS.iter().enumerate().skip(i + 1) {
                assert_eq!(run(&[i, j]), *code, "{} + {}", first, second);
            }
            if i != 5 {
                let want = if i < 5 { *code } else { -3 };
                assert_eq!(run(&[i, ENCODING]), want, "{} + scope 9", first);
            }
        }
        assert_eq!(run(&[ENCODING]), -3);
    }

    #[test]
    fn pmtu_ffi_secondary_v2_atomic_failure() {
        // Every refusal after the fields were valid leaves the live secondary,
        // its credential, its held request and both generations alone.
        type Arm = fn(&mut crate::pmtu::owner::Owner);
        let arms: [(i32, Arm); 4] = [
            (-4, |o| o.set_controller_counter("secondary", u64::MAX)),
            (-4, |o| o.set_controller_counter("evidence", u64::MAX)),
            (-9, |o| o.set_entropy(Box::new(FailingEntropy))),
            (-11, |o| o.stop_for_test()),
        ];
        for (code, arm) in arms {
            let mut n = Net::silent(&routed(R));
            let (_, _) = n.hold(true, |r, b| is_secondary(r, b) && b.len() == 1200);
            unsafe { seams::owner(n.a.ctx, arm) };
            let print = n.fingerprint(A);
            let c = Some(credential(KEY2));
            for (u, c) in [
                (secondary(2, 0, TARGET), &c),
                (secondary(3, R, OTHER), &c),
                (secondary(1, I, OTHER), &None),
            ] {
                assert_eq!(n.update2(&u, c), code, "mask {}", u.update_mask);
                assert_eq!(n.fingerprint(A), print, "code {}", code);
            }
            let held = unsafe { seams::owner(n.a.ctx, |o| o.held_key()) };
            assert_eq!(held, Some(7));
        }
    }

    /// Entropy with `left` draws; the first one takes `late` of Noise's time.
    struct Draws {
        left: usize,
        late: Duration,
    }
    impl crate::noise::pmtu_control::ControlEntropy for Draws {
        fn fill(&mut self, b: &mut [u8]) -> Result<(), crate::noise::pmtu_control::EntropyFailure> {
            #[cfg(feature = "mock-instant")]
            mock_instant::thread_local::MockClock::advance(std::mem::take(&mut self.late));
            self.left = self
                .left
                .checked_sub(1)
                .ok_or(crate::noise::pmtu_control::EntropyFailure)?;
            crate::noise::pmtu_control::OsEntropy.fill(b)?;
            b[0] |= 1; // never the identifier 0, which is drawn again
            Ok(())
        }
    }

    /// A's tunnel itself, for what no owner call may do.
    fn noise<R>(n: &Net, f: impl FnOnce(&mut crate::noise::Tunn) -> R) -> R {
        f(&mut unsafe { &*n.a.tunnel }.lock())
    }

    /// Everything a refusal must leave alone, read without a public call:
    /// the owner, and Noise's session, wakeup, counters and armed demands.
    fn untouched(n: &mut Net) -> String {
        let owner = n.fingerprint(A);
        noise(n, |t| {
            #[cfg(feature = "mock-instant")]
            let armed = format!("{:?} {:?}", t.timer_demand_state(), t.pmtu_timer_wakeup());
            #[cfg(not(feature = "mock-instant"))]
            let armed = "";
            format!(
                "{} {:?} {:?} {}",
                owner,
                t.pmtu_current_session(),
                (t.stats().1, t.stats().2),
                armed
            )
        })
    }

    fn arm(n: &Net, f: impl FnOnce(&mut crate::pmtu::owner::Owner)) {
        unsafe { seams::owner(n.a.ctx, f) }
    }

    /// An entry `delay` ms after A's last call: the bumps it makes itself,
    /// and whether it relays a session change.
    struct Entry {
        what: &'static str,
        delay: u64,
        bumps: u64,
        session: bool,
        make: fn(u32) -> Net,
    }

    /// A's session confirmed by E's own evidence, so that nothing selects.
    #[cfg(feature = "mock-instant")]
    fn on_e(tier: u32) -> Net {
        let mut n = Net::v2(&routed(tier));
        let pkt = n.app(A, 200);
        n.send_app(A, &pkt);
        assert!(n.run_until(60_000, 50, |n| n.status2().confirmed_u > 0));
        n
    }

    fn silent_e_now(tier: u32) -> Net {
        Net::silent(&routed(tier))
    }

    fn entries() -> Vec<Entry> {
        let e = |what, delay, bumps, session, make| Entry {
            what,
            delay,
            bumps,
            session,
            make,
        };
        vec![
            e("nothing due", 0, 0, false, silent_e_now as fn(u32) -> Net),
            e("a request's deadline", 16_000, 0, false, silent_e_now),
            e("a selection", 170_000, 1, false, silent_e_now),
            #[cfg(feature = "mock-instant")]
            e("a session's end", 200_000, 1, true, on_e),
            #[cfg(feature = "mock-instant")]
            e(
                "a session's end and a selection",
                200_000,
                2,
                true,
                silent_e_now,
            ),
        ]
    }

    #[test]
    fn pmtu_ffi_secondary_v2_reserves_exactly_what_its_entry_spends() {
        for entry in entries() {
            for (tier, mask) in [(I, 1), (I, 4), (R, 2), (R, 3), (R, 4)] {
                let what = format!("{}, tier {} mask {}", entry.what, tier, mask);
                let new = if mask & 1 != 0 { tier } else { 0 };
                let (u, c) = (
                    secondary(mask, new, OTHER),
                    (mask & 2 != 0).then(|| credential(KEY2)),
                );
                let start = || {
                    let mut n = (entry.make)(tier);
                    n.advance(entry.delay);
                    n
                };
                let spent = entry.bumps + 1;
                // With room to spare: what this update really spends.
                let mut n = start();
                arm(&n, |o| o.set_controller_counter("evidence", 1_000));
                let session = noise(&n, |t| t.pmtu_current_session());
                assert!(session.is_some(), "{}", what);
                assert_eq!(n.update2(&u, &c), 0, "{}", what);
                assert_eq!(
                    n.status2().evidence_generation.get(),
                    1_000 + spent,
                    "{}",
                    what
                );
                let after = noise(&n, |t| t.pmtu_current_session());
                assert_eq!(after != session, entry.session, "{}", what);
                // Exactly that much room is enough.
                for spare in [0, 1] {
                    let mut n = start();
                    arm(&n, |o| {
                        o.set_controller_counter("evidence", u64::MAX - spent - spare)
                    });
                    assert_eq!(n.update2(&u, &c), 0, "{}, {} to spare", what, spare);
                    let s = n.status2();
                    assert_eq!(s.evidence_generation.get(), u64::MAX - spare, "{}", what);
                    assert_eq!(noise(&n, |t| t.pmtu_current_session()), after, "{}", what);
                }
                // One less is refused before anything moved, and the same
                // call then spends the same with room again.
                for short in 1..=spent {
                    let mut n = start();
                    arm(&n, |o| {
                        o.set_controller_counter("evidence", u64::MAX - spent + short)
                    });
                    let was = untouched(&mut n);
                    assert_eq!(n.update2(&u, &c), -4, "{}, {} short", what, short);
                    assert_eq!(untouched(&mut n), was, "{}, {} short", what, short);
                    arm(&n, |o| o.set_controller_counter("evidence", 1_000));
                    assert_eq!(n.update2(&u, &c), 0, "{}", what);
                    assert_eq!(
                        n.status2().evidence_generation.get(),
                        1_000 + spent,
                        "{}",
                        what
                    );
                }
                // One draw for the update, one for a relayed session, two for
                // the epoch of the target it leaves; one draw less is refused.
                let epoch = if mask == 4 { 0 } else { 2 };
                let need = 1 + usize::from(entry.session) + epoch;
                for left in 0..=need {
                    let mut n = start();
                    let late = Duration::ZERO;
                    arm(&n, |o| o.set_entropy(Box::new(Draws { left, late })));
                    let was = untouched(&mut n);
                    let want = if left == need { 0 } else { -9 };
                    assert_eq!(n.update2(&u, &c), want, "{}, {} draws", what, left);
                    if want != 0 {
                        assert_eq!(untouched(&mut n), was, "{}, {} draws", what, left);
                    }
                    assert!(
                        !unsafe { seams::owner(n.a.ctx, |o| o.stopped()) },
                        "{}",
                        what
                    );
                }
            }
        }
    }

    /// Noise's clock moves on between the admission and the entry: what
    /// happens at the later instant belongs to the next call, for the codec
    /// and the controller alike.
    #[cfg(feature = "mock-instant")]
    #[test]
    fn pmtu_ffi_secondary_v2_admits_and_enters_at_one_instant() {
        let ms = Duration::from_millis;
        // A session at the last instant of its life.
        let expiring = || {
            let mut n = on_e(I);
            let age = noise(&n, |t| t.time_since_last_handshake()).expect("a session");
            n.advance(180_000 - age.as_millis() as u64);
            n
        };
        // A rekey no answer comes to, beside the live session.
        let all = crate::noise::budget::OutputBudget::UNBOUNDED;
        let rekey = move |n: &Net| {
            let mut dst = vec![0; 2048];
            noise(n, |t| {
                t.format_handshake_initiation_with_budget(&mut dst, true, all);
                assert!(t.pmtu_handshake_underway());
            });
        };
        // One instant before its retries, two for one configured attempt,
        // are given up.
        let giving_up = || {
            let mut p = s4_params(0);
            p.max_handshake_attempts = crate::ffi::wireguard_awg_range { lo: 1, hi: 1 };
            p.rekey_timeout = crate::ffi::wireguard_awg_range { lo: 5, hi: 5 };
            let mut n = Net::v2_awg(&routed(I), 1_000, Some(p));
            let pkt = n.app(A, 200);
            n.send_app(A, &pkt);
            assert!(n.run_until(60_000, 50, |n| n.status2().confirmed_u > 0));
            rekey(&n);
            loop {
                if let Some(left) = noise(&n, |t| t.pmtu_gives_up_in()) {
                    n.advance(left.as_millis() as u64 - 1);
                    break n;
                }
                let due = noise(&n, |t| t.pmtu_timer_wakeup()).expect("a retransmission");
                n.advance(due.as_millis() as u64);
                noise(&n, |t| {
                    t.update_timers_with_budget(&mut vec![0; 2048], all);
                });
            }
        };
        // Untuned: one instant before the whole attempt window.
        let out_of_time = || {
            let mut n = on_e(I);
            rekey(&n);
            n.advance(crate::noise::timers::untuned_attempt_window().as_millis() as u64 - 1);
            n
        };
        for (what, make) in [
            ("expiry", &expiring as &dyn Fn() -> Net),
            ("the last retry", &giving_up),
            ("the attempt window", &out_of_time),
        ] {
            for (evidence, code) in [(1_000, 0), (u64::MAX - 1, 0), (u64::MAX, -4)] {
                let mut n = make();
                let session = noise(&n, |t| t.pmtu_current_session());
                assert!(session.is_some());
                arm(&n, |o| {
                    o.set_controller_counter("evidence", evidence);
                    o.set_entropy(Box::new(Draws {
                        left: 9,
                        late: ms(1),
                    }));
                });
                assert_eq!(n.update2(&secondary(1, I, OTHER), &None), code, "{}", what);
                if code != 0 {
                    continue;
                }
                let (at, codec) = unsafe { seams::owner(n.a.ctx, |o| o.coherence()) };
                assert_eq!(at.evidence, evidence + 1, "{}: only the update", what);
                assert_eq!((Some(at.session), codec), (session, session), "{}", what);
                assert_eq!(noise(&n, |t| t.pmtu_current_session()), session, "{}", what);
                if evidence == 1_000 {
                    // The next call finds the session gone and relays it.
                    let s = n.status2();
                    assert_eq!(
                        (s.evidence_generation.get(), s.session_generation.get()),
                        (evidence + 2, 0),
                        "{}",
                        what
                    );
                }
            }
        }
    }

    #[test]
    fn pmtu_ffi_v2_cancellation_barrier() {
        for tier in [I, R] {
            // Two unsent classes: ordinary data and a secondary request.
            let mut n = Net::silent(&routed(tier));
            let (rs, request) = n.hold(true, |r, b| is_secondary(r, b) && b.len() == 1200);
            let (rd, data) = n.data(A, 300);
            let held = [rs.handle.get(), rd.handle.get()];
            let c = needs(tier).map(|_| credential(KEY2));
            let u = secondary(if tier == R { 3 } else { 1 }, tier, OTHER);
            assert_eq!(n.update2(&u, &c), 0);
            // Neither can be reported or resumed any more.
            assert_eq!(n.sent(A, &rs, request.len()), -7);
            assert_eq!(n.sent(A, &rd, data.len()), -7);
            // A write waits behind the records; each is returned once.
            let pkt = n.app(A, 100);
            let (_, w, _) = n.write(A, &pkt);
            assert_ne!(w.kind, 1, "no output before the cancellations: {:?}", w);
            let mut seen = Vec::new();
            if w.kind == 6 {
                assert_eq!(w.reason, 23);
                seen.push(w.handle.get());
            }
            loop {
                let (ret, c, _) = n.poll(A);
                if (ret, c.kind) != (0, 6) {
                    n.act(A, ret, &c, Vec::new());
                    break;
                }
                assert_eq!(c.reason, 23);
                seen.push(c.handle.get());
            }
            seen.sort_unstable();
            let mut held = held.to_vec();
            held.sort_unstable();
            assert_eq!(seen, held);
            // Then ordinary traffic goes.
            let (_, r) = n.send_app(A, &pkt);
            assert_eq!(r.kind, 1);
        }
    }

    #[test]
    fn pmtu_ffi_credential_copy_released_on_destroy() {
        let held = |n: &Net| unsafe { seams::owner(n.a.ctx, |o| o.held_key()) };
        // The caller's record is read during the call only: wiped right after
        // create, and the exchange still authenticates.
        let mut n = Net::shared_awg_at(
            1,
            1,
            1472,
            None,
            Arc::new(Accounting::with_manual_clock(1_000)),
            1_000,
        );
        unsafe { wireguard_pmtu_destroy_v1(n.a.ctx) };
        let mut c = Some(credential(KEY));
        let (ret, ctx) = create2(n.a.tunnel, &routed(R), &c, &n.a.path, 1_000);
        assert_eq!(ret, 0);
        c.as_mut().unwrap().secret = [0; 32];
        n.a.ctx = ctx;
        n.drop = silent_e;
        let pkt = n.app(A, 200);
        n.send_app(A, &pkt);
        assert!(n.run2(60_000, true, |n| n.status2().confirmed_u == 1200));
        assert_eq!(n.status2().evidence_scope, 2, "RESPONDER_TUNNEL_HOST");
        // One copy, replaced and dropped by each update.
        for (u, c, want) in [
            (secondary(2, 0, TARGET), Some(credential(KEY2)), Some(8)),
            (secondary(1, I, TARGET), None, None),
            (secondary(3, R, TARGET), Some(credential(KEY)), Some(7)),
            (secondary(4, 0, TARGET), None, None),
            (secondary(3, R, TARGET), Some(credential(KEY2)), Some(8)),
        ] {
            assert_eq!(n.update2(&u, &c), 0);
            assert_eq!(held(&n), want);
        }
        // No rendering of the owner shows a secret byte.
        let print = n.fingerprint(A);
        for secret in [KEY.1, KEY2.1] {
            assert!(!print.contains(&format!("{:?}", &secret[..4]).replace(['[', ']'], "")));
        }
        // Destroy drops the owner, and with it the one wiped copy; the tunnel
        // is unattached and a new context starts without a credential.
        unsafe { wireguard_pmtu_destroy_v1(n.a.ctx) };
        assert!(!attached(n.a.tunnel));
        let (ret, ctx) = create2(n.a.tunnel, &routed(0), &None, &n.a.path, n.now);
        assert_eq!(ret, 0);
        n.a.ctx = ctx;
        assert_eq!(held(&n), None);
        // The storage type itself wipes on drop.
        fn wiped<T: zeroize::ZeroizeOnDrop>(_: &T) {}
        wiped(crate::pmtu::secret::SecretKey::from_bytes(KEY.1).inner());
    }

    #[test]
    fn pmtu_ffi_jni_guard_v2_context() {
        // The JNI entry points call these aliases; the real-JVM case is
        // tests/pmtu/task5_jni_guard.sh.
        for tier in [0, I, R] {
            let mut n = Net::v2(&routed(tier));
            let pkt = n.app(A, 120);
            n.send_app(A, &pkt);
            legacy_aliases_refuse(n, pkt);
        }
    }

    // ---------------------------------------------------------- hints

    /// The parts of a status a rejected or observed-only report leaves.
    fn discovery(s: &wgp_status_v2) -> Vec<u8> {
        let mut s = *s;
        s.os_hint_u = 0;
        s.os_hint_grade = 0;
        s.value_flags2 &= !(4 | 8);
        s.os_hint_age_ms = wgp_u64::default();
        s.hints_applied = 0;
        s.hints_ignored = 0;
        raw(&s)
    }

    /// E confirmed at 1472 and complete, hints enabled.
    fn complete() -> Net {
        let mut n = Net::v2(&hinted(1, 0));
        let pkt = n.app(A, 200);
        n.send_app(A, &pkt);
        assert!(n.run2(60_000, false, |n| n.status2().state == 4));
        n
    }

    #[test]
    fn pmtu_ffi_hint_v2_validation_table() {
        let mut n = complete();
        let sent = n.data_sent(A, 1400);
        n.advance(10);
        let good = n.report(1300);
        n.status2();
        let print = n.fingerprint(A);
        let rows: Vec<(&str, Edit<wgp_hint_v2>)> = vec![
            ("origin 0", Box::new(|h| h.origin = 0)),
            ("origin 4", Box::new(|h| h.origin = 4)),
            ("kind 0", Box::new(|h| h.kind = 0)),
            ("kind 3", Box::new(|h| h.kind = 3)),
            ("icmp type 256", Box::new(|h| h.icmp_type = 256)),
            ("icmp code 256", Box::new(|h| h.icmp_code = 256)),
            ("local with a type", Box::new(|h| h.origin = 1)),
            (
                "path generation 0",
                Box::new(|h| h.path_generation = wgp_u64::new(0)),
            ),
            ("family 0", Box::new(|h| h.dst_family = 0)),
            ("family 5", Box::new(|h| h.dst_family = 5)),
            ("port 0", Box::new(|h| h.dst_port = 0)),
            ("port 65536", Box::new(|h| h.dst_port = 65536)),
            ("address tail", Box::new(|h| h.dst_address[4] = 1)),
            (
                "received later than now",
                Box::new(|h| h.received_at_ms = wgp_u64::new(h.received_at_ms.get() + 1)),
            ),
        ];
        for (name, e) in &rows {
            for quote in [&sent[..64], &[][..]] {
                let mut h = good;
                e(&mut h);
                assert_eq!(n.hint2(&h, quote), -3, "{}", name);
            }
        }
        // Quote length and its flag agree; 1280 is the longest quote.
        let raw_call = |n: &Net, flag: u32, q: &[u8]| {
            let h = wgp_hint_v2 {
                quote_flags: flag,
                ..good
            };
            let p = if q.is_empty() {
                ptr::null()
            } else {
                q.as_ptr()
            };
            unsafe { wireguard_pmtu_hint_v2(n.a.ctx, &h, p, q.len() as u32, n.t()) }
        };
        assert_eq!(raw_call(&n, 0, &sent[..64]), -3, "a quote without its flag");
        assert_eq!(raw_call(&n, 1, &[]), -3, "the flag without a quote");
        assert_eq!(raw_call(&n, 2, &sent[..64]), -2, "unknown quote flag");
        assert_eq!(raw_call(&n, 1, &sent[..1281]), -3, "too long");
        for i in 0..2 {
            let mut h = good;
            h.reserved[i] = 1;
            assert_eq!(n.hint2(&h, &sent[..64]), -2);
        }
        // The clock comes after the fields.
        let past = wgp_u64::new(n.now - 1);
        let h = wgp_hint_v2 {
            received_at_ms: past,
            quote_flags: 1,
            ..good
        };
        let ret = unsafe { wireguard_pmtu_hint_v2(n.a.ctx, &h, sent.as_ptr(), 64, past) };
        assert_eq!(ret, -3);
        assert_eq!(n.fingerprint(A), print, "nothing changed");
        assert_eq!(
            n.hint2(&good, &sent[..1280]),
            0,
            "the longest quote matches"
        );
        // Not enabled at create: -10 before any field.
        let mut off = Net::silent(&config2(1, 0));
        let print = off.fingerprint(A);
        let h = wgp_hint_v2 {
            origin: 9,
            ..off.report(1300)
        };
        assert_eq!(off.hint2(&h, &[]), -10);
        assert_eq!(off.fingerprint(A), print);
        // A stopped owner: -11 and nothing counted.
        unsafe { seams::owner(n.a.ctx, |o| o.stop_for_test()) };
        n.status2();
        let print = n.fingerprint(A);
        let h = n.report(1200);
        assert_eq!(n.hint2(&h, &[]), -11);
        assert_eq!(n.fingerprint(A), print);
    }

    #[test]
    fn pmtu_ffi_hint_v2_matched_requires_ring() {
        let mut n = complete();
        let counts = |n: &mut Net| {
            let s = n.status2();
            (s.hints_applied, s.hints_ignored)
        };
        // Returned and refused, never accepted by the socket: not in the
        // ring, whose entries this quote covers and none of which equals it.
        let (r, unsent) = n.data(A, 1400);
        n.advance(5);
        let h = n.report(1300);
        let (kept, ignored) = (discovery(&n.status2()), counts(&mut n).1);
        assert_eq!(n.hint2(&h, &unsent[..64]), 1);
        assert_eq!(counts(&mut n), (0, ignored + 1));
        assert_eq!(discovery(&n.status2()), kept);
        assert_eq!(n.simple(A, 4, &r), 0);
        // Fully Sent: the same bytes match, and only then act.
        let sent = n.data_sent(A, 1400);
        n.advance(5);
        let mut other = sent[..64].to_vec();
        other[20] ^= 1;
        let h = n.report(1300);
        let ignored = counts(&mut n).1;
        let kept = discovery(&n.status2());
        assert_eq!(n.hint2(&h, &other), 1, "bytes no entry has");
        assert_eq!(counts(&mut n).1, ignored + 1);
        assert_eq!(discovery(&n.status2()), kept);
        assert_eq!(n.hint2(&h, &sent[..64]), 0);
        let s = n.status2();
        assert_eq!((s.os_hint_u, s.os_hint_grade), (1272, 1), "matched");
        assert_eq!((s.search_bound_u, s.value_flags2 & 32), (1272, 32));
        assert_eq!((s.confirmed_u, s.operational_u), (0, 1200), "row S1");
        assert_eq!(s.reason, 26);
    }

    #[test]
    fn pmtu_ffi_hint_v2_flow_only_requires_endpoint() {
        let mut n = complete();
        let good = n.report(1300);
        let base = discovery(&n.status2());
        let rows: Vec<(&str, Edit<wgp_hint_v2>)> = vec![
            ("another address", Box::new(|h| h.dst_address[3] ^= 1)),
            ("another port", Box::new(|h| h.dst_port ^= 1)),
            (
                "a replaced socket",
                Box::new(|h| h.path_generation = wgp_u64::new(9)),
            ),
            ("not a size error", Box::new(|h| h.kind = 2)),
            ("another ICMP type", Box::new(|h| h.icmp_type = 11)),
            ("another ICMP code", Box::new(|h| h.icmp_code = 1)),
            (
                "local origin",
                Box::new(|h| {
                    h.origin = 1;
                    h.icmp_type = 0;
                    h.icmp_code = 0;
                }),
            ),
            ("ICMPv6", Box::new(|h| h.origin = 3)),
            ("no MTU", Box::new(|h| h.mtu = 0)),
            ("MTU 67", Box::new(|h| h.mtu = 67)),
            ("not smaller", Box::new(|h| h.mtu = 1500)),
            (
                "older than its window",
                Box::new(|h| h.received_at_ms = wgp_u64::new(h.received_at_ms.get() - 16_001)),
            ),
        ];
        n.advance(20_000 - n.now.min(20_000));
        let good = wgp_hint_v2 {
            received_at_ms: n.t(),
            ..good
        };
        let base = match n.status2().state {
            4 => discovery(&n.status2()),
            _ => base,
        };
        let mut ignored = n.status2().hints_ignored;
        for (name, e) in &rows {
            let mut h = good;
            e(&mut h);
            assert_eq!(n.hint2(&h, &[]), 1, "{}", name);
            let s = n.status2();
            ignored += 1;
            assert_eq!((s.hints_applied, s.hints_ignored), (0, ignored), "{}", name);
            assert_eq!(s.value_flags2 & 12, 0, "{}: no observation", name);
            assert_eq!(discovery(&s), base, "{}", name);
        }
        // The adopted endpoint and current socket: an observation only.
        assert_eq!(n.hint2(&good, &[]), 0);
        let s = n.status2();
        assert_eq!((s.hints_applied, s.hints_ignored), (1, ignored));
        assert_eq!((s.os_hint_u, s.os_hint_grade), (1272, 2));
        assert_eq!((s.search_bound_u, s.l_hint_cap_u), (0, 0));
        assert_eq!((s.confirmed_u, s.operational_u), (1472, 1472));
    }

    #[test]
    fn pmtu_ffi_hint_v2_cannot_confirm() {
        // Reports of every grade, before any delivery evidence exists.
        let mut n = Net::silent(&hinted(1, 0));
        let sent = n.data_sent(A, 1168);
        n.advance(5);
        for (mtu, quote) in [(1128, &sent[..64]), (1100, &[][..]), (1227, &sent[..20])] {
            let before = n.status2();
            let h = n.report(mtu);
            assert_eq!(n.hint2(&h, quote), 0, "{}", mtu);
            let s = n.status2();
            assert_eq!((s.confirmed_u, s.value_flags & 4), (0, 0));
            assert_eq!((s.evidence_scope, s.state, s.tier), (0, 1, 1));
            assert!(s.operational_u <= before.operational_u);
            assert_eq!(s.evidence_expiry_ms.get(), 0);
            assert_eq!(s.inbound_base_seen, before.inbound_base_seen);
        }
        // Nor does one keep a confirmation alive or raise it.
        let mut n = complete();
        let before = n.status2();
        n.advance(100);
        let h = n.report(1400);
        assert_eq!(n.hint2(&h, &[]), 0);
        let s = n.status2();
        assert!(s.evidence_expiry_ms.get() <= before.evidence_expiry_ms.get());
        assert!(s.confirmed_u <= before.confirmed_u);
        assert_eq!(n.outputs.iter().filter(|o| o.2 & SECONDARY != 0).count(), 0);
    }

    #[test]
    fn pmtu_ffi_hint_v2_duplicate_rejected() {
        let mut n = complete();
        let (one, two) = (n.data_sent(A, 1400), n.data_sent(A, 1400));
        n.advance(10);
        let h = n.report(1300);
        assert_eq!(n.hint2(&h, &one[..64]), 0);
        let kept = raw(&n.status2());
        for quote in [&one[..64], &one[..256]] {
            assert_eq!(n.hint2(&h, quote), 1, "the entry was consumed");
        }
        let s = n.status2();
        assert_eq!((s.hints_applied, s.hints_ignored), (1, 2));
        let mut same = s;
        same.hints_ignored = 0;
        assert_eq!(raw(&same), kept, "one observation, one tightening");
        // Another entry is another report.
        let h = n.report(1280);
        assert_eq!(n.hint2(&h, &two[..64]), 0);
        let s = n.status2();
        assert_eq!(
            (s.hints_applied, s.search_bound_u),
            (2, 1248),
            "1252 on the grid"
        );
    }

    /// HE-28a's Base request, fully Sent at `n - 1000`, reached with the
    /// owner's clock at `n`; also one ordinary datagram of 1200 from before.
    fn he28(n: u64) -> (Net, wgp_result_v1, Vec<u8>, Vec<u8>) {
        let (mut net, ordinary) = he28_base_due(n);
        let (r, base) = net.take_len(A, 1200).expect("Base");
        assert_eq!(net.sent(A, &r, 1200), 0);
        net.advance(998);
        (net, r, base, ordinary)
    }

    #[test]
    fn pmtu_ffi_hint_v2_bound_time_limit() {
        // The bound lives 600000 ms: its expiry fits at MAX-600000 only.
        const M: u64 = u64::MAX;
        // .MAX
        let (mut n, r, base, _) = he28(M - 600_000);
        n.advance(2);
        assert_eq!(n.now, M - 600_000);
        let h = n.report(1128);
        assert_eq!(n.hint2(&h, &base[..64]), 0);
        let s = n.status2();
        assert_eq!(
            (s.state, s.tier, s.operational_u, s.confirmed_u),
            (2, 1, 1200, 0)
        );
        assert_eq!((s.search_bound_u, s.value_flags2), (1096, 44));
        assert_eq!((s.os_hint_u, s.os_hint_age_ms.get()), (1100, 0));
        assert_eq!((s.hints_applied, s.hints_ignored), (1, 0));
        assert_eq!(n.sent(A, &r, 1200), -7, "already Sent once");
        assert_eq!(n.hint2(&h, &base[..64]), 1, "consumed");
        // .overflow, one millisecond later
        let overflow = M - 599_999;
        let (mut n, r, base, _) = he28(overflow);
        n.advance(2);
        let eg = n.status2().evidence_generation.get();
        let h = n.report(1128);
        assert_eq!(n.hint2(&h, &base[..64]), -11);
        let s = n.status2();
        assert_eq!((s.state, s.tier, s.reason), (6, 1, 1));
        assert_eq!(
            (s.operational_u, s.confirmed_u, s.value_flags & 5),
            (0, 0, 0)
        );
        assert_eq!(
            (s.search_bound_u, s.value_flags2),
            (0, 12),
            "observed, no bound"
        );
        assert_eq!((s.hints_applied, s.hints_ignored), (1, 0));
        assert_eq!(s.evidence_generation.get(), eg);
        assert_eq!(n.sent(A, &r, 1200), -7);
        let (ret, c, _) = n.poll(A);
        assert_ne!((ret, c.kind), (0, 6), "no kind 6 for a Sent request");
        let mut back = status_rec2();
        back.state = 0x5a5a;
        let kept = raw(&back);
        let past = wgp_u64::new(overflow - 1);
        assert_eq!(
            unsafe { wireguard_pmtu_status_v2(n.a.ctx, past, &mut back) },
            -3
        );
        assert_eq!(raw(&back), kept);
        // .post-overflow: a short report on that same owner and time.
        let h = n.report(1100);
        assert_eq!(n.hint2(&h, &[]), 0);
        let s = n.status2();
        assert_eq!(
            (s.os_hint_u, s.os_hint_grade, s.hints_applied),
            (1072, 2, 2)
        );
        assert_eq!((s.state, s.reason, s.search_bound_u), (6, 1, 0));
        // .keep and .keep-on-error: a bound from two milliseconds before.
        for (mtu, want, state) in [(1127, 0, 2), (1129, -11, 6)] {
            let (mut n, _, base, ordinary) = he28(overflow);
            let h = n.report(mtu);
            assert_eq!(n.hint2(&h, &ordinary[..64]), 0);
            assert_eq!(n.status2().search_bound_u, 1096);
            n.advance(2);
            let h = n.report(1128);
            assert_eq!(n.hint2(&h, &base[..64]), want, "MTU {}", mtu);
            let s = n.status2();
            assert_eq!(
                (s.state, s.search_bound_u, s.value_flags2),
                (state, 1096, 44)
            );
            assert_eq!((s.os_hint_u, s.hints_applied), (1100, 2));
        }
    }

    #[test]
    fn pmtu_ffi_status_v2_counters_saturate() {
        // Claimed and unmatched replies, through the last two increments.
        let mut n = Net::silent(&routed(I));
        let (r, request) = n.hold(true, |r, b| is_secondary(r, b) && b.len() == 1200);
        assert_eq!(n.sent(A, &r, request.len()), 0);
        let mut reply = answer_of(&n.asked(&request));
        // RX-3: one payload byte changed, its checksum right.
        *reply.last_mut().unwrap() ^= 1;
        reply[22..24].copy_from_slice(&[0, 0]);
        let c = checksum(&reply[20..]);
        reply[22..24].copy_from_slice(&c.to_be_bytes());
        n.dispositions.clear();
        unsafe { seams::owner(n.a.ctx, |o| o.set_claimed_unmatched(u32::MAX - 1)) };
        for _ in 0..3 {
            let d = n.sealed(&reply);
            assert_eq!(n.read(A, &d).0, 1);
            assert_eq!(n.status2().claimed_unmatched, u32::MAX);
        }
        assert_eq!(n.dispositions, [3, 3, 3]);
        // The hint counters count by one; their u32 export saturates in
        // pmtu::hints::tests::hint_counters_saturate_u32_export.
        let mut n = complete();
        for i in 1..=3 {
            let h = n.report(1300);
            assert_eq!(n.hint2(&h, &[]), 0);
            let h = n.report(0);
            assert_eq!(n.hint2(&h, &[]), 1);
            let s = n.status2();
            assert_eq!((s.hints_applied, s.hints_ignored), (i, i));
        }
    }

    // ------------------------------------------------------ claimed replies

    /// A's read of `datagram` as the host reports it; the disposition.
    fn claimed(n: &mut Net, datagram: &[u8], edit: impl Fn(&mut wgp_rx_v1)) -> Vec<u32> {
        let from = n.b.addr;
        let mut x = rx(&n.a.path, from, datagram.len());
        edit(&mut x);
        n.dispositions.clear();
        let (ret, r, out) = n.read_as(A, datagram, &x);
        let d = std::mem::take(&mut n.dispositions);
        assert_eq!(d.is_empty(), (ret, r.kind) == (0, 2));
        assert!(!d.is_empty() || is_reply(&out));
        d
    }

    fn is_reply(x: &[u8]) -> bool {
        x.len() >= 60 && x[12..16] == TARGET && x[16..20] == SOURCE
    }

    fn rechecked(mut x: Vec<u8>) -> Vec<u8> {
        x[10..12].copy_from_slice(&[0, 0]);
        let c = checksum(&x[..20]);
        x[10..12].copy_from_slice(&c.to_be_bytes());
        x
    }

    #[test]
    fn pmtu_ffi_v2_secondary_reply_dispositions() {
        for tier in [I, R] {
            let mut n = Net::silent(&routed(tier));
            // Readiness: 2, and no size confirmation by itself.
            let (r, ready) = n.hold(false, is_secondary);
            assert_eq!(n.status2().secondary_outcome, 1);
            assert_eq!(n.sent(A, &r, ready.len()), 0);
            let q = n.asked(&ready);
            let d = n.sealed(&answer_of(&q));
            assert_eq!(claimed(&mut n, &d, |_| ()), [2]);
            let s = n.status2();
            assert_eq!((s.secondary_outcome, s.confirmed_u, s.tier), (2, 0, tier));
            // Every way a claimed reply to the Base request can fail.
            let (r, base) = n.hold(false, |r, b| is_secondary(r, b) && b.len() == 1200);
            assert_eq!(n.sent(A, &r, base.len()), 0);
            let q = n.asked(&base);
            let good = answer_of(&q);
            let unmatched = n.status2().claimed_unmatched;
            let mut fragment = good[..20 + 160.min(good.len() - 20) / 8 * 8].to_vec();
            let total = fragment.len() as u16;
            fragment[2..4].copy_from_slice(&total.to_be_bytes());
            fragment[6..8].copy_from_slice(&[0x20, 0]);
            let fragment = rechecked(fragment);
            let mut rest = good.clone();
            rest[6..8].copy_from_slice(&[0, 20]);
            let rest = rechecked(rest);
            let mut malformed = good.clone();
            *malformed.last_mut().unwrap() ^= 1;
            let mut late = answer_of(&q);
            // Another attempt's sequence (I) or a changed nonce echo (R).
            match tier {
                I => {
                    late[26..28].copy_from_slice(&[0xff, 0xff]);
                    late[22..24].copy_from_slice(&[0, 0]);
                    let c = checksum(&late[20..]);
                    late[22..24].copy_from_slice(&c.to_be_bytes());
                }
                _ => late = good.clone(),
            }
            let mut count = unmatched;
            for (what, inner, want) in [
                ("first fragment", &fragment, 6),
                ("its other fragment", &rest, 6),
                ("a bad checksum", &malformed, 5),
            ] {
                let d = n.sealed(inner);
                assert_eq!(claimed(&mut n, &d, |_| ()), [want], "{}", what);
                count += 1;
                let s = n.status2();
                assert_eq!((s.claimed_unmatched, s.confirmed_u), (count, 0), "{}", what);
            }
            if tier == I {
                let d = n.sealed(&late);
                assert_eq!(claimed(&mut n, &d, |_| ()), [4], "another attempt");
                count += 1;
            }
            let d = n.sealed(&good);
            assert_eq!(
                claimed(&mut n, &d, |x| x.receive_flags |= 1),
                [7],
                "truncated"
            );
            count += 1;
            let s = n.status2();
            assert_eq!((s.claimed_unmatched, s.confirmed_u), (count, 0));
            // The exact reply: 1, once; its copy is stale.
            let (d, again) = (n.sealed(&good), n.sealed(&good));
            assert_eq!(claimed(&mut n, &d, |_| ()), [1]);
            let s = n.status2();
            assert_eq!((s.confirmed_u, s.operational_u), (1200, 1200));
            assert_eq!(s.evidence_scope, if tier == R { 2 } else { 4 });
            assert_eq!(s.claimed_unmatched, count);
            assert_eq!(claimed(&mut n, &again, |_| ()), [4]);
            // Traffic outside the discriminator is never claimed.
            let mut own = answer_of(&q);
            own[28..36].copy_from_slice(b"not ours");
            let d = n.sealed(&own);
            assert_eq!(claimed(&mut n, &d, |_| ()), []);
        }
    }

    #[test]
    fn pmtu_ffi_v2_deadline_beats_receipt() {
        for tier in [I, R] {
            for (wait, want) in [(15_999, 1), (16_000, 4)] {
                let mut n = Net::silent(&routed(tier));
                let (r, base) = n.hold(true, |r, b| is_secondary(r, b) && b.len() == 1200);
                assert_eq!(n.sent(A, &r, base.len()), 0);
                let q = n.asked(&base);
                n.advance(wait);
                let d = n.sealed(&answer_of(&q));
                assert_eq!(claimed(&mut n, &d, |_| ()), [want], "at +{}", wait);
                assert_eq!(n.status2().confirmed_u, if want == 1 { 1200 } else { 0 });
            }
        }
    }

    #[cfg(feature = "mock-instant")]
    #[test]
    fn pmtu_ffi_v2_rekey_restarts_e() {
        for tier in [I, R] {
            let mut n = Net::silent(&routed(tier));
            assert!(n.run2(60_000, true, |n| n.status2().confirmed_u != 0));
            let before = n.status2();
            assert_eq!(before.tier, tier);
            // The session's own rekey, with traffic to require it.
            let rekeyed = n.run2(140_000, true, |n| {
                if n.now % 5_000 < 100 {
                    let pkt = n.app(A, 100);
                    n.send_app(A, &pkt);
                }
                n.status2().session_generation.get() != before.session_generation.get()
            });
            assert!(rekeyed);
            let s = n.status2();
            assert_eq!((s.tier, s.state, s.confirmed_u), (1, 1, 0), "{:?}", s);
            assert_eq!(s.secondary_outcome, 0);
            assert_eq!(s.reason, 3);
            // The configured secondary is kept, and again follows E only.
            assert_eq!(s.secondary_scope_asserted, 1);
            assert_eq!(
                s.secondary_generation.get(),
                before.secondary_generation.get()
            );
            n.outputs.clear();
            let ended = n.run2(140_000, true, |n| {
                let s = n.status2();
                let early = s.tier == 1 && n.outputs.iter().any(|o| o.0 == A && o.2 & 512 != 0);
                assert!(!early, "secondary work before E failed again");
                s.tier == tier
            });
            assert!(ended, "{:?}", n.status2());
        }
    }

    // ------------------------------- PR 135 review: identities and turns

    fn internal(n: &Net) -> [Option<u64>; 3] {
        unsafe { seams::owner(n.a.ctx, |o| o.internal_ids()) }
    }

    /// A's secondary Base request and one real answer of A's to an E request
    /// of B's, both returned at this instant and not yet reported. `same`:
    /// the codec numbers the answer as the controller numbers the request.
    type Out = (wgp_result_v1, Vec<u8>);
    fn overlap(tier: u32, same: bool) -> (Net, Out, Out) {
        let mut n = Net::silent(&routed(tier));
        let (r, request) = n.hold(true, |r, b| is_secondary(r, b) && b.len() == 1200);
        let id = internal(&n)[0].expect("the request's own handle");
        // Each new path makes B negotiate again; every answer takes the next
        // number of the codec's own counter.
        for generation in 21..30 {
            let p = path(generation, 200, 1472);
            assert_eq!(unsafe { wireguard_pmtu_path_v1(n.b.ctx, &p, n.t()) }, 0);
            n.b.path = p;
            let mut cap = None;
            while cap.is_none() {
                n.advance(100);
                cap = n.take_len(B, 160);
            }
            let (rb, cap) = cap.expect("B's CAP_REQ");
            assert_eq!(n.sent(B, &rb, cap.len()), 0);
            assert_eq!(n.read(A, &cap).0, 1);
            let (ra, ack) = n.take_len(A, 136).expect("A's answer");
            let ids = internal(&n);
            assert_eq!(ids[0], Some(id), "the request is still outstanding");
            if (ids[1] == Some(id)) == same {
                assert_ne!(ra.handle.get(), r.handle.get(), "public handles differ");
                return (n, (r, request), (ra, ack));
            }
            assert_eq!(n.sent(A, &ra, ack.len()), 0);
        }
        panic!("no such pair of handles");
    }

    /// R1: the controller numbers requests and the codec numbers answers,
    /// each from 1. An answer's Sent never times the secondary request that
    /// happens to have its number: the network deadline is the request's own
    /// acceptance plus T (16000 here), whatever is reported when.
    #[test]
    fn pmtu_ffi_v2_response_sent_never_times_the_secondary_request() {
        for tier in [I, R] {
            for same in [true, false] {
                for answer_first in [false, true] {
                    for (wait, want) in [(15_950, 1), (15_999, 1), (16_000, 4)] {
                        let what = format!(
                            "tier {} same {} answer first {} at +{}",
                            tier, same, answer_first, wait
                        );
                        let (mut n, (r, request), (ra, ack)) = overlap(tier, same);
                        let issued = n.now;
                        // The answer left 90 ms before the request did.
                        n.advance(90);
                        if answer_first {
                            assert_eq!(n.sent_at(A, &ra, 136, issued), 0, "{}", what);
                        }
                        assert_eq!(n.sent(A, &r, request.len()), 0, "{}", what);
                        if !answer_first {
                            assert_eq!(n.sent_at(A, &ra, 136, issued), 0, "{}", what);
                        }
                        // Both completions keep their own accounting.
                        assert_eq!(n.sent_at(A, &ra, 136, issued), -7, "{}", what);
                        assert_eq!(n.sent(A, &r, request.len()), -7, "{}", what);
                        assert_eq!(n.read(B, &ack).0, 1, "{}: B takes the answer", what);
                        let q = n.asked(&request);
                        let reply = n.sealed(&answer_of(&q));
                        n.advance(wait);
                        assert_eq!(claimed(&mut n, &reply, |_| ()), [want], "{}", what);
                        let u = if want == 1 { 1200 } else { 0 };
                        assert_eq!(n.status2().confirmed_u, u, "{}", what);
                    }
                }
            }
        }
    }

    /// Move both hosts' clocks, and the accounting clock they share, once.
    fn step(n: &mut Net, other: &mut Net, ms: u64) {
        n.advance(ms);
        other.now += ms;
        assert_eq!(n.now, other.now);
    }

    /// `n`'s A waits for the next initiation token with a request it has not
    /// serialized, and behind it another context of the process.
    fn both_wait(n: &mut Net) -> Net {
        let mut other = Net::shared_awg_at(1, 1, 1472, None, Arc::clone(&n.acct), n.now);
        other.handshake_by_hand();
        exhausted(n);
        assert_eq!(t6_f3_poll(n).0, 1, "A is deferred");
        assert_eq!(t6_f3_poll(&mut other).0, 1, "the other is deferred");
        assert_eq!(n.acct.init_waiting(), 2);
        other
    }

    fn exhausted(n: &Net) {
        n.acct.admission().exhaust_initiation(n.acct.now());
    }

    fn granted(n: &mut Net) -> bool {
        let (ret, r) = t6_f3_poll(n);
        if (ret, r.kind) == (0, 1) {
            assert!(
                r.event_flags & (64 | 128 | 512) != 0,
                "an initiation: {:?}",
                r
            );
            return true;
        }
        false
    }

    /// From now on, who gets each token as it refills (one each 100 ms) when
    /// `first` is serviced first: ('A' or 'o', milliseconds waited).
    fn grants(n: &mut Net, other: &mut Net, a_first: bool, ms: u64) -> Vec<(char, u64)> {
        let start = n.now;
        let mut order = Vec::new();
        while n.now < start + ms {
            step(n, other, 100);
            for a in [a_first, !a_first] {
                if a && granted(n) {
                    order.push(('A', n.now - start));
                } else if !a && granted(other) {
                    order.push(('o', n.now - start));
                }
            }
        }
        order
    }

    /// HE-28a up to its Base request, which is due and not serialized.
    fn he28_base_due(n: u64) -> (Net, Vec<u8>) {
        let cfg = wgp_config_v2 {
            bootstrap_u: 600,
            ..hinted(1, 0)
        };
        // The initiation of 600 is the largest mandatory datagram, so the
        // floor of 548 is no legal successor (row B2).
        let mut net = Net::v2_awg(&cfg, n - 2_000, Some(t6_awg(452, 0, 0)));
        net.handshake_by_hand();
        let ordinary = net.data_sent(A, 1168);
        assert_eq!(net.read(B, &ordinary).0, 0);
        let (r, cap) = net.take_len(A, 160).expect("CAP_REQ");
        assert_eq!(net.sent(A, &r, 160), 0);
        assert_eq!(net.read(B, &cap).0, 1);
        let (rb, ack) = net.take_len(B, 136).expect("CAP_ACK");
        net.advance(40);
        assert_eq!(net.sent(B, &rb, 136), 0);
        assert_eq!(net.read(A, &ack).0, 1);
        net.advance(960);
        (net, ordinary)
    }

    /// R2: section 11.3, "release the matching queued initiation". A size
    /// report whose bound does not fit in time ends the request that waits
    /// for a token; the context then holds no place that others wait behind.
    #[test]
    fn pmtu_ffi_hint_v2_overflow_releases_the_waiting_initiation() {
        for a_first in [false, true] {
            let (mut n, ordinary) = he28_base_due(u64::MAX - 598_000);
            let mut other = both_wait(&mut n);
            let retry = n.status2().next_deadline_ms.get();
            assert_eq!(retry, n.now + 100, "the deferred initiation's retry");
            let last = n.last_handle(A);
            let h = n.report(1128);
            assert_eq!(n.hint2(&h, &ordinary[..64]), -11);
            let s = n.status2();
            assert_eq!((s.state, s.hints_applied, s.pending_count), (6, 1, 0));
            assert_eq!(
                (s.operational_u, s.confirmed_u, s.search_bound_u),
                (0, 0, 0)
            );
            let left = (s.next_deadline_ms.get() == retry, n.acct.init_waiting());
            // No kind 6: the request was never serialized.
            for _ in 0..4 {
                let (ret, r, _) = n.poll(A);
                assert!(ret == 1 || r.kind == 5, "{:?}", r);
            }
            assert_eq!(n.last_handle(A), last, "no output");
            let trace = grants(&mut n, &mut other, a_first, 2_500);
            assert_eq!(trace, [('o', 100)], "the next token, A first {}", a_first);
            assert_eq!(left, (false, 1), "no retry left, only the other waits");
        }
    }

    /// R2: a request this poll's caps refuse before it is serialized leaves
    /// the context its place for the replacement; an overflow before that
    /// one comes has nothing to cancel and still gives the place up.
    #[test]
    fn pmtu_ffi_hint_v2_overflow_releases_a_place_kept_for_a_replacement() {
        let (mut n, ordinary) = he28_base_due(u64::MAX - 598_000);
        n.lim = limits(1472, 1472, 1_000);
        assert_eq!(t6_f3_poll(&mut n).0, 1, "Base 1200 is refused");
        n.lim = open_limits();
        let waiting = |n: &Net| n.acct.init_waiting();
        assert_eq!((waiting(&n), n.status2().pending_count), (1, 0));
        let h = n.report(1128);
        assert_eq!(n.hint2(&h, &ordinary[..64]), -11);
        assert_eq!((waiting(&n), n.status2().state), (0, 6));
    }

    /// What ends a waiting request without a kind 6, on either API version.
    fn ended_by(n: &mut Net, cause: &str) {
        match cause {
            "enable" => assert_eq!(n.update2(&secondary(1, I, TARGET), &None), 0),
            "path" => {
                let p = path(11, 100, 1472);
                assert_eq!(unsafe { wireguard_pmtu_path_v1(n.a.ctx, &p, n.t()) }, 0);
                n.a.path = p;
            }
            "profile" => {
                let u = update(1, 1400, 0, 0, 101);
                assert_eq!(unsafe { wireguard_pmtu_update_v1(n.a.ctx, &u, n.t()) }, 0);
                n.a.path.profile_generation = wgp_u64::new(101);
            }
            _ => unreachable!(),
        }
        assert!(n.a.canceled.is_empty());
    }

    /// R2: a change that ends the waiting request ends its place too. The
    /// new request waits its own turn, behind those already waiting; it
    /// neither holds them back nor goes before them.
    fn turn_given_up(cause: &str) {
        for a_first in [false, true] {
            // Tokens at once, and only after the new request exists: pacing
            // allows that one second after the canceled one was emitted.
            for (dry, want) in [
                (0, [('o', 100), ('A', 1_000)]),
                (11, [('o', 100), ('A', 200)]),
            ] {
                let mut n = Net::v2(&routed(0));
                n.handshake_by_hand();
                let mut other = both_wait(&mut n);
                ended_by(&mut n, cause);
                let waiting = n.acct.init_waiting();
                for _ in 0..dry {
                    step(&mut n, &mut other, 100);
                    exhausted(&n);
                    assert!(!granted(&mut n) && !granted(&mut other));
                }
                let trace = grants(&mut n, &mut other, a_first, want[1].1);
                let what = format!("{}, A first {}, {} steps dry", cause, a_first, dry);
                assert_eq!(trace, want, "{}", what);
                assert_eq!(waiting, 1, "{}", what);
            }
        }
    }

    #[test]
    fn pmtu_ffi_v2_secondary_update_gives_the_waiting_turn_up() {
        turn_given_up("enable");
    }

    #[test]
    fn pmtu_ffi_v2_path_change_gives_the_waiting_turn_up() {
        turn_given_up("path");
    }

    #[test]
    fn pmtu_ffi_v2_profile_update_gives_the_waiting_turn_up() {
        turn_given_up("profile");
    }

    /// R2's controls: a waiting request that nothing canceled keeps its
    /// place, over a report that is only an observation and over its own
    /// expiry (the controller replaces it; `InitQueue`).
    #[test]
    fn pmtu_ffi_v2_waiting_request_keeps_its_turn_without_a_cancellation() {
        for cause in ["nothing", "observation", "expiry"] {
            for a_first in [false, true] {
                let mut n = Net::v2(&hinted(1, 0));
                n.handshake_by_hand();
                let mut other = both_wait(&mut n);
                match cause {
                    "observation" => {
                        let h = n.report(1100);
                        assert_eq!(n.hint2(&h, &[]), 0);
                        assert_eq!(n.status2().hints_applied, 1);
                    }
                    "expiry" => {
                        let first = n.status2().pending_count;
                        for _ in 0..170 {
                            step(&mut n, &mut other, 100);
                            exhausted(&n);
                            // The other first: had A lost its place, it
                            // would now queue behind the other's.
                            assert!(!granted(&mut other) && !granted(&mut n));
                        }
                        assert_eq!(n.status2().reason, 5, "the first one expired waiting");
                        assert_eq!(n.status2().pending_count, first);
                    }
                    _ => {}
                }
                assert_eq!(n.acct.init_waiting(), 2, "{}", cause);
                let trace = grants(&mut n, &mut other, a_first, 300);
                let want = [('A', 100), ('o', 200)];
                assert_eq!(trace, want, "{}, A first {}", cause, a_first);
            }
        }
    }

    /// R2's other control: an answer deferred beside the canceled initiation
    /// keeps its own retry time and is sent at it.
    #[test]
    fn pmtu_ffi_v2_canceled_initiation_leaves_the_response_retry() {
        for cancel in ["nothing", "enable", "overflow"] {
            let (mut n, ordinary) = match cancel {
                "overflow" => he28_base_due(u64::MAX - 598_000),
                _ => {
                    let mut n = Net::v2(&routed(0));
                    n.handshake_by_hand();
                    (n, Vec::new())
                }
            };
            if cancel == "overflow" {
                // B asked already; a new path makes it ask again.
                let p = path(21, 200, 1472);
                assert_eq!(unsafe { wireguard_pmtu_path_v1(n.b.ctx, &p, n.t()) }, 0);
                n.b.path = p;
                n.advance(100);
            }
            let (rb, cap) = n.take_len(B, 160).expect("B's CAP_REQ");
            assert_eq!(n.sent(B, &rb, 160), 0);
            assert_eq!(n.read(A, &cap).0, 1);
            exhausted(&n);
            n.acct.admission().exhaust_response(n.acct.now());
            assert_eq!(t6_f3_poll(&mut n).0, 1, "both are deferred");
            assert_eq!(n.acct.init_waiting(), 1);
            let retry = n.status2().next_deadline_ms.get();
            assert_eq!(retry, n.now + 10, "100 responses per second");
            match cancel {
                "overflow" => {
                    let h = n.report(1128);
                    assert_eq!(n.hint2(&h, &ordinary[..64]), -11);
                }
                "enable" => ended_by(&mut n, cancel),
                _ => {}
            }
            let waiting = usize::from(cancel == "nothing");
            assert_eq!(n.acct.init_waiting(), waiting, "{}", cancel);
            assert_eq!(n.status2().next_deadline_ms.get(), retry, "{}", cancel);
            n.advance(10);
            let (_, ack) = n.take(A).expect("the answer, at its retry");
            assert_eq!(ack.len(), 136, "{}", cancel);
        }
    }

    /// A confirmed 1200 with the search probe above it waiting for a token,
    /// and an ordinary datagram A sent.
    fn search_waits() -> (Net, Vec<u8>) {
        let mut n = Net::v2(&hinted(1, 0));
        let pkt = n.app(A, 200);
        n.send_app(A, &pkt);
        let (r, base) = n.hold(false, |_, b| b.len() == 1200);
        answered(&mut n, &r, &base);
        let ordinary = n.data_sent(A, 1168);
        // The search follows the confirmation after a while.
        for _ in 0..100 {
            exhausted(&n);
            assert_eq!(t6_f3_poll(&mut n).0, 1);
            if n.acct.init_waiting() == 1 {
                break;
            }
            n.advance(100);
        }
        let s = n.status2();
        assert_eq!((s.state, s.confirmed_u), (3, 1200), "a search probe waits");
        (n, ordinary)
    }

    /// B answers A's probe `r`, 40 ms after it was sent.
    fn answered(n: &mut Net, r: &wgp_result_v1, probe: &[u8]) {
        assert_eq!(n.sent(A, r, probe.len()), 0);
        assert_eq!(n.read(B, probe).0, 1);
        let (rb, ack) = n.take_len(B, 136).expect("the probe's answer");
        n.advance(40);
        assert_eq!(n.sent(B, &rb, 136), 0);
        assert_eq!(n.read(A, &ack).0, 1);
    }

    /// The unserialized request's own deadline.
    fn waits_until(n: &Net) -> Option<u64> {
        unsafe { seams::owner(n.a.ctx, |o| o.pending_local_deadline()) }
    }

    /// R2: the same while discovery goes on. A quoted report ends the
    /// waiting search probe and starts again at a smaller size: the new
    /// request goes behind the other context.
    #[test]
    fn pmtu_ffi_hint_v2_tighten_gives_the_waiting_turn_up() {
        for a_first in [false, true] {
            let (mut n, ordinary) = search_waits();
            let mut other = both_wait(&mut n);
            let h = n.report(1100);
            assert_eq!(n.hint2(&h, &ordinary[..64]), 0);
            let s = n.status2();
            assert_eq!((s.hints_applied, s.os_hint_grade), (1, 1));
            assert_ne!(s.state, 6);
            assert!(n.a.canceled.is_empty());
            let waiting = n.acct.init_waiting();
            let trace = grants(&mut n, &mut other, a_first, 2_000);
            assert_eq!(trace[0], ('o', 100), "A first {}: {:?}", a_first, trace);
            assert!(trace[1..].iter().any(|g| g.0 == 'A'), "{:?}", trace);
            assert_eq!(waiting, 1);
        }
    }

    /// R2.1: a report that only names the flow brings the confirmation
    /// forward, once, and that ends the waiting search probe long before its
    /// own deadline. The reason is that of an expired wait; the place is not
    /// kept, because the confirmation is paced and could not use it.
    #[test]
    fn pmtu_ffi_hint_v2_preempted_search_releases_turn() {
        for a_first in [false, true] {
            let (mut n, _) = search_waits();
            let mut other = both_wait(&mut n);
            let was = n.status2();
            let retry = was.next_deadline_ms.get();
            assert_eq!((was.pending_count, retry), (1, n.now + 100));
            assert!(was.confirmation_due_ms.get() > n.now + 10_000);
            assert!(waits_until(&n).unwrap() > n.now, "not an expired wait");
            let lease = unsafe { seams::owner(n.a.ctx, |o| o.lease_expiry()) };
            assert!(lease.unwrap() > was.confirmation_due_ms.get());
            let last = n.last_handle(A);
            let h = n.report(1100);
            assert_eq!(n.hint2(&h, &[]), 0);
            let s = n.status2();
            assert_eq!((s.hints_applied, s.os_hint_grade), (1, 2));
            assert_eq!((s.state, s.confirmed_u, s.pending_count), (3, 1200, 0));
            assert_eq!(s.confirmation_due_ms.get(), n.now, "due at once");
            let kept = unsafe { seams::owner(n.a.ctx, |o| o.lease_expiry()) };
            assert_eq!(kept, lease, "the confirmation holds no longer");
            // A second report does not pull again; nothing was put out.
            let h = n.report(1099);
            assert!(n.hint2(&h, &[]) >= 0);
            assert_eq!(n.status2().confirmation_due_ms.get(), n.now);
            assert_eq!(n.last_handle(A), last, "no output");
            assert!(n.a.canceled.is_empty(), "no kind 6");
            let left = (n.status2().next_deadline_ms.get(), n.acct.init_waiting());
            let trace = grants(&mut n, &mut other, a_first, 900);
            println!(
                "A first {}: deadline and waiting {:?}, {:?}",
                a_first, left, trace
            );
            assert_eq!(trace, [('o', 100)], "A first {}", a_first);
            assert_ne!(left.0, retry, "no retry left");
            assert_eq!(left.1, 1, "only the other waits");
            // Paced and eligible: the confirmation of 1200, and its answer.
            step(&mut n, &mut other, 100);
            let (r, probe) = n.take(A).expect("the confirmation");
            assert_eq!((probe.len(), n.acct.init_waiting()), (1200, 0));
            answered(&mut n, &r, &probe);
            let s = n.status2();
            assert_eq!((s.state, s.confirmed_u), (3, 1200));
            assert!(s.confirmation_age_ms.get() <= 40, "confirmed anew");
            assert!(s.confirmation_due_ms.get() > n.now + 29_000);
        }
    }

    /// The same, with the confirmation due before the second probe's own
    /// deadline, 32 s after the first one began to wait. It is due after 30
    /// to 33 s, at random, so more than half of the draws will do. Returns
    /// the due time and the first probe's deadline too.
    fn search_waits_past_the_due_time() -> (Net, u64, u64) {
        for _ in 0..64 {
            let (mut n, _) = search_waits();
            let due = n.status2().confirmation_due_ms.get();
            let first = waits_until(&n).unwrap();
            if due < first + 16_000 {
                return (n, due, first);
            }
        }
        panic!("64 draws, all of them late");
    }

    /// Withhold every token until `until`, with application data both ways;
    /// A waits all along.
    fn withheld(n: &mut Net, until: u64) {
        while n.now < until {
            n.advance((until - n.now).min(500));
            for from in [A, B] {
                let data = n.data_sent(from, 100);
                assert_eq!(n.read(!from, &data).0, 0);
            }
            exhausted(n);
            assert_eq!(t6_f3_poll(n).0, 1, "at {}", n.now);
            assert_eq!(n.acct.init_waiting(), 1, "a wait keeps its place");
        }
    }

    /// R2.1: the same when the confirmation comes due by itself. The search
    /// probes before it expired waiting and were replaced in their place.
    /// The confirmation asks afresh, as an urgent one, and so goes first.
    #[test]
    fn pmtu_ffi_v2_due_confirmation_releases_the_search_s_turn() {
        for a_first in [false, true] {
            let (mut n, due, first) = search_waits_past_the_due_time();
            withheld(&mut n, due - 100);
            exhausted(&n);
            let mut other = both_wait(&mut n);
            let deadline = waits_until(&n).expect("a search probe waits");
            assert!(deadline > first, "earlier ones expired");
            assert!(deadline > due, "this one did not");
            step(&mut n, &mut other, 100);
            assert_eq!(n.status2().confirmation_due_ms.get(), due);
            assert_eq!(n.acct.init_waiting(), 1, "only the other waits");
            assert!(n.a.canceled.is_empty());
            // Eligible at once or paced, but urgent whenever it asks.
            while waits_until(&n).is_none() {
                step(&mut n, &mut other, 100);
                n.status2();
                exhausted(&n);
                assert!(!granted(&mut other));
            }
            exhausted(&n);
            assert!(!granted(&mut other) && !granted(&mut n));
            let trace = grants(&mut n, &mut other, a_first, 300);
            assert_eq!(trace, [('A', 100), ('o', 200)], "A first {}", a_first);
        }
    }

    /// R2.1: a confirmation that waits when the confirmed size runs out is
    /// canceled before its own deadline, so its place goes as well.
    #[test]
    fn pmtu_ffi_v2_ended_lease_releases_the_confirmation_s_turn() {
        let (mut n, _) = search_waits();
        let end = unsafe { seams::owner(n.a.ctx, |o| o.lease_expiry()) }.unwrap();
        // The confirmations wait 16 s each from just after they are due, so
        // the third one's deadline is just after the end, 48 s later.
        let due = n.status2().confirmation_due_ms.get();
        assert_eq!(end, due + 48_000);
        withheld(&mut n, due - 1);
        n.advance(2);
        withheld(&mut n, end - 100);
        assert!(waits_until(&n).unwrap() > end, "its own deadline is later");
        assert_eq!((n.acct.init_waiting(), n.status2().confirmed_u), (1, 1200));
        n.advance(100);
        assert_eq!(n.status2().confirmed_u, 0);
        assert_eq!(n.acct.init_waiting(), 0);
    }

    /// A with an answer and an initiation deferred, and its response retry.
    fn both_deferred() -> (Net, u64) {
        let mut n = Net::v2(&routed(0));
        n.handshake_by_hand();
        let (rb, cap) = n.take_len(B, 160).expect("B's CAP_REQ");
        assert_eq!(n.sent(B, &rb, 160), 0);
        assert_eq!(n.read(A, &cap).0, 1);
        let retry = defer_both(&mut n);
        (n, retry)
    }

    fn defer_both(n: &mut Net) -> u64 {
        exhausted(n);
        n.acct.admission().exhaust_response(n.acct.now());
        assert_eq!(t6_f3_poll(n).0, 1, "both are deferred");
        let retry = n.status2().next_deadline_ms.get();
        assert_eq!(retry, n.now + 10, "100 responses per second");
        retry
    }

    /// Time without application data: A only sends keepalives, and services
    /// its waiting request at that request's own deadline too.
    fn quiet(n: &mut Net, until: u64) {
        while n.now < until {
            let next = waits_until(n).filter(|&d| d > n.now).unwrap_or(until);
            n.advance((until.min(next) - n.now).min(500));
            exhausted(n);
            if let Some((r, b)) = n.take(A) {
                assert_eq!(b.len(), 32, "a keepalive, no activity");
                assert_eq!(n.sent(A, &r, b.len()), 0);
            }
            assert_eq!(n.acct.init_waiting(), 1, "a wait keeps its place");
        }
    }

    /// A confirmation waits `late_by` after it is due and is replaced at its
    /// own deadline twice, so the third one's is that much after the end of
    /// the lease. The last traffic is `idle_from` after the due time; until
    /// 100 ms before the end only keepalives follow, then another context
    /// joins. Returns both contexts, the due time and the end.
    fn confirmation_waits_to_the_end(late_by: u64, idle_from: u64) -> (Net, Net, u64, u64) {
        let (mut n, due, _) = search_waits_past_the_due_time();
        let end = unsafe { seams::owner(n.a.ctx, |o| o.lease_expiry()) }.unwrap();
        assert_eq!(end, due + 48_000);
        withheld(&mut n, due - 100);
        n.advance(100 + late_by);
        exhausted(&n);
        assert_eq!(t6_f3_poll(&mut n).0, 1);
        assert_eq!(waits_until(&n), Some(due + late_by + 16_000));
        withheld(&mut n, due + idle_from);
        assert_eq!(waits_until(&n), Some(due + late_by + 32_000));
        quiet(&mut n, end - 100);
        assert_eq!(waits_until(&n), Some(end + late_by));
        let other = both_wait(&mut n);
        let s = n.status2();
        assert_eq!((s.confirmed_u, s.pending_count), (1200, 1));
        (n, other, due, end)
    }

    /// When a confirmed size ends, together with the request that waited to
    /// renew it and with all activity, nothing is asked for any more: the
    /// place and its retry go at once, whether the host calls at that moment
    /// or later, also past the request's own deadline.
    #[test]
    fn pmtu_ffi_v2_expired_idle_lease_releases_turn() {
        for (late_by, call) in [(0, 0), (0, 50), (30, 50)] {
            for a_first in [false, true] {
                let (mut n, mut other, due, end) = confirmation_waits_to_the_end(late_by, 18_000);
                step(&mut n, &mut other, 100 + call);
                exhausted(&n);
                let s = n.status2();
                let waiting = n.acct.init_waiting();
                let next = s.next_deadline_ms.get();
                let trace = grants(&mut n, &mut other, a_first, 2_200);
                eprintln!(
                    "due {} end {} deadline +{} call +{} A first {}: state {} pending {} waiting {} next {} {:?}",
                    due, end, late_by, call, a_first, s.state, s.pending_count, waiting, next, trace
                );
                assert_eq!((s.state, s.confirmed_u, s.pending_count), (5, 0, 0));
                assert_eq!(trace, [('o', 100)], "call +{}, A first {}", call, a_first);
                assert_eq!(waiting, 1, "only the other waits");
                assert!(next == 0 || next > end + call + 100, "no retry: {}", next);
                assert!(n.a.canceled.is_empty(), "nothing was serialized");
                assert_eq!(n.status2().pending_count, 0);
            }
        }
    }

    /// The same end with activity still ahead: the confirmation's place goes
    /// to the request that replaces it, until activity ends as well.
    #[test]
    fn pmtu_ffi_v2_expired_active_lease_keeps_turn() {
        for (late_by, call) in [(0, 0), (0, 50), (30, 50)] {
            for a_first in [false, true] {
                let (mut n, mut other, due, end) = confirmation_waits_to_the_end(late_by, 19_000);
                step(&mut n, &mut other, 100 + call);
                exhausted(&n);
                let s = n.status2();
                let waiting = n.acct.init_waiting();
                let trace = grants(&mut n, &mut other, a_first, 300);
                eprintln!(
                    "due {} end {} deadline +{} call +{} A first {}: state {} pending {} waiting {} {:?}",
                    due, end, late_by, call, a_first, s.state, s.pending_count, waiting, trace
                );
                assert_eq!((s.state, s.confirmed_u, s.pending_count), (5, 0, 1));
                assert_eq!(waiting, 2, "the replacement waits in its place");
                assert_eq!(trace, [('A', 100), ('o', 200)], "A first {}", a_first);
            }
        }
        // Never granted, the replacement ends with the activity.
        let (mut n, mut other, _, end) = confirmation_waits_to_the_end(0, 19_000);
        for at in [end, end + 900] {
            let ms = at - n.now;
            step(&mut n, &mut other, ms);
            exhausted(&n);
            assert!(!granted(&mut other) && !granted(&mut n));
            assert_eq!((n.acct.init_waiting(), n.status2().pending_count), (2, 1));
        }
        step(&mut n, &mut other, 100);
        assert_eq!(n.status2().pending_count, 0);
        assert_eq!(n.acct.init_waiting(), 1);
        assert_eq!(grants(&mut n, &mut other, true, 300), [('o', 100)]);
    }

    /// A's request ends at its own deadline `at`, and the call's own limit
    /// refuses the replacement at once: the next one is paced, so for 1 s a
    /// place is kept and nothing pends.
    fn refused_at(n: &mut Net, at: u64) {
        assert_eq!((n.now, waits_until(n)), (at - 1, Some(at)));
        n.advance(1);
        n.lim = limits(1472, 1472, 1_000);
        assert_eq!(t6_f3_poll(n).0, 1);
        n.lim = open_limits();
        assert_eq!(waits_until(n), None, "the new request is refused");
        assert_eq!((n.acct.init_waiting(), n.status2().pending_count), (1, 0));
    }

    /// The place kept for a paced replacement stays for it, but goes when
    /// activity ends first.
    #[test]
    fn pmtu_ffi_v2_refused_request_s_place_goes_with_the_activity() {
        for (idle_in, kept) in [(500, 0), (1_500, 1)] {
            let (mut n, _) = search_waits();
            let due = n.status2().confirmation_due_ms.get();
            let refused = due + 16_000;
            withheld(&mut n, refused + idle_in - 30_000);
            quiet(&mut n, due - 1);
            n.advance(1);
            exhausted(&n);
            assert_eq!(t6_f3_poll(&mut n).0, 1, "the confirmation waits");
            quiet(&mut n, refused - 1);
            refused_at(&mut n, refused);
            for (ms, pending, waiting) in [(499, 0, 1), (1, 0, kept), (500, kept, kept)] {
                n.advance(ms);
                let s = n.status2();
                let have = (s.pending_count as usize, n.acct.init_waiting());
                eprintln!(
                    "idle +{}: at +{} state {} pending, waiting {:?}",
                    idle_in,
                    n.now - refused,
                    s.state,
                    have
                );
                assert_eq!(have, (pending, waiting), "at +{}", n.now - refused);
            }
        }
    }

    /// The kept place goes with the session, although traffic was recent:
    /// what a later session asks for waits its own turn. The peer stops
    /// answering, and the session ends after 90 s of failed handshakes, at a
    /// time drawn at random; every request is refused from well before, so
    /// a place is kept when it does. Noise needs the mock clock for this.
    #[cfg(feature = "mock-instant")]
    #[test]
    fn pmtu_ffi_v2_refused_request_s_place_goes_with_the_session() {
        let (mut n, _) = search_waits();
        let mut kept = false;
        while n.status2().session_generation.get() != 0 {
            assert!(n.now < 180_000, "the session ends");
            kept = n.now > 100_000;
            if kept {
                n.lim = limits(1472, 1472, 1_000);
                // The second one refuses the first one's replacement.
                for _ in 0..2 {
                    while let Some((r, b)) = n.take(A) {
                        assert_eq!(b.len(), 148, "a handshake retry");
                        assert_eq!(n.sent(A, &r, b.len()), 0);
                    }
                }
                n.lim = open_limits();
                let s = n.status2();
                assert_eq!((n.acct.init_waiting(), s.pending_count), (1, 0));
            }
            n.advance(500);
            exhausted(&n);
            let pkt = n.app(A, 100);
            let (ret, r, out) = n.write(A, &pkt);
            if (ret, r.kind) == (0, 1) {
                assert_eq!(n.sent(A, &r, out.len()), 0);
            }
            if !kept {
                t6_f3_poll(&mut n);
            }
        }
        eprintln!(
            "session ended at {}: waiting {}",
            n.now,
            n.acct.init_waiting()
        );
        assert!(kept);
        assert_eq!((n.status2().pending_count, n.acct.init_waiting()), (0, 0));
    }

    /// Refuses the request A waits with; its replacement is paced, so for a
    /// second a place is kept and nothing pends.
    fn refused_now(n: &mut Net) {
        n.lim = limits(1472, 1472, 1_000);
        assert_eq!(t6_f3_poll(n).0, 1);
        n.lim = open_limits();
        assert_eq!((n.acct.init_waiting(), n.status2().pending_count), (1, 0));
    }

    /// A confirmed 1472, then a report about one of two datagrams sent there
    /// brought A back to 1200 with a bound of 1272. The search probe above
    /// 1200 waits. Returns the other datagram, and a request of B's.
    fn second_search_waits() -> (Net, Vec<u8>, Vec<u8>) {
        let (mut n, _) = search_waits();
        // B's own first probe got no answer: it asks again 16 s later.
        withheld(&mut n, 17_000);
        let mut asked = None;
        for _ in 0..30 {
            n.advance(100);
            asked = n.take(B);
            if asked.is_some() {
                break;
            }
        }
        let (rb, request) = asked.expect("B's request");
        assert_eq!((request.len(), n.sent(B, &rb, 1200)), (1200, 0));
        n.advance(100);
        let (r, probe) = n.take_len(A, 1472).expect("the search probe");
        answered(&mut n, &r, &probe);
        assert_eq!(n.status2().confirmed_u, 1472);
        let (one, two) = (n.data_sent(A, 1400), n.data_sent(A, 1400));
        let h = n.report(1300);
        assert_eq!(n.hint2(&h, &one[..64]), 0);
        assert_eq!(n.status2().search_bound_u, 1272);
        n.advance(1_000);
        let (r, base) = n.take_len(A, 1200).expect("Base");
        answered(&mut n, &r, &base);
        n.advance(1_000);
        exhausted(&n);
        assert_eq!(t6_f3_poll(&mut n).0, 1);
        let s = n.status2();
        assert_eq!((s.state, s.confirmed_u, s.pending_count), (3, 1200, 1));
        assert_eq!(n.acct.init_waiting(), 1);
        (n, two, request)
    }

    /// R2.4: a second report ends the search while a refused probe's
    /// replacement is paced. The next request is the confirmation, half a
    /// minute later, and that waits its own turn: the place and its retry go
    /// at once. An answer that waits for its budget is not concerned.
    #[test]
    fn pmtu_ffi_hint_v2_completed_search_releases_turn() {
        for answer in [false, true] {
            let (mut n, two, request) = second_search_waits();
            let retry = n.status2().next_deadline_ms.get();
            assert_eq!(retry, n.now + 100, "the deferred initiation's retry");
            refused_now(&mut n);
            if answer {
                n.acct.admission().exhaust_response(n.acct.now());
                assert_eq!(n.read(A, &request).0, 1);
                assert_eq!(t6_f3_poll(&mut n).0, 1, "the answer is deferred");
                assert_eq!(n.status2().next_deadline_ms.get(), n.now + 10);
            }
            let attempts = n.status2().attempts;
            let h = n.report(1228);
            assert_eq!(n.hint2(&h, &two[..64]), 0);
            let s = n.status2();
            let due = s.confirmation_due_ms.get();
            eprintln!(
                "answer {}: at {} state {} pending {} waiting {} retry was {} next {} due {}",
                answer,
                n.now,
                s.state,
                s.pending_count,
                n.acct.init_waiting(),
                retry,
                s.next_deadline_ms.get(),
                due
            );
            assert_eq!((s.hints_applied, s.state, s.pending_count), (2, 4, 0));
            assert_eq!((s.confirmed_u, s.search_bound_u), (1200, 1200));
            assert!(due > n.now + 25_000);
            assert_eq!(n.acct.init_waiting(), 0, "nothing will be asked for");
            let next = s.next_deadline_ms.get();
            if answer {
                assert_eq!(next, n.now + 10, "the answer's own retry");
                n.advance(10);
                let (r, ack) = n.take_len(A, 136).expect("the answer");
                assert_eq!(n.sent(A, &r, 136), 0);
                assert_eq!(n.read(B, &ack).0, 1, "B takes it");
            } else {
                assert!(next > n.now + 100, "no retry: {}", next);
            }
            for _ in 0..12 {
                n.advance(100);
                assert!(!granted(&mut n));
                assert_eq!(n.acct.init_waiting(), 0);
            }
            assert!(n.a.canceled.is_empty(), "nothing was serialized");
            let s = n.status2();
            assert_eq!((s.state, s.confirmed_u), (4, 1200));
            assert_eq!((s.pending_count, s.attempts), (0, attempts), "no loss");
        }
    }

    /// The same report with room left for a smaller probe: that one follows
    /// at the pace, in the refused one's place, ahead of a later context.
    #[test]
    fn pmtu_ffi_hint_v2_tightened_search_keeps_the_kept_turn() {
        for a_first in [false, true] {
            let (mut n, two, _) = second_search_waits();
            refused_now(&mut n);
            let refused = n.now;
            let h = n.report(1260);
            assert_eq!(n.hint2(&h, &two[..64]), 0);
            let s = n.status2();
            assert_eq!((s.hints_applied, s.state, s.pending_count), (2, 3, 0));
            assert_eq!((s.confirmed_u, s.search_bound_u), (1200, 1232));
            assert_eq!(n.acct.init_waiting(), 1);
            let mut other = both_wait(&mut n);
            while n.now < refused + 1_000 {
                assert_eq!(n.status2().pending_count, 0, "at {}", n.now);
                step(&mut n, &mut other, 100);
                exhausted(&n);
                assert!(!granted(&mut other) && !granted(&mut n));
                assert_eq!(n.acct.init_waiting(), 2);
            }
            assert_eq!(n.status2().pending_count, 1, "at the pace");
            // The first grant is A's, whichever is serviced first.
            step(&mut n, &mut other, 100);
            let mut trace = Vec::new();
            for a in [a_first, !a_first] {
                if a {
                    if let Some((r, probe)) = n.take(A) {
                        trace.push(('A', probe.len()));
                        answered(&mut n, &r, &probe);
                        other.now = n.now;
                    }
                } else if granted(&mut other) {
                    trace.push(('o', 0));
                }
            }
            eprintln!("A first {}: {:?}", a_first, trace);
            assert_eq!(trace, [('A', 1232)], "A first {}", a_first);
            assert_eq!(n.status2().confirmed_u, 1232);
        }
    }

    /// A finished search whose size a report takes back starts from the base
    /// again, long before its next raise: a refused base keeps the place.
    #[test]
    fn pmtu_ffi_hint_v2_new_base_keeps_the_kept_turn() {
        let (mut n, _) = search_waits();
        n.advance(100);
        let (r, probe) = n.take_len(A, 1472).expect("the search probe");
        answered(&mut n, &r, &probe);
        n.advance(1_000);
        let s = n.status2();
        assert_eq!((s.state, s.confirmed_u), (4, 1472), "finished");
        let sent = n.data_sent(A, 1400);
        let h = n.report(1300);
        assert_eq!(n.hint2(&h, &sent[..64]), 0);
        exhausted(&n);
        assert_eq!(t6_f3_poll(&mut n).0, 1, "Base waits");
        let s = n.status2();
        assert_eq!((s.state, s.confirmed_u, s.pending_count), (2, 0, 1));
        refused_now(&mut n);
        for (ms, pending) in [(999, 0), (1, 1)] {
            n.advance(ms);
            let have = (n.status2().pending_count, n.acct.init_waiting());
            assert_eq!(have, (pending, 1), "{} ms later", ms);
        }
        let (r, base) = n.take_len(A, 1200).expect("Base");
        answered(&mut n, &r, &base);
        assert_eq!(n.status2().confirmed_u, 1200);
    }

    /// A finished search still confirms its size. When that confirmation is
    /// due and refused, its replacement is only paced and keeps the place.
    #[test]
    fn pmtu_ffi_v2_due_complete_confirmation_keeps_turn() {
        let (mut n, two, _) = second_search_waits();
        refused_now(&mut n);
        let h = n.report(1228);
        assert_eq!(n.hint2(&h, &two[..64]), 0);
        let s = n.status2();
        assert_eq!((s.state, s.confirmed_u, s.pending_count), (4, 1200, 0));
        let due = s.confirmation_due_ms.get();
        while n.now < due {
            assert_eq!(n.status2().pending_count, 0, "not before it is due");
            n.advance((due - n.now).min(5_000));
            for from in [A, B] {
                let data = n.data_sent(from, 100);
                assert_eq!(n.read(!from, &data).0, 0);
            }
        }
        exhausted(&n);
        assert_eq!(t6_f3_poll(&mut n).0, 1);
        assert_eq!(n.status2().pending_count, 1, "the confirmation waits");
        refused_now(&mut n);
        for (ms, pending) in [(0, 0), (999, 0), (1, 1)] {
            n.advance(ms);
            let s = n.status2();
            eprintln!(
                "due {} at +{}: state {} pending {} waiting {}",
                due,
                n.now - due,
                s.state,
                s.pending_count,
                n.acct.init_waiting()
            );
            assert_eq!((s.state, s.confirmation_due_ms.get()), (4, due));
            assert_eq!((s.pending_count, n.acct.init_waiting()), (pending, 1));
        }
        let (r, probe) = n.take_len(A, 1200).expect("the confirmation");
        assert_eq!(n.acct.init_waiting(), 0);
        answered(&mut n, &r, &probe);
        let s = n.status2();
        assert_eq!((s.state, s.confirmed_u), (4, 1200));
        assert!(s.confirmation_due_ms.get() > n.now + 29_000, "anew");
    }

    /// R2.2: the answer is serialized before its retry time when the budget,
    /// which runs on its own clock, refills first. The retry ends with the
    /// deferral, not with the output, and no later answer takes it over.
    #[test]
    fn pmtu_ffi_v2_serialized_response_retires_retry() {
        for (cancel, clocks) in [
            (true, "accounting"),
            (false, "accounting"),
            (true, "both"),
            (false, "both"),
        ] {
            let (mut n, retry) = both_deferred();
            if cancel {
                ended_by(&mut n, "enable");
            }
            assert_eq!(n.status2().next_deadline_ms.get(), retry, "still needed");
            match clocks {
                "both" => n.advance(10),
                _ => n.acct.set_manual(n.now + 20),
            }
            let what = format!("canceled {}, {}", cancel, clocks);
            let (r, ack) = n.take(A).expect("the answer");
            assert_eq!(ack.len(), 136, "{}", what);
            let held = n.status2().next_deadline_ms.get();
            // What is left: the initiation's own retry, or its pacing.
            let left = match (cancel, clocks) {
                (false, "both") => n.now + 90,
                (false, _) => n.now + 80,
                _ => 2_000,
            };
            println!(
                "{}: host {} accounting {} retry {} held {}",
                what,
                n.now,
                n.acct.now().0,
                retry,
                held
            );
            assert_eq!(held, left, "{}", what);
            assert_eq!(n.acct.init_waiting(), usize::from(!cancel), "{}", what);
            assert_eq!(n.sent(A, &r, 136), 0, "{}", what);
            assert_eq!(n.sent(A, &r, 136), -7, "{}: once", what);
            assert_eq!(n.status2().next_deadline_ms.get(), left, "{}", what);
            assert_eq!(n.read(B, &ack).0, 1, "{}: B takes it", what);
            assert!(n.take(A).is_none(), "{}: no second answer", what);
        }
    }

    /// R2.2: an answer that a path change ended leaves no retry to the next
    /// one, and the next one's own deferral counts again.
    #[test]
    fn pmtu_ffi_v2_dropped_response_leaves_no_retry_to_the_next() {
        let mut n = Net::v2(&routed(0));
        n.handshake_by_hand();
        let mut caps = Vec::new();
        for generation in [21, 22] {
            let (rb, cap) = n.take_len(B, 160).expect("B's CAP_REQ");
            assert_eq!(n.sent(B, &rb, 160), 0);
            caps.push(cap);
            let p = path(generation, 200, 1472);
            assert_eq!(unsafe { wireguard_pmtu_path_v1(n.b.ctx, &p, n.t()) }, 0);
            n.b.path = p;
            n.advance(1_000);
        }
        assert_eq!(n.read(A, &caps[0]).0, 1);
        let retry = defer_both(&mut n);
        ended_by(&mut n, "path");
        assert_ne!(n.status2().next_deadline_ms.get(), retry, "ended");
        assert_eq!(n.read(A, &caps[1]).0, 1);
        assert_ne!(n.status2().next_deadline_ms.get(), retry, "not reused");
        n.advance(5);
        n.acct.admission().exhaust_response(n.acct.now());
        assert!(n.take(A).is_none(), "deferred");
        assert_eq!(n.status2().next_deadline_ms.get(), n.now + 10, "its own");
        n.advance(10);
        assert_eq!(n.take(A).expect("the answer").1.len(), 136);
    }

    /// R2: a stop ends the place at once, too.
    #[test]
    fn pmtu_ffi_v2_stop_gives_the_waiting_turn_up() {
        for a_first in [false, true] {
            let mut n = Net::v2(&routed(0));
            n.handshake_by_hand();
            let mut other = both_wait(&mut n);
            arm(&n, |o| o.stop_for_test());
            assert_eq!(n.acct.init_waiting(), 1);
            let trace = grants(&mut n, &mut other, a_first, 300);
            assert_eq!(trace, [('o', 100)], "A first {}", a_first);
        }
    }

    /// Entropy whose 16-byte draws are `next` first.
    struct Scripted {
        next: Vec<[u8; 16]>,
    }
    impl crate::noise::pmtu_control::ControlEntropy for Scripted {
        fn fill(&mut self, b: &mut [u8]) -> Result<(), crate::noise::pmtu_control::EntropyFailure> {
            crate::noise::pmtu_control::OsEntropy.fill(b)?;
            if b.len() == 16 && !self.next.is_empty() {
                b.copy_from_slice(&self.next.remove(0));
            }
            Ok(())
        }
    }

    fn script(n: &Net, next: &[[u8; 16]]) {
        let next = next.to_vec();
        arm(n, |o| o.set_entropy(Box::new(Scripted { next })));
    }

    /// Epoch values of this test's own; never a value in use elsewhere.
    const NOW_IN_FORCE: [u8; 16] = [0xa1; 16];
    const FRESH: [u8; 16] = [0xb2; 16];
    const FRESH2: [u8; 16] = [0xc3; 16];

    /// R3's rule against the controller itself, before the first session
    /// (which restarts nothing) and after it.
    #[test]
    fn pmtu_ffi_v2_epoch_rule_is_the_controller_s_own() {
        let mut n = Net::v2(&routed(I));
        script(&n, &[NOW_IN_FORCE]);
        assert_eq!(n.update2(&secondary(1, I, TARGET), &None), 0);
        for first in [true, false] {
            for (entry, update, want) in [
                (None, NOW_IN_FORCE, false),
                (None, FRESH, true),
                (Some(FRESH), FRESH2, true),
                (Some(NOW_IN_FORCE), NOW_IN_FORCE, false),
                (Some(NOW_IN_FORCE), FRESH, first),
                (Some(FRESH), FRESH, first),
                (Some(FRESH), NOW_IN_FORCE, !first),
            ] {
                let got = unsafe { seams::owner(n.a.ctx, |o| o.epochs_fresh(entry, update)) };
                assert_eq!(got, (want, want), "first {} {:?}", first, (entry, update));
            }
            if first {
                n.handshake_by_hand();
            }
        }
    }

    /// R3: a repeated epoch value is a failed draw (U7, -9): found before
    /// the entry, against the epoch in force where it would be used.
    #[test]
    fn pmtu_ffi_secondary_v2_refuses_a_repeated_epoch_before_entry() {
        // (what, entry, its draws and then the update's, the code)
        type Row = (&'static str, u64, &'static [[u8; 16]], i32);
        let mut rows: Vec<Row> = vec![
            ("no session change, repeated", 0, &[NOW_IN_FORCE], -9),
            ("no session change, distinct", 0, &[FRESH], 0),
            (
                "a request's deadline, repeated",
                16_000,
                &[NOW_IN_FORCE],
                -9,
            ),
        ];
        #[cfg(feature = "mock-instant")]
        rows.extend::<Vec<Row>>(vec![
            ("the session's value repeated", 200_000, &[FRESH, FRESH], -9),
            ("the session repeats", 200_000, &[NOW_IN_FORCE, FRESH], -9),
            ("both repeat", 200_000, &[NOW_IN_FORCE, NOW_IN_FORCE], -9),
            ("all distinct", 200_000, &[FRESH, FRESH2], 0),
            (
                "the replaced value returns",
                200_000,
                &[FRESH, NOW_IN_FORCE],
                0,
            ),
        ]);
        rows.sort_by_key(|r| r.1);
        for (what, delay, draws, want) in rows {
            for (tier, mask) in [(I, 1), (I, 4), (R, 2), (R, 3)] {
                let what = format!("{}, tier {} mask {}", what, tier, mask);
                let (u, c) = (
                    secondary(mask, if mask & 1 != 0 { tier } else { 0 }, OTHER),
                    (mask & 2 != 0).then(|| credential(KEY2)),
                );
                let mut n = Net::silent(&routed(tier));
                // An update whose own value the test knows.
                let same = match tier {
                    R => (secondary(2, 0, TARGET), Some(credential(KEY))),
                    _ => (secondary(1, I, TARGET), None),
                };
                script(&n, &[NOW_IN_FORCE]);
                assert_eq!(n.update2(&same.0, &same.1), 0, "{}", what);
                n.settle();
                n.advance(delay);
                script(&n, draws);
                let before = unsafe { seams::owner(n.a.ctx, |o| o.test_binding()) };
                let was = untouched(&mut n);
                assert_eq!(n.update2(&u, &c), want, "{}", what);
                let after = unsafe { seams::owner(n.a.ctx, |o| o.test_binding()) };
                assert!(
                    !unsafe { seams::owner(n.a.ctx, |o| o.stopped()) },
                    "{}",
                    what
                );
                if want != 0 {
                    assert_eq!(untouched(&mut n), was, "{}", what);
                    assert_eq!(after, before, "{}", what);
                    // Generations come first: no value is judged without room.
                    arm(&n, |o| o.set_controller_counter("evidence", u64::MAX));
                    script(&n, draws);
                    assert_eq!(n.update2(&u, &c), -4, "{}", what);
                    arm(&n, |o| {
                        o.set_controller_counter("evidence", before.evidence)
                    });
                    script(&n, &[]);
                    assert_eq!(n.update2(&u, &c), 0, "{}: distinct values", what);
                }
                let now = unsafe { seams::owner(n.a.ctx, |o| o.test_binding()) };
                assert!(now.evidence > before.evidence, "{}", what);
            }
        }
    }
}
