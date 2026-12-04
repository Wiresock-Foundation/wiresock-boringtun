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
        let (ra, ca) = create(ta, &config(policy_a), &pa, start);
        let (rb, cb) = create(tb, &config(policy_b), &pb, start);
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
    let (mut net, pkt) = attached_pair();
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
