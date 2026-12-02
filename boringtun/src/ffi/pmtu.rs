// Copyright (c) 2026 Vadim Smirnov (doing business as WireSock). All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

//! The additive DPLPMTUD C ABI, version 1 (R3 section 9).
//!
//! Nine `wireguard_pmtu_*_v1` entry points drive one `wireguard_pmtu_v1`
//! context exclusively attached to an existing `wireguard_tunnel`. Every
//! record is a `wgp_hdr` followed by `uint32_t`, `uint8_t` arrays and
//! `wgp_u64` pairs only -- size and alignment identical on i686 and x86_64,
//! no padding, native-endian scalars. The exact layouts are pinned by
//! compile-time assertions here and by the C and C++ probes in `scripts/`.
//!
//! The memory protocol, in the order the code below follows it:
//!
//! 1. Every mandatory pointer is non-NULL and 4-byte aligned; a data pointer
//!    may be NULL only with a zero length. Every range's end is computed with
//!    checked arithmetic.
//! 2. Every record's header is read (16 bytes) and checked: `struct_size` in
//!    `known..=1024`, `abi_version` 1, `flags` and `reserved` 0; then every
//!    byte of `[known, struct_size)` must be zero. Nested headers (the
//!    candidate path inside `wgp_rx_v1`) must declare exactly their known
//!    size.
//! 3. No two of the call's ranges -- `src`, `dst` and every record at its
//!    declared size -- overlap.
//! 4. Only then is any field read, any slice formed and any lock taken.
//!
//! A failure in steps 1-3 returns -1 or -2 and writes nothing, not even the
//! result record. Every other return writes the whole known part of the
//! result record (bytes `[16, 96)`): the caller's header and any extension
//! tail are never written. Arbitrary dangling addresses cannot be made safe
//! here: the caller supplies memory readable/writable for every declared
//! size, valid for the duration of the call only -- nothing is retained.
//!
//! Locks: the context's own mutex, then the tunnel's, then (briefly) the
//! process accounting leaves. No host code runs under any of them: lines
//! the logging callback would receive during a call are held and delivered
//! after every lock is released (`super::deferred_logs`).
#![allow(non_camel_case_types)]

use std::convert::TryFrom;
use std::mem::{align_of, size_of};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::ptr;

use parking_lot::Mutex;

use crate::noise::pmtu_control::{ControlEntropy, OsEntropy};
use crate::noise::Tunn;
use crate::pmtu::owner::{
    CallDisposition, CallLimits, CallOutcome, HostEvent, InnerFacts, Owner, OwnerConfig,
    OwnerError, OwnerStatus, PathFacts, ProfileUpdate, RefusedCode, RxFacts, QUAL_ALL,
};
use crate::pmtu::shared::Accounting;
use crate::pmtu::{CapabilityOutcome, Family, MonotonicMillis, Policy, Scope, State, Tier};

// ------------------------------------------------------------------ records

/// A 64-bit value as two native `uint32_t`, low word first: size 8,
/// alignment 4 on every target. A numeric pair, not a wire-byte cast.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct wgp_u64 {
    pub lo: u32,
    pub hi: u32,
}

impl wgp_u64 {
    pub fn new(v: u64) -> Self {
        Self {
            lo: v as u32,
            hi: (v >> 32) as u32,
        }
    }
    pub fn get(self) -> u64 {
        u64::from(self.lo) | (u64::from(self.hi) << 32)
    }
}

/// The header every record starts with.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct wgp_hdr {
    pub struct_size: u32,
    pub abi_version: u32,
    pub flags: u32,
    pub reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct wgp_config_v1 {
    pub hdr: wgp_hdr,
    pub policy: u32,
    pub family: u32,
    pub base_u: u32,
    pub floor_u: u32,
    pub maximum_u: u32,
    pub fallback_u: u32,
    pub bootstrap_u: u32,
    pub receive_max_u: u32,
    pub host_features: u32,
    pub profile_id: u32,
    pub reserved: [u32; 2],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct wgp_path_v1 {
    pub hdr: wgp_hdr,
    pub path_generation: wgp_u64,
    pub profile_generation: wgp_u64,
    pub hard_u: u32,
    pub ip_header_bytes: u32,
    pub qualification_bits: u32,
    pub family: u32,
    pub reserved: [u32; 2],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct wgp_rx_v1 {
    pub hdr: wgp_hdr,
    pub candidate_path: wgp_path_v1,
    pub source_family: u32,
    pub source_port: u32,
    pub source_address: [u8; 16],
    pub original_u: u32,
    pub receive_flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct wgp_limits_v1 {
    pub hdr: wgp_hdr,
    pub transport_u: u32,
    pub control_u: u32,
    pub candidate_u: u32,
    pub reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct wgp_inner_v1 {
    pub hdr: wgp_hdr,
    pub local_ipv4: [u8; 4],
    pub local_ipv6: [u8; 16],
    pub address_flags: u32,
    pub reserved: [u32; 6],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct wgp_event_v1 {
    pub hdr: wgp_hdr,
    pub kind: u32,
    pub code: u32,
    pub handle: wgp_u64,
    pub accepted_at_ms: wgp_u64,
    pub path_generation: wgp_u64,
    pub profile_generation: wgp_u64,
    pub actual_u: u32,
    pub numeric_limit_u: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct wgp_result_v1 {
    pub hdr: wgp_hdr,
    pub kind: u32,
    pub code: u32,
    pub handle: wgp_u64,
    pub path_generation: wgp_u64,
    pub session_generation: wgp_u64,
    pub profile_generation: wgp_u64,
    pub evidence_generation: wgp_u64,
    pub output_len: u32,
    pub required_len: u32,
    pub allowed_len: u32,
    pub input_consumed: u32,
    pub next_deadline_ms: wgp_u64,
    pub event_flags: u32,
    pub reason: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct wgp_status_v1 {
    pub hdr: wgp_hdr,
    pub state: u32,
    pub tier: u32,
    pub capability_outcome: u32,
    pub reason: u32,
    pub path_generation: wgp_u64,
    pub session_generation: wgp_u64,
    pub profile_generation: wgp_u64,
    pub evidence_generation: wgp_u64,
    pub operational_u: u32,
    pub configured_u: u32,
    pub hinted_u: u32,
    pub confirmed_u: u32,
    pub inner_mps: u32,
    pub upper_u: u32,
    pub confirmation_age_ms: wgp_u64,
    pub next_deadline_ms: wgp_u64,
    pub value_flags: u32,
    pub attempts: u32,
    pub queued_inner_bytes: u32,
    pub pending_count: u32,
    pub confirmation_due_ms: wgp_u64,
    pub evidence_expiry_ms: wgp_u64,
    pub activation_deadline_ms: wgp_u64,
    pub readiness_deadline_ms: wgp_u64,
    pub evidence_scope: u32,
    pub upper_provenance: u32,
    pub operational_provenance: u32,
    pub observed_u: u32,
    pub outstanding_outputs: u32,
    pub inbound_base_seen: u32,
    pub reserved: [u32; 4],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct wgp_update_v1 {
    pub hdr: wgp_hdr,
    pub update_mask: u32,
    pub content_padding_mtu: u32,
    pub keepalive_low: u32,
    pub keepalive_high: u32,
    pub new_profile_generation: wgp_u64,
    pub reserved: [u32; 2],
}

/// The record ABI this library implements.
pub const WGP_ABI_VERSION: u32 = 1;
/// The largest `struct_size` accepted: bounds the zero-tail scan.
pub const WGP_MAX_RECORD_SIZE: u32 = 1024;
const HDR: usize = 16;

macro_rules! pin {
    ($t:ty, $size:expr) => {
        const _: () = assert!(size_of::<$t>() == $size);
        const _: () = assert!(align_of::<$t>() == 4);
    };
}
pin!(wgp_u64, 8);
pin!(wgp_hdr, 16);
pin!(wgp_config_v1, 64);
pin!(wgp_path_v1, 56);
pin!(wgp_rx_v1, 104);
pin!(wgp_limits_v1, 32);
pin!(wgp_inner_v1, 64);
pin!(wgp_event_v1, 64);
pin!(wgp_result_v1, 96);
pin!(wgp_status_v1, 192);
pin!(wgp_update_v1, 48);

// R3 numeric vocabulary.
pub const WGP_OK: i32 = 0;
pub const WGP_NO_OUTPUT: i32 = 1;
pub const WGP_BACKPRESSURE: i32 = 2;
pub const WGP_E_INVALID: i32 = -1;
pub const WGP_E_UNSUPPORTED: i32 = -2;
pub const WGP_E_BOUNDS: i32 = -3;
pub const WGP_E_BUSY: i32 = -4;

const EVENT_SENT: u32 = 1;
const EVENT_WOULD_BLOCK: u32 = 2;
const EVENT_REFUSED: u32 = 3;
const EVENT_UNKNOWN: u32 = 4;
const EVENT_WRITABLE: u32 = 5;
const EVENT_ACTIVATE: u32 = 6;

const RX_TRUNCATED: u32 = 1;
const RX_RETIRED: u32 = 2;
const ADDR_IPV4: u32 = 1;
const ADDR_IPV6: u32 = 2;
const UPDATE_PADDING: u32 = 1;
const UPDATE_KEEPALIVE: u32 = 2;

/// R3 value_flags.
mod value {
    pub(super) const OPERATIONAL: u32 = 1;
    pub(super) const HINTED: u32 = 2;
    pub(super) const CONFIRMED: u32 = 4;
    pub(super) const UPPER: u32 = 8;
    pub(super) const INNER_IPV6_UNSUPPORTED: u32 = 16;
    pub(super) const PROVISIONAL: u32 = 32;
    pub(super) const CONFIRMATION_AGE: u32 = 64;
    pub(super) const NEXT_DEADLINE: u32 = 128;
    pub(super) const CONFIRMATION_DUE: u32 = 256;
    pub(super) const EVIDENCE_EXPIRY: u32 = 512;
    pub(super) const ACTIVATION_DEADLINE: u32 = 1024;
    pub(super) const OBSERVED: u32 = 2048;
    pub(super) const READINESS: u32 = 4096;
}

// ------------------------------------------------------------------ context

const CONTEXT_MAGIC: u64 = 0x5747_504d_5455_0001;

/// The opaque context. Holds the tunnel pointer it was attached to (the
/// host keeps the tunnel alive until destroy) and the portable owner.
pub struct wireguard_pmtu_v1 {
    magic: u64,
    tunnel: *const Mutex<Tunn>,
    owner: Mutex<Owner>,
}

// ------------------------------------------------------------------ validation

type Ret = i32;

fn err(e: OwnerError) -> Ret {
    -(e as i32)
}

/// One declared memory range of a call, for the overlap check.
#[derive(Clone, Copy)]
struct Range(usize, usize);

fn range(p: *const u8, len: usize) -> Result<Option<Range>, Ret> {
    if len == 0 {
        return Ok(None);
    }
    let start = p as usize;
    let end = start.checked_add(len).ok_or(WGP_E_INVALID)?;
    Ok(Some(Range(start, end)))
}

fn disjoint(ranges: &[Option<Range>]) -> Result<(), Ret> {
    let r: Vec<Range> = ranges.iter().flatten().copied().collect();
    for (i, a) in r.iter().enumerate() {
        for b in &r[i + 1..] {
            if a.0 < b.1 && b.0 < a.1 {
                return Err(WGP_E_INVALID);
            }
        }
    }
    Ok(())
}

/// A data buffer: NULL only with a zero length.
fn data(p: *const u8, len: u32) -> Result<Option<Range>, Ret> {
    if p.is_null() {
        return if len == 0 {
            Ok(None)
        } else {
            Err(WGP_E_INVALID)
        };
    }
    range(p, len as usize)
}

/// Steps 1-2 for one record: its declared range, or -1/-2.
unsafe fn record(p: *const u8, known: usize) -> Result<Range, Ret> {
    if p.is_null() || (p as usize) % 4 != 0 {
        return Err(WGP_E_INVALID);
    }
    let h = ptr::read(p as *const wgp_hdr);
    let size = h.struct_size as usize;
    if size < known || h.struct_size > WGP_MAX_RECORD_SIZE {
        return Err(WGP_E_INVALID);
    }
    // The end must be representable before any byte past the header is read.
    let r = range(p, size)?.ok_or(WGP_E_INVALID)?;
    if h.abi_version != WGP_ABI_VERSION || h.flags != 0 || h.reserved != 0 {
        return Err(WGP_E_UNSUPPORTED);
    }
    if !(known..size).all(|i| ptr::read(p.add(i)) == 0) {
        return Err(WGP_E_UNSUPPORTED);
    }
    Ok(r)
}

/// A nested header must declare exactly its known size.
fn nested(h: &wgp_hdr, known: usize) -> Result<(), Ret> {
    if h.struct_size as usize != known {
        return Err(WGP_E_INVALID);
    }
    if h.abi_version != WGP_ABI_VERSION || h.flags != 0 || h.reserved != 0 {
        return Err(WGP_E_UNSUPPORTED);
    }
    Ok(())
}

unsafe fn context<'a>(ctx: *mut wireguard_pmtu_v1) -> Result<&'a wireguard_pmtu_v1, Ret> {
    if ctx.is_null() || (ctx as usize) % align_of::<wireguard_pmtu_v1>() != 0 {
        return Err(WGP_E_INVALID);
    }
    let c = &*ctx;
    if c.magic != CONTEXT_MAGIC || c.tunnel.is_null() {
        return Err(WGP_E_INVALID);
    }
    Ok(c)
}

fn family(v: u32) -> Result<Family, Ret> {
    match v {
        4 => Ok(Family::Ipv4),
        6 => Ok(Family::Ipv6),
        _ => Err(WGP_E_BOUNDS),
    }
}

fn reserved_zero(r: &[u32]) -> Result<(), Ret> {
    if r.iter().all(|&v| v == 0) {
        Ok(())
    } else {
        Err(WGP_E_UNSUPPORTED)
    }
}

fn opt(v: u32) -> Option<u32> {
    (v != 0).then_some(v)
}

fn config_of(c: &wgp_config_v1) -> Result<OwnerConfig, Ret> {
    reserved_zero(&c.reserved)?;
    let policy = match c.policy {
        0 => Policy::Disabled,
        1 => Policy::Preferred,
        2 => Policy::Required,
        _ => return Err(WGP_E_BOUNDS),
    };
    Ok(OwnerConfig {
        policy,
        family: family(c.family)?,
        base_u: opt(c.base_u),
        floor_u: opt(c.floor_u),
        maximum_u: opt(c.maximum_u),
        fallback_u: opt(c.fallback_u),
        bootstrap_u: opt(c.bootstrap_u),
        receive_max_u: opt(c.receive_max_u),
        host_features: c.host_features,
        profile_id: c.profile_id,
    })
}

fn path_of(p: &wgp_path_v1) -> Result<PathFacts, Ret> {
    reserved_zero(&p.reserved)?;
    // An unknown qualification bit is an unknown field bit: -2 here, before
    // any call can write a result (a candidate path inside `wgp_rx_v1`
    // included), not a refusal from the owner.
    if p.qualification_bits & !QUAL_ALL != 0 {
        return Err(WGP_E_UNSUPPORTED);
    }
    Ok(PathFacts {
        path_generation: p.path_generation.get(),
        profile_generation: p.profile_generation.get(),
        hard_u: p.hard_u,
        ip_header_bytes: p.ip_header_bytes,
        qualification_bits: p.qualification_bits,
        family: family(p.family)?,
    })
}

fn rx_of(r: &wgp_rx_v1) -> Result<RxFacts, Ret> {
    nested(&r.candidate_path.hdr, size_of::<wgp_path_v1>())?;
    let candidate_path = path_of(&r.candidate_path)?;
    if r.receive_flags & !(RX_TRUNCATED | RX_RETIRED) != 0 {
        return Err(WGP_E_UNSUPPORTED);
    }
    let port = u16::try_from(r.source_port).map_err(|_| WGP_E_BOUNDS)?;
    let ip = match family(r.source_family)? {
        Family::Ipv4 => {
            if r.source_address[4..].iter().any(|&b| b != 0) {
                return Err(WGP_E_BOUNDS);
            }
            let a = &r.source_address;
            IpAddr::V4(Ipv4Addr::new(a[0], a[1], a[2], a[3]))
        }
        Family::Ipv6 => IpAddr::V6(Ipv6Addr::from(r.source_address)),
    };
    Ok(RxFacts {
        candidate_path,
        source: SocketAddr::new(ip, port),
        original_u: r.original_u,
        truncated: r.receive_flags & RX_TRUNCATED != 0,
        retired_socket: r.receive_flags & RX_RETIRED != 0,
    })
}

fn limits_of(l: &wgp_limits_v1) -> Result<CallLimits, Ret> {
    reserved_zero(&[l.reserved])?;
    Ok(CallLimits {
        transport_u: l.transport_u,
        control_u: l.control_u,
        candidate_u: l.candidate_u,
    })
}

fn inner_of(i: &wgp_inner_v1) -> Result<InnerFacts, Ret> {
    reserved_zero(&i.reserved)?;
    if i.address_flags & !(ADDR_IPV4 | ADDR_IPV6) != 0 {
        return Err(WGP_E_UNSUPPORTED);
    }
    // Unset address bytes are zero; a set flag never fabricates a source.
    let v4 = i.address_flags & ADDR_IPV4 != 0;
    let v6 = i.address_flags & ADDR_IPV6 != 0;
    if (!v4 && i.local_ipv4 != [0; 4]) || (!v6 && i.local_ipv6 != [0; 16]) {
        return Err(WGP_E_BOUNDS);
    }
    Ok(InnerFacts {
        local_ipv4: v4.then(|| Ipv4Addr::from(i.local_ipv4)),
        local_ipv6: v6.then(|| Ipv6Addr::from(i.local_ipv6)),
    })
}

fn event_of(e: &wgp_event_v1) -> Result<HostEvent, Ret> {
    let handle = e.handle.get();
    let path_generation = e.path_generation.get();
    let profile_generation = e.profile_generation.get();
    let at = e.accepted_at_ms.get();
    // Unused fields of each kind must be zero.
    let unused = |code: bool, at_used: bool, actual: bool, limit: bool| {
        (code || e.code == 0)
            && (at_used || at == 0)
            && (actual || e.actual_u == 0)
            && (limit || e.numeric_limit_u == 0)
    };
    let ev = match e.kind {
        EVENT_SENT if unused(false, true, true, false) => HostEvent::Sent {
            handle,
            path_generation,
            profile_generation,
            actual_u: e.actual_u,
            accepted_at: MonotonicMillis(at),
        },
        EVENT_WOULD_BLOCK if unused(false, false, false, false) => HostEvent::WouldBlock {
            handle,
            path_generation,
            profile_generation,
        },
        EVENT_REFUSED if unused(true, false, false, true) => {
            let code = match (e.code, e.numeric_limit_u) {
                (1, 0) => RefusedCode::SizeWithoutMtu,
                (2, 0) => RefusedCode::LocalInterfaceBound(None),
                (2, n) => RefusedCode::LocalInterfaceBound(Some(n)),
                (3, 0) => RefusedCode::QueuePressure,
                (4, 0) => RefusedCode::Other,
                _ => return Err(WGP_E_BOUNDS),
            };
            HostEvent::Refused {
                handle,
                path_generation,
                profile_generation,
                code,
            }
        }
        EVENT_UNKNOWN if unused(false, false, false, false) => HostEvent::OutcomeUnknown {
            handle,
            path_generation,
            profile_generation,
        },
        EVENT_WRITABLE if unused(false, false, false, false) => HostEvent::Writable {
            handle,
            path_generation,
            profile_generation,
        },
        EVENT_ACTIVATE if handle == 0 && unused(false, false, false, false) => {
            HostEvent::Activate {
                path_generation,
                profile_generation,
            }
        }
        1..=6 => return Err(WGP_E_BOUNDS),
        _ => return Err(WGP_E_BOUNDS),
    };
    if !matches!(ev, HostEvent::Activate { .. }) && handle == 0 {
        return Err(WGP_E_BOUNDS);
    }
    Ok(ev)
}

fn update_of(u: &wgp_update_v1) -> Result<ProfileUpdate, Ret> {
    reserved_zero(&u.reserved)?;
    if u.update_mask & !(UPDATE_PADDING | UPDATE_KEEPALIVE) != 0 {
        return Err(WGP_E_UNSUPPORTED);
    }
    let padding = u.update_mask & UPDATE_PADDING != 0;
    let keepalive = u.update_mask & UPDATE_KEEPALIVE != 0;
    // Unset inputs are zero.
    if (!padding && u.content_padding_mtu != 0)
        || (!keepalive && (u.keepalive_low != 0 || u.keepalive_high != 0))
    {
        return Err(WGP_E_BOUNDS);
    }
    Ok(ProfileUpdate {
        content_padding_mtu: padding.then_some(u.content_padding_mtu),
        keepalive_range: keepalive.then_some((u.keepalive_low, u.keepalive_high)),
        new_profile_generation: u.new_profile_generation.get(),
    })
}

// ------------------------------------------------------------------ outputs

fn ret_of(code: Result<CallDisposition, OwnerError>) -> Ret {
    match code {
        Ok(d) => d as i32,
        Err(e) => err(e),
    }
}

/// Write the known part of the result record, `[16, 96)`, once.
unsafe fn publish(result: *mut wgp_result_v1, o: &CallOutcome) {
    let r = wgp_result_v1 {
        hdr: wgp_hdr::default(),
        kind: o.kind as u32,
        code: match o.code {
            Ok(_) => 0,
            Err(e) => e as u32,
        },
        handle: wgp_u64::new(o.handle.unwrap_or(0)),
        path_generation: wgp_u64::new(o.path_generation),
        session_generation: wgp_u64::new(o.session_generation.unwrap_or(0)),
        profile_generation: wgp_u64::new(o.profile_generation),
        evidence_generation: wgp_u64::new(o.evidence_generation),
        output_len: o.output_len,
        required_len: o.required_len.unwrap_or(0),
        allowed_len: o.allowed_len.unwrap_or(0),
        input_consumed: u32::from(o.input_consumed),
        next_deadline_ms: wgp_u64::new(o.next_deadline.map_or(0, |d| d.0)),
        event_flags: o.event_flags,
        reason: reason_v1(o.reason),
    };
    let from = (&r as *const wgp_result_v1 as *const u8).add(HDR);
    let to = (result as *mut u8).add(HDR);
    ptr::copy_nonoverlapping(from, to, size_of::<wgp_result_v1>() - HDR);
}

fn reason_v1(reason: crate::pmtu::OwnerReason) -> u32 {
    use crate::pmtu::OwnerReason::*;
    match reason {
        SecondaryUnreachable => NoReturnEvidence as u32,
        TargetChanged => Config as u32,
        CredentialChanged => Config as u32,
        RequestResponseFailure => NoReturnEvidence as u32,
        OsHint => LocalBound as u32,
        TargetNotRouted => TransportNotQualified as u32,
        SecondaryUnsupportedProfile => BootstrapProfileTooLarge as u32,
        legacy => legacy as u32,
    }
}

fn status_record(s: &OwnerStatus) -> wgp_status_v1 {
    let mut flags = 0;
    let mut set = |bit: u32, present: bool| {
        if present {
            flags |= bit;
        }
    };
    set(value::OPERATIONAL, s.operational_u.is_some());
    set(value::HINTED, s.hinted_u.is_some());
    set(value::CONFIRMED, s.confirmed_u.is_some());
    set(value::UPPER, s.upper_u.is_some());
    set(value::INNER_IPV6_UNSUPPORTED, s.inner_ipv6_unsupported);
    set(value::PROVISIONAL, s.provisional);
    set(value::CONFIRMATION_AGE, s.confirmation_age_ms.is_some());
    set(value::NEXT_DEADLINE, s.next_deadline.is_some());
    set(value::CONFIRMATION_DUE, s.confirmation_due.is_some());
    set(value::EVIDENCE_EXPIRY, s.evidence_expiry.is_some());
    set(value::ACTIVATION_DEADLINE, s.activation_deadline.is_some());
    set(value::OBSERVED, s.observed_u.is_some());
    set(value::READINESS, s.readiness_deadline.is_some());
    let ms = |d: Option<MonotonicMillis>| wgp_u64::new(d.map_or(0, |d| d.0));
    wgp_status_v1 {
        hdr: wgp_hdr::default(),
        state: match s.state {
            State::Disabled => 0,
            State::Capability | State::Readiness => 1,
            State::Base => 2,
            State::Search => 3,
            State::Complete => 4,
            State::Recovery => 5,
            State::Error => 6,
            State::LocalFallback => 7,
        },
        tier: match s.tier {
            Tier::None => 0,
            Tier::E => 1,
            Tier::R => 2,
            Tier::I => 3,
            Tier::L => 4,
        },
        capability_outcome: match s.capability {
            CapabilityOutcome::None => 0,
            CapabilityOutcome::Pending => 1,
            CapabilityOutcome::Confirmed => 2,
            CapabilityOutcome::UnsupportedVersion => 3,
            CapabilityOutcome::Unconfirmed => 4,
        },
        reason: reason_v1(s.reason),
        path_generation: wgp_u64::new(s.path_generation),
        session_generation: wgp_u64::new(s.session_generation.unwrap_or(0)),
        profile_generation: wgp_u64::new(s.profile_generation),
        evidence_generation: wgp_u64::new(s.evidence_generation),
        operational_u: s.operational_u.unwrap_or(0),
        configured_u: s.configured_u,
        hinted_u: s.hinted_u.unwrap_or(0),
        confirmed_u: s.confirmed_u.unwrap_or(0),
        inner_mps: s.inner_mps.unwrap_or(0),
        upper_u: s.upper_u.unwrap_or(0),
        confirmation_age_ms: wgp_u64::new(s.confirmation_age_ms.unwrap_or(0)),
        next_deadline_ms: ms(s.next_deadline),
        value_flags: flags,
        attempts: s.attempts,
        queued_inner_bytes: s.queued_inner_bytes,
        pending_count: s.pending_count,
        confirmation_due_ms: ms(s.confirmation_due),
        evidence_expiry_ms: ms(s.evidence_expiry),
        activation_deadline_ms: ms(s.activation_deadline),
        readiness_deadline_ms: ms(s.readiness_deadline),
        evidence_scope: match s.evidence_scope {
            Scope::None
            | Scope::EchoTunnelHost
            | Scope::EchoTunnelPlusPath
            | Scope::ResponderTunnelHost
            | Scope::ResponderTunnelPlusPath => 0,
            Scope::EndpointForward => 1,
        },
        upper_provenance: s.upper_provenance & 0xff,
        operational_provenance: s.operational_provenance & 0xff,
        observed_u: s.observed_u.unwrap_or(0),
        outstanding_outputs: s.outstanding_outputs,
        inbound_base_seen: u32::from(s.inbound_base_seen),
        reserved: [0; 4],
    }
}

/// A field-level refusal after record validation: -1/-2 (a record or
/// nested-header refusal) write nothing; a bounds refusal writes the
/// result, with no owner state read or changed.
unsafe fn refuse(result: *mut wgp_result_v1, e: Ret) -> Ret {
    if e == WGP_E_BOUNDS {
        publish(result, &early(OwnerError::InvalidBounds));
    }
    e
}

/// An outcome for a failure found after validation, before any owner state.
fn early(code: OwnerError) -> CallOutcome {
    CallOutcome {
        code: Err(code),
        kind: crate::pmtu::owner::OutputKind::None,
        handle: None,
        path_generation: 0,
        session_generation: None,
        profile_generation: 0,
        evidence_generation: 0,
        output_len: 0,
        required_len: None,
        allowed_len: None,
        input_consumed: false,
        next_deadline: None,
        event_flags: 0,
        reason: crate::pmtu::owner::OwnerReason::None,
    }
}

// ------------------------------------------------------------------ entropy seam

#[cfg(test)]
thread_local! {
    /// Tests: the next create's entropy source fails.
    pub(crate) static FAIL_ENTROPY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
thread_local! {
    /// Tests: the accounting instance this thread's creates use, in place of
    /// the process one, so parallel tests cannot share budgets by accident.
    pub(crate) static TEST_ACCOUNTING: std::cell::RefCell<Option<std::sync::Arc<Accounting>>> =
        const { std::cell::RefCell::new(None) };
}

fn accounting() -> std::sync::Arc<Accounting> {
    #[cfg(test)]
    if let Some(a) = TEST_ACCOUNTING.with(|a| a.borrow().clone()) {
        return a;
    }
    std::sync::Arc::clone(Accounting::global())
}

fn entropy() -> Box<dyn ControlEntropy + Send> {
    #[cfg(test)]
    {
        struct Failing;
        impl ControlEntropy for Failing {
            fn fill(
                &mut self,
                _: &mut [u8],
            ) -> Result<(), crate::noise::pmtu_control::EntropyFailure> {
                Err(crate::noise::pmtu_control::EntropyFailure)
            }
        }
        if FAIL_ENTROPY.with(|f| f.replace(false)) {
            return Box::new(Failing);
        }
    }
    Box::new(OsEntropy)
}

// ------------------------------------------------------------------ exports

/// Attach a DPLPMTUD context to `tunnel`. See `wireguard_ffi.h`.
///
/// # Safety
///
/// Every pointer is either NULL or valid for its declared size for the
/// duration of the call; `tunnel` stays alive until the context is
/// destroyed. Calls on one context and its tunnel are serialized by the host.
#[no_mangle]
pub unsafe extern "C" fn wireguard_pmtu_create_v1(
    tunnel: *const Mutex<Tunn>,
    config: *const wgp_config_v1,
    path: *const wgp_path_v1,
    now_ms: wgp_u64,
    out: *mut *mut wireguard_pmtu_v1,
) -> i32 {
    super::deferred_logs(|| {
        if out.is_null() || (out as usize) % align_of::<*mut wireguard_pmtu_v1>() != 0 {
            return WGP_E_INVALID;
        }
        ptr::write(out, ptr::null_mut());
        if tunnel.is_null() {
            return WGP_E_INVALID;
        }
        let c = match record(config as *const u8, size_of::<wgp_config_v1>()) {
            Ok(r) => r,
            Err(e) => return e,
        };
        let p = match record(path as *const u8, size_of::<wgp_path_v1>()) {
            Ok(r) => r,
            Err(e) => return e,
        };
        let o = range(out as *const u8, size_of::<*mut wireguard_pmtu_v1>())
            .ok()
            .flatten();
        if let Err(e) = disjoint(&[Some(c), Some(p), o]) {
            return e;
        }
        let config = match config_of(&ptr::read(config)) {
            Ok(c) => c,
            Err(e) => return e,
        };
        let path = match path_of(&ptr::read(path)) {
            Ok(p) => p,
            Err(e) => return e,
        };
        if config.policy == Policy::Disabled {
            // No attachment: every legacy behavior stays exactly as it was.
            return WGP_NO_OUTPUT;
        }
        let mutex = &*tunnel;
        let owner = {
            let mut t = mutex.lock();
            Owner::attach(
                &mut t,
                &accounting(),
                &config,
                &path,
                MonotonicMillis(now_ms.get()),
                entropy(),
            )
        };
        match owner {
            Ok(owner) => {
                let ctx = Box::new(wireguard_pmtu_v1 {
                    magic: CONTEXT_MAGIC,
                    tunnel,
                    owner: Mutex::new(owner),
                });
                ptr::write(out, Box::into_raw(ctx));
                WGP_OK
            }
            Err(e) => err(e),
        }
    })
}

/// Run `f` under the context's and the tunnel's locks.
unsafe fn with<R>(c: &wireguard_pmtu_v1, f: impl FnOnce(&mut Owner, &mut Tunn) -> R) -> R {
    let mut owner = c.owner.lock();
    let mut tunnel = (*c.tunnel).lock();
    f(&mut owner, &mut tunnel)
}

/// A trusted host route/socket change. See `wireguard_ffi.h`.
///
/// # Safety
///
/// As [`wireguard_pmtu_create_v1`]; `ctx` is a live context.
#[no_mangle]
pub unsafe extern "C" fn wireguard_pmtu_path_v1(
    ctx: *mut wireguard_pmtu_v1,
    path: *const wgp_path_v1,
    now_ms: wgp_u64,
) -> i32 {
    super::deferred_logs(|| {
        let c = match context(ctx) {
            Ok(c) => c,
            Err(e) => return e,
        };
        if let Err(e) = record(path as *const u8, size_of::<wgp_path_v1>()) {
            return e;
        }
        let path = match path_of(&ptr::read(path)) {
            Ok(p) => p,
            Err(e) => return e,
        };
        with(c, |o, t| {
            match o.path_change(t, &path, MonotonicMillis(now_ms.get())) {
                Ok(()) => WGP_OK,
                Err(e) => err(e),
            }
        })
    })
}

/// The attached update surface. See `wireguard_ffi.h`.
///
/// # Safety
///
/// As [`wireguard_pmtu_path_v1`].
#[no_mangle]
pub unsafe extern "C" fn wireguard_pmtu_update_v1(
    ctx: *mut wireguard_pmtu_v1,
    update: *const wgp_update_v1,
    now_ms: wgp_u64,
) -> i32 {
    super::deferred_logs(|| {
        let c = match context(ctx) {
            Ok(c) => c,
            Err(e) => return e,
        };
        if let Err(e) = record(update as *const u8, size_of::<wgp_update_v1>()) {
            return e;
        }
        let update = match update_of(&ptr::read(update)) {
            Ok(u) => u,
            Err(e) => return e,
        };
        with(c, |o, t| {
            match o.update(t, &update, MonotonicMillis(now_ms.get())) {
                Ok(()) => WGP_OK,
                Err(e) => err(e),
            }
        })
    })
}

/// Validate the result record and the call's ranges; `Err` writes nothing.
unsafe fn io_ranges(
    result: *mut wgp_result_v1,
    records: &[Option<Range>],
    src: (*const u8, u32),
    dst: (*mut u8, u32),
) -> Result<(), Ret> {
    let r = record(result as *const u8, size_of::<wgp_result_v1>())?;
    let s = data(src.0, src.1)?;
    let d = data(dst.0, dst.1)?;
    let mut all = vec![Some(r), s, d];
    all.extend_from_slice(records);
    disjoint(&all)
}

unsafe fn slices<'a>(src: (*const u8, u32), dst: (*mut u8, u32)) -> (&'a [u8], &'a mut [u8]) {
    let s: &[u8] = match src.0.is_null() {
        true => &[],
        false => std::slice::from_raw_parts(src.0, src.1 as usize),
    };
    let d: &mut [u8] = match dst.0.is_null() {
        true => &mut [],
        false => std::slice::from_raw_parts_mut(dst.0, dst.1 as usize),
    };
    (s, d)
}

/// One outbound inner packet. See `wireguard_ffi.h`.
///
/// # Safety
///
/// As [`wireguard_pmtu_path_v1`]; `src`, `dst` and every record are valid
/// for their declared sizes and do not overlap.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn wireguard_pmtu_write_v1(
    ctx: *mut wireguard_pmtu_v1,
    src: *const u8,
    src_len: u32,
    inner: *const wgp_inner_v1,
    limits: *const wgp_limits_v1,
    now_ms: wgp_u64,
    dst: *mut u8,
    dst_len: u32,
    result: *mut wgp_result_v1,
) -> i32 {
    super::deferred_logs(|| {
        let c = match context(ctx) {
            Ok(c) => c,
            Err(e) => return e,
        };
        let i = match record(inner as *const u8, size_of::<wgp_inner_v1>()) {
            Ok(r) => r,
            Err(e) => return e,
        };
        let l = match record(limits as *const u8, size_of::<wgp_limits_v1>()) {
            Ok(r) => r,
            Err(e) => return e,
        };
        if let Err(e) = io_ranges(result, &[Some(i), Some(l)], (src, src_len), (dst, dst_len)) {
            return e;
        }
        let (inner, limits) = match (inner_of(&ptr::read(inner)), limits_of(&ptr::read(limits))) {
            (Ok(i), Ok(l)) => (i, l),
            (Err(e), _) | (_, Err(e)) => return refuse(result, e),
        };
        let (src, dst) = slices((src, src_len), (dst, dst_len));
        let o = with(c, |o, t| {
            o.write(t, src, &inner, &limits, MonotonicMillis(now_ms.get()), dst)
        });
        publish(result, &o);
        ret_of(o.code)
    })
}

/// One received datagram, with tentative path metadata. See `wireguard_ffi.h`.
///
/// # Safety
///
/// As [`wireguard_pmtu_write_v1`].
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn wireguard_pmtu_read_v1(
    ctx: *mut wireguard_pmtu_v1,
    src: *const u8,
    src_len: u32,
    rx: *const wgp_rx_v1,
    limits: *const wgp_limits_v1,
    now_ms: wgp_u64,
    dst: *mut u8,
    dst_len: u32,
    result: *mut wgp_result_v1,
) -> i32 {
    super::deferred_logs(|| {
        let c = match context(ctx) {
            Ok(c) => c,
            Err(e) => return e,
        };
        let x = match record(rx as *const u8, size_of::<wgp_rx_v1>()) {
            Ok(r) => r,
            Err(e) => return e,
        };
        let l = match record(limits as *const u8, size_of::<wgp_limits_v1>()) {
            Ok(r) => r,
            Err(e) => return e,
        };
        if let Err(e) = io_ranges(result, &[Some(x), Some(l)], (src, src_len), (dst, dst_len)) {
            return e;
        }
        let (rx, limits) = match (rx_of(&ptr::read(rx)), limits_of(&ptr::read(limits))) {
            (Ok(r), Ok(l)) => (r, l),
            (Err(e), _) | (_, Err(e)) => return refuse(result, e),
        };
        let (src, dst) = slices((src, src_len), (dst, dst_len));
        let o = with(c, |o, t| {
            o.read(t, src, &rx, &limits, MonotonicMillis(now_ms.get()), dst)
        });
        publish(result, &o);
        ret_of(o.code)
    })
}

/// Deadlines, cancellations and at most one output. See `wireguard_ffi.h`.
///
/// # Safety
///
/// As [`wireguard_pmtu_write_v1`]; `dst` may be NULL with `dst_len` 0.
#[no_mangle]
pub unsafe extern "C" fn wireguard_pmtu_poll_v1(
    ctx: *mut wireguard_pmtu_v1,
    limits: *const wgp_limits_v1,
    now_ms: wgp_u64,
    dst: *mut u8,
    dst_len: u32,
    result: *mut wgp_result_v1,
) -> i32 {
    super::deferred_logs(|| {
        let c = match context(ctx) {
            Ok(c) => c,
            Err(e) => return e,
        };
        let l = match record(limits as *const u8, size_of::<wgp_limits_v1>()) {
            Ok(r) => r,
            Err(e) => return e,
        };
        if let Err(e) = io_ranges(result, &[Some(l)], (ptr::null(), 0), (dst, dst_len)) {
            return e;
        }
        let limits = match limits_of(&ptr::read(limits)) {
            Ok(l) => l,
            Err(e) => return refuse(result, e),
        };
        let (_, dst) = slices((ptr::null(), 0), (dst, dst_len));
        let o = with(c, |o, t| {
            o.poll(t, &limits, MonotonicMillis(now_ms.get()), dst)
        });
        publish(result, &o);
        ret_of(o.code)
    })
}

/// A host completion or activation. See `wireguard_ffi.h`.
///
/// # Safety
///
/// As [`wireguard_pmtu_path_v1`].
#[no_mangle]
pub unsafe extern "C" fn wireguard_pmtu_event_v1(
    ctx: *mut wireguard_pmtu_v1,
    event: *const wgp_event_v1,
    now_ms: wgp_u64,
) -> i32 {
    super::deferred_logs(|| {
        let c = match context(ctx) {
            Ok(c) => c,
            Err(e) => return e,
        };
        if let Err(e) = record(event as *const u8, size_of::<wgp_event_v1>()) {
            return e;
        }
        let event = match event_of(&ptr::read(event)) {
            Ok(e) => e,
            Err(e) => return e,
        };
        with(c, |o, t| {
            match o.host_event(t, &event, MonotonicMillis(now_ms.get())) {
                Ok(()) => WGP_OK,
                Err(e) => err(e),
            }
        })
    })
}

/// The context's status at `now_ms`, deadlines processed first.
///
/// # Safety
///
/// As [`wireguard_pmtu_path_v1`].
#[no_mangle]
pub unsafe extern "C" fn wireguard_pmtu_status_v1(
    ctx: *mut wireguard_pmtu_v1,
    now_ms: wgp_u64,
    status: *mut wgp_status_v1,
) -> i32 {
    super::deferred_logs(|| {
        let c = match context(ctx) {
            Ok(c) => c,
            Err(e) => return e,
        };
        if let Err(e) = record(status as *const u8, size_of::<wgp_status_v1>()) {
            return e;
        }
        let s = with(c, |o, t| o.status(t, MonotonicMillis(now_ms.get())));
        match s {
            Ok(s) => {
                let r = status_record(&s);
                let from = (&r as *const wgp_status_v1 as *const u8).add(HDR);
                let to = (status as *mut u8).add(HDR);
                ptr::copy_nonoverlapping(from, to, size_of::<wgp_status_v1>() - HDR);
                WGP_OK
            }
            Err(e) => err(e),
        }
    })
}

/// Destroy a context: owned outputs canceled, retained storage released,
/// legacy operation restored. NULL is a no-op. Must precede `tunnel_free`.
///
/// # Safety
///
/// `ctx` is NULL or a live context, destroyed once.
#[no_mangle]
pub unsafe extern "C" fn wireguard_pmtu_destroy_v1(ctx: *mut wireguard_pmtu_v1) {
    super::deferred_logs(|| {
        let Ok(c) = context(ctx) else {
            return;
        };
        with(c, |o, t| o.detach(t));
        let mut b = Box::from_raw(ctx);
        b.magic = 0;
        drop(b);
    })
}

#[cfg(test)]
pub(crate) mod seams {
    //! Read-only views of a live context, for the entry-point tests.
    use super::*;

    pub(crate) unsafe fn owner<R>(
        ctx: *mut wireguard_pmtu_v1,
        f: impl FnOnce(&mut Owner) -> R,
    ) -> R {
        let c = context(ctx).expect("live context");
        let mut o = c.owner.lock();
        f(&mut o)
    }

    /// Whether the context's own lock is free (no call holds it).
    pub(crate) unsafe fn context_unlocked(ctx: *mut wireguard_pmtu_v1) -> bool {
        context(ctx).is_ok_and(|c| !c.owner.is_locked())
    }
}
