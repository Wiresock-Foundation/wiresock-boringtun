// Copyright (c) 2026 Vadim Smirnov (doing business as WireSock). All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

//! The opt-in DPLPMTUD owner of one Linux Device peer (plan Task 4).
//!
//! A peer has an owner only while its UAPI policy is `endpoint_preferred` or
//! `endpoint_required`; a default (disabled) peer has none and keeps every
//! legacy path byte for byte. The owner lives in the peer, under the peer's
//! existing mutex, and coordinates:
//!
//! * the accepted pure [`Controller`] (one outbound direction),
//! * the authenticated E codec context ([`PmtuControl`]), whose receive and
//!   initiation paths are the only places evidence is constructed,
//! * three bounded transmit classes -- one initiated (CAP_REQ/PROBE), one
//!   receive-generated response (WG or E) and one ordinary output (data,
//!   fragments, keepalive, handshake, junk, imitation, drains) -- each with
//!   owned ciphertext until a terminal completion,
//! * one retained inner original (an initial packet waiting for readiness or
//!   one IPv4 fragment cursor), reserved in the process-wide 8 MiB pool
//!   before it is copied.
//!
//! Every output an enabled peer emits is produced under a finite budget and
//! sent once, through `udp_diagnostics::pmtu_send_step`, on the one egress
//! path the owner has pinned. The step returns the actual send result; only
//! the owner interprets it. A full send is `Sent` (never delivery evidence),
//! a short one terminal `Unknown`, WouldBlock keeps the same bytes until a
//! real writable event, and a refusal is local and terminal. Nothing here
//! infers an MTU from an errno, a send success, a kernel estimate or the TUN.
//!
//! Lock order: device read lock, then one peer mutex, then -- briefly, as
//! leaves -- the process initiation queue, then the process admission,
//! feedback or pool locks, or a Device's due queue. No code holds a leaf
//! lock while taking a peer lock, so workers cannot deadlock on them.
//!
//! Scheduling: initiations (CAP_REQ/PROBE) of every owner of every Device
//! and worker -- and of every FFI context of the process -- are arbitrated
//! by one process-wide FIFO ([`crate::pmtu::shared::InitQueue`]), with
//! confirmation-due owners in a priority lane; only the first
//! [`INIT_WINDOW`] waiting owners may ask the shared admission -- still the
//! one accounting authority -- for a grant, whichever entry point (timer,
//! ingress, TUN, writable) they are serviced from. Each Device keeps one
//! coalesced due time per owner ([`DueQueue`]) from the controller, codec
//! and local deadlines and deferrals, serviced by a fine periodic tick;
//! Noise timers keep WireGuard's 250 ms round.
//!
//! Time: one process-wide monotonic epoch ([`ProcessPmtu::now`]) shared by
//! every Device, so the shared buckets see one clock. Owner entry points take
//! the time explicitly; each processes deadlines and controller ticks at that
//! time before it uses any cap or evidence, so a late scheduler tick can
//! expire evidence but never prolong it.
//!
//! Accounting: the admission buckets, the shared feedback limiter and the
//! retained-inner pool are the process's one authority
//! ([`crate::pmtu::shared::Accounting`]), shared with every FFI context of
//! the process; the global instance's epoch is the accounting clock, so a
//! Device charges the shared buckets on that clock directly.

use std::collections::{BTreeMap, BinaryHeap, HashMap};
use std::convert::TryFrom;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use parking_lot::Mutex;
use socket2::Socket;

#[cfg(not(feature = "mock-instant"))]
use crate::sleepyinstant::Instant;
#[cfg(feature = "mock-instant")]
use mock_instant::thread_local::Instant;

use super::inner_mtu::{inject_feedback, FeedbackSink, Injection};
use super::peer::{ConnLifetime, Peer};
use super::pmtu_socket::{self, FlowSource, Readback, RouteFacts};
use super::udp_diagnostics::{self, DeviceUdpDiagnostics, ListenerId, PmtuSocket, SendOutcome};
use crate::noise::amnezia::AmneziaConfig;
use crate::noise::budget::transport_plaintext_room;
use crate::noise::errors::WireGuardError;
use crate::noise::op_report::PacketKind;
use crate::noise::pmtu_control::{
    fresh_nonce as draw_nonce, mandatory_sizes, Completion, ControlConfig, ControlEntropy,
    ControlSizes, Disposition, EncodeInput, EntropyFailure, Ingress, Limits, MandatoryRefusal,
    MandatorySizes, OsEntropy, PathCodec, PmtuControl, ReadReport, Refusal, SecondaryRx, MAX_U,
};
use crate::noise::{Authenticated, Packet, TunnResult};
use crate::pmtu::echo::{
    self, Claim, ClaimFilter, EchoEpoch, EchoFlow, EchoPending, EchoReceive, FragmentSink,
    Reservation, Unmatched,
};
use crate::pmtu::hints::{
    HintFlow, HintGrade, HintRejectionReason, IdentityLimit, SentClass, SentDatagram,
};
use crate::pmtu::inner::{
    classify_inner, make_feedback, FeedbackContext, FeedbackLimiter, FeedbackOutcome, FragmentStep,
    InnerDisposition, Ipv4Fragmenter, LinkLayer,
};
use crate::pmtu::responder::{
    self, AckReservation, ResponderCredential, ResponderEpoch, ResponderFlow, ResponderPending,
};
use crate::pmtu::secret::SecretKey;
use crate::pmtu::shared::{Accounting, Initiator};
#[cfg(test)]
pub(super) use crate::pmtu::shared::{InitQueue, INIT_DROP_MS, INIT_STALE_MS, INIT_WINDOW};
use crate::pmtu::{
    Actions, Binding, CapabilityOutcome, Config, Controller, Event, Family, InnerHandling,
    InnerIpBytes, IpPacketBytes, LocalFailure, MonotonicMillis, Policy, ProbeRequest,
    Qualification, Reason, RequestKind, SecondaryConfig, SecondaryOutcome, SecondaryScope,
    SendHandle, State, TargetId, Tier, UdpPayloadBytes,
};

/// Linux error-queue acquisition for OS hints (stage 7.L).
#[path = "pmtu_hints.rs"]
pub(super) mod errqueue;

/// The period of a Device's due-time tick.
pub(super) const DUE_TICK_MS: u64 = 10;

/// The largest original IPv4 packet one peer may retain.
const MAX_ORIGINAL: usize = 65535;
/// Pending output-cancellation records an owner may hold.
const MAX_CANCELLATIONS: usize = 3;
/// Profile 1 refuses a configured outer cap above this.
pub(super) const PROFILE_MAX_OUTER: u32 = 1500;
/// The initial T, and its floor.
const T_START_MS: u64 = 16000;
/// The mandatory sizes a live, unfit profile is reported with: larger than
/// any bootstrap cap, so the controller enters its visible error state.
const UNFIT_MANDATORY: MandatorySizes = MandatorySizes {
    initiation: MAX_U,
    response: MAX_U,
    keepalive: MAX_U,
    cap_req: MAX_U,
    ack: MAX_U,
    imitation: MAX_U,
    junk: MAX_U,
};
/// How long an initial packet may wait for a session to exist before it is
/// dropped: WireGuard's own handshake-attempt horizon (REKEY_ATTEMPT_TIME).
const INITIAL_SESSION_WAIT_MS: u64 = 90_000;

// ---------------------------------------------------------------- settings

/// A peer's opt-in configuration. Sizes are complete UDP payload bytes (U)
/// except `max_outer`, which is the outer IP packet cap.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct PmtuSettings {
    pub(super) policy: Policy,
    pub(super) max_outer: u32,
    pub(super) fallback_u: Option<u32>,
    /// `None`: the family floor (548 / `1280 - headers - 8`).
    pub(super) bootstrap_u: Option<u32>,
    pub(super) receive_max_u: u32,
    pub(super) local_ipv4: Option<Ipv4Addr>,
    pub(super) local_ipv6: Option<Ipv6Addr>,
    /// The configured secondary: an inner echo (stage 7.I,
    /// `pmtu_secondary=echo`) or a responder (stage 7.R,
    /// `pmtu_secondary=responder`).
    pub(super) secondary: Option<SecondarySettings>,
}

/// One configured secondary target and the operator's scope assertion
/// (contract sections 7.1 and 8.1). Never chosen automatically.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct SecondarySettings {
    pub(super) target: IpAddr,
    pub(super) scope: SecondaryScope,
    /// `None`: tier I, the target's own ICMP echo.
    pub(super) responder: Option<ResponderSettings>,
}

/// What a tier-R target adds: the service's UDP port and the one credential
/// bound to that address and port. Every copy of the settings shares the
/// credential, which is wiped with the last one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ResponderSettings {
    pub(super) port: u16,
    pub(super) credential: Arc<ResponderCredential>,
}

impl SecondarySettings {
    fn tier(&self) -> Tier {
        match self.responder {
            None => Tier::I,
            Some(_) => Tier::R,
        }
    }
}

impl Default for PmtuSettings {
    fn default() -> Self {
        Self {
            policy: Policy::Disabled,
            max_outer: PROFILE_MAX_OUTER,
            fallback_u: None,
            bootstrap_u: None,
            receive_max_u: MAX_U,
            local_ipv4: None,
            local_ipv6: None,
            secondary: None,
        }
    }
}

/// `pmtu_secondary`: the secondary tier a section names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SecondaryKind {
    None,
    Echo,
    Responder,
}

/// The write-only UAPI key of the responder secret.
pub(super) const SECRET_KEY: &str = "pmtu_secondary_secret";

/// The PMTU keys of one staged UAPI peer section. `None` is "omitted":
/// an existing peer keeps that setting, a new peer gets the default.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct PmtuUpdate {
    pub(super) policy: Option<Policy>,
    pub(super) max_outer: Option<u32>,
    pub(super) fallback_u: Option<Option<u32>>,
    pub(super) bootstrap_u: Option<Option<u32>>,
    pub(super) receive_max_u: Option<u32>,
    pub(super) local_ipv4: Option<Option<Ipv4Addr>>,
    pub(super) local_ipv6: Option<Option<Ipv6Addr>>,
    /// `pmtu_os_hints`: not a profile setting -- it changes no controller
    /// configuration and makes no profile transition (stage 7.L, H-LIFE).
    pub(super) os_hints: Option<bool>,
    pub(super) activate: bool,
    pub(super) secondary: Option<SecondaryKind>,
    pub(super) secondary_target: Option<IpAddr>,
    pub(super) secondary_scope: Option<SecondaryScope>,
    /// The responder keys (stage 7.R). The secret is staged in its wiped,
    /// redacted wrapper and is gone with the section.
    pub(super) secondary_port: Option<u16>,
    pub(super) secondary_key_id: Option<u32>,
    pub(super) secondary_secret: Option<Arc<SecretKey>>,
}

impl PmtuUpdate {
    pub(super) fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// Whether the section names the secondary or any of its keys.
    fn names_secondary(&self) -> bool {
        self.secondary.is_some() || self.has_secondary_fields()
    }

    fn has_secondary_fields(&self) -> bool {
        self.secondary_target.is_some()
            || self.secondary_scope.is_some()
            || self.has_responder_fields()
    }

    fn has_responder_fields(&self) -> bool {
        self.secondary_port.is_some()
            || self.secondary_key_id.is_some()
            || self.secondary_secret.is_some()
    }

    /// The settings this section leaves over `base`, or `Err` for an
    /// incomplete or contradictory secondary ([`Self::secondary_of`]).
    pub(super) fn apply(&self, base: PmtuSettings) -> Result<PmtuSettings, ()> {
        Ok(PmtuSettings {
            policy: self.policy.unwrap_or(base.policy),
            max_outer: self.max_outer.unwrap_or(base.max_outer),
            fallback_u: self.fallback_u.unwrap_or(base.fallback_u),
            bootstrap_u: self.bootstrap_u.unwrap_or(base.bootstrap_u),
            receive_max_u: self.receive_max_u.unwrap_or(base.receive_max_u),
            local_ipv4: self.local_ipv4.unwrap_or(base.local_ipv4),
            local_ipv6: self.local_ipv6.unwrap_or(base.local_ipv6),
            secondary: self.secondary_of(base.secondary.as_ref())?,
        })
    }

    /// The section's resulting secondary over `base`, or `Err` for an
    /// incomplete or contradictory one: a tier without all it needs, a
    /// target, scope or responder key with `pmtu_secondary=none` or with no
    /// secondary at all, a responder key with an echo, or half a credential.
    ///
    /// Omitted keys keep the value of a `base` of the same tier. A change of
    /// tier keeps nothing: the target is named again, and the scope is the
    /// default unless asserted for the new tier. A responder's address or
    /// port changes only together with a new credential (contract section
    /// 8.7); the credential in use, named again, is not a new one.
    pub(super) fn secondary_of(
        &self,
        base: Option<&SecondarySettings>,
    ) -> Result<Option<SecondarySettings>, ()> {
        let kind = self.secondary.unwrap_or(match base {
            None => SecondaryKind::None,
            Some(b) if b.responder.is_some() => SecondaryKind::Responder,
            Some(_) => SecondaryKind::Echo,
        });
        let tier = match kind {
            SecondaryKind::None if self.has_secondary_fields() => return Err(()),
            SecondaryKind::None => return Ok(None),
            SecondaryKind::Echo if self.has_responder_fields() => return Err(()),
            SecondaryKind::Echo => Tier::I,
            SecondaryKind::Responder => Tier::R,
        };
        let same = base.filter(|b| b.tier() == tier);
        let target = self.secondary_target.or(same.map(|b| b.target)).ok_or(())?;
        let responder = match tier {
            Tier::R => Some(self.responder_of(target, same)?),
            _ => None,
        };
        Ok(Some(SecondarySettings {
            target,
            scope: self
                .secondary_scope
                .or(same.map(|b| b.scope))
                .unwrap_or_default(),
            responder,
        }))
    }

    /// The responder half of [`Self::secondary_of`]: `target` is the
    /// resulting address, `same` the responder configured before.
    fn responder_of(
        &self,
        target: IpAddr,
        same: Option<&SecondarySettings>,
    ) -> Result<ResponderSettings, ()> {
        let old = same.and_then(|b| b.responder.as_ref().map(|r| (b.target, r)));
        let port = self.secondary_port.or(old.map(|(_, r)| r.port)).ok_or(())?;
        let named = match (self.secondary_key_id, &self.secondary_secret) {
            (None, None) => None,
            (Some(id), Some(secret)) => Some(ResponderCredential::new(id, secret).ok_or(())?),
            _ => return Err(()),
        };
        // The same value keeps the object, so it is no credential change.
        let changed = named.filter(|c| old.map_or(true, |(_, r)| *c != *r.credential));
        let credential = match (changed, old) {
            (Some(c), _) => Arc::new(c),
            (None, Some((address, r))) if (address, r.port) == (target, port) => {
                Arc::clone(&r.credential)
            }
            (None, _) => return Err(()),
        };
        Ok(ResponderSettings { port, credential })
    }

    /// Stage one `pmtu_*` UAPI key. `None`: not a PMTU key. `Some(Err)`: a
    /// PMTU key with an invalid value, which fails the transaction before
    /// the section changes anything.
    pub(super) fn parse(&mut self, key: &str, val: &str) -> Option<Result<(), ()>> {
        let ok = |r: Option<()>| Some(r.ok_or(()));
        match key {
            "pmtu_policy" => ok(match val {
                "disabled" => Some(Policy::Disabled),
                "endpoint_preferred" => Some(Policy::Preferred),
                "endpoint_required" => Some(Policy::Required),
                _ => None,
            }
            .map(|p| self.policy = Some(p))),
            "pmtu_max_outer" => {
                ok(parse_bounded(val, 68, PROFILE_MAX_OUTER).map(|v| self.max_outer = Some(v)))
            }
            "pmtu_fallback_u" => ok(parse_optional_u(val).map(|v| self.fallback_u = Some(v))),
            "pmtu_bootstrap_u" => ok(parse_optional_u(val).map(|v| self.bootstrap_u = Some(v))),
            "pmtu_receive_max_u" => {
                ok(parse_bounded(val, 1, MAX_U).map(|v| self.receive_max_u = Some(v)))
            }
            "pmtu_local_ipv4" => ok(parse_optional_local(val, |a| match a {
                IpAddr::V4(v4) => Some(v4),
                IpAddr::V6(_) => None,
            })
            .map(|v| self.local_ipv4 = Some(v))),
            "pmtu_local_ipv6" => ok(parse_optional_local(val, |a| match a {
                IpAddr::V6(v6) => Some(v6),
                IpAddr::V4(_) => None,
            })
            .map(|v| self.local_ipv6 = Some(v))),
            "pmtu_os_hints" => ok(match val {
                "on" => Some(true),
                "off" => Some(false),
                _ => None,
            }
            .map(|v| self.os_hints = Some(v))),
            "pmtu_activate" => ok((val == "true").then(|| self.activate = true)),
            // The configured secondary: stage 7.I's echo or stage 7.R's
            // responder. Any other value, like any unknown `pmtu_` key,
            // fails the section.
            "pmtu_secondary" => ok(match val {
                "echo" => Some(SecondaryKind::Echo),
                "responder" => Some(SecondaryKind::Responder),
                "none" => Some(SecondaryKind::None),
                _ => None,
            }
            .map(|v| self.secondary = Some(v))),
            "pmtu_secondary_target" => ok(val
                .parse::<IpAddr>()
                .ok()
                .map(|a| self.secondary_target = Some(a))),
            "pmtu_secondary_scope" => ok(match val {
                "tunnel_host" => Some(SecondaryScope::TunnelHost),
                "beyond_peer" => Some(SecondaryScope::BeyondPeer),
                _ => None,
            }
            .map(|v| self.secondary_scope = Some(v))),
            "pmtu_secondary_port" => ok(parse_bounded(val, 1, u32::from(u16::MAX))
                .map(|v| self.secondary_port = Some(v as u16))),
            "pmtu_secondary_key_id" => {
                ok(parse_bounded(val, 1, u32::MAX).map(|v| self.secondary_key_id = Some(v)))
            }
            // Write-only: decoded into its wiped storage, never echoed.
            SECRET_KEY => {
                ok(SecretKey::from_hex(val).map(|v| self.secondary_secret = Some(Arc::new(v))))
            }
            _ => None,
        }
    }
}

/// A decimal in `lo..=hi`; zero, overflow, signs and junk are refused.
fn parse_bounded(val: &str, lo: u32, hi: u32) -> Option<u32> {
    if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    val.parse::<u32>().ok().filter(|v| (lo..=hi).contains(v))
}

/// A U in `1..=65507`, or `none` to clear it. Zero is never "unbounded".
fn parse_optional_u(val: &str) -> Option<Option<u32>> {
    if val == "none" {
        return Some(None);
    }
    parse_bounded(val, 1, MAX_U).map(Some)
}

fn parse_optional_local<A>(val: &str, family: impl Fn(IpAddr) -> Option<A>) -> Option<Option<A>> {
    if val == "none" {
        return Some(None);
    }
    let addr: IpAddr = val.parse().ok()?;
    let unicast = match addr {
        IpAddr::V4(a) => {
            !(a.is_unspecified() || a.is_loopback() || a.is_multicast() || a.is_broadcast())
        }
        IpAddr::V6(a) => !(a.is_unspecified() || a.is_loopback() || a.is_multicast()),
    };
    if !unicast || !local_addresses().contains(&addr) {
        return None;
    }
    family(addr).map(Some)
}

/// Every address assigned to a local interface now.
fn local_addresses() -> Vec<IpAddr> {
    tun_facts_for(None).all
}

/// The Device facts an echo target is validated against: the TUN facts and
/// whether an address routes to this peer once the section is applied.
pub(super) struct EchoCheck<'a> {
    pub(super) tun: &'a TunFacts,
    pub(super) routed: &'a dyn Fn(IpAddr) -> bool,
}

/// Whether the TUN facts show `target` as an address of this host or a
/// directed broadcast of one of the TUN's prefixes (contract section 7.1).
fn local_or_broadcast(tun: &TunFacts, target: IpAddr) -> bool {
    tun.all.contains(&target)
        || Some(target) == tun.ipv4.map(IpAddr::V4)
        || Some(target) == tun.ipv6.map(IpAddr::V6)
        || matches!(target, IpAddr::V4(a) if tun.ipv4_broadcasts.contains(&a))
}

/// The inner source of a request to `target` (contract section 4.3): the
/// validated override of its family, else the TUN's feedback source.
///
/// None -- the secondary is unavailable (`config`), as with no source at
/// all -- unless the attached interface's facts were read (`known`) and
/// show `target` as neither local nor a directed broadcast of its prefixes.
/// A failed lookup is no evidence that a target is safe: empty facts would
/// read as "no broadcast", so they never let a request out. The check runs
/// against the facts of every owner entry, so an address change after the
/// configuration was accepted stops requests the same way.
pub(super) fn echo_source(
    settings: &PmtuSettings,
    tun: &TunFacts,
    target: IpAddr,
) -> Option<IpAddr> {
    if !tun.known || local_or_broadcast(tun, target) {
        return None;
    }
    match target {
        IpAddr::V4(_) => settings.local_ipv4.or(tun.ipv4).map(IpAddr::V4),
        IpAddr::V6(_) => settings.local_ipv6.or(tun.ipv6).map(IpAddr::V6),
    }
}

/// Contract sections 7.1 and 8.1: a target is one unicast address routed to
/// this peer by AllowedIPs, never local, never the source, and an IPv4 one
/// for a responder (inner IPv6 has no approved tier-R runtime). Refused
/// (EINVAL, nothing applied) under every policy, disabled included.
fn validate_echo(settings: &PmtuSettings, check: &EchoCheck) -> Result<(), ConfigRefusal> {
    let Some(e) = settings.secondary.as_ref() else {
        return Ok(());
    };
    if e.responder.is_some() && e.target.is_ipv6() {
        return Err(ConfigRefusal::Invalid);
    }
    let unusable = match e.target {
        IpAddr::V4(a) => {
            a.is_unspecified()
                || a.is_loopback()
                || a.is_multicast()
                || a.is_broadcast()
                || a.octets()[0] >= 240
                || a.is_link_local()
        }
        IpAddr::V6(a) => {
            a.is_unspecified()
                || a.is_loopback()
                || a.is_multicast()
                || (a.segments()[0] & 0xffc0) == 0xfe80
                || a.to_ipv4_mapped().is_some()
        }
    };
    // Refused on evidence: the facts show the target local or a directed
    // broadcast. Facts that could not be read are not evidence either way;
    // the configuration is kept, but `echo_source` lets no request out
    // until facts that clear the target are read.
    let local = local_or_broadcast(check.tun, e.target);
    let same = settings.local_ipv4.map(IpAddr::V4) == Some(e.target)
        || settings.local_ipv6.map(IpAddr::V6) == Some(e.target)
        || echo_source(settings, check.tun, e.target) == Some(e.target);
    if unusable || local || same || !(check.routed)(e.target) {
        return Err(ConfigRefusal::Invalid);
    }
    Ok(())
}

/// The adapter-owned identity token of a target: nonzero, stable per
/// address, and for a responder per address and port. The controller's
/// secondary generation tells updates apart.
fn target_token(settings: &SecondarySettings) -> u64 {
    let v = match settings.target {
        IpAddr::V4(a) => u64::from(u32::from(a)),
        IpAddr::V6(a) => {
            let n = u128::from(a);
            (n as u64) ^ ((n >> 64) as u64).rotate_left(17) ^ 0x6000_0000_0000_0000
        }
    };
    let port = settings.responder.as_ref().map_or(0, |r| r.port);
    (v ^ u64::from(port) << 32).max(1)
}

// ---------------------------------------------------------------- process resources

/// Resources shared by every Device and worker of the process: the one
/// accounting authority (the codec's admission buckets, the shared feedback
/// limiter, the retained-inner pool -- shared with every FFI context),
/// identity counters and the fair-scheduling cursor.
pub(super) struct ProcessPmtu {
    epoch: Instant,
    pub(super) accounting: Arc<Accounting>,
    next_owner: AtomicU64,
    next_output: AtomicU64,
    /// The owner id last granted an initiation; the next round starts after it.
    rr_cursor: AtomicU64,
    /// A test's manual clock, shared by every worker (`u64::MAX`: off).
    /// Mock time is per thread and frozen in a Device's workers.
    #[cfg(test)]
    manual_clock: AtomicU64,
}

/// One Device's coalesced wakeups: at most one due time per owner -- the
/// earliest asked for -- in a min-heap whose superseded entries are skipped
/// and compacted away, so resources stay O(owners).
#[derive(Debug, Default)]
pub(super) struct DueQueue {
    heap: BinaryHeap<std::cmp::Reverse<(u64, u64)>>,
    at: HashMap<u64, u64>,
}

impl DueQueue {
    /// Wake `owner` at `due` unless an earlier wakeup is already armed.
    pub(super) fn arm(&mut self, owner: u64, due: u64) {
        if self.at.get(&owner).is_some_and(|&d| d <= due) {
            return;
        }
        self.at.insert(owner, due);
        self.heap.push(std::cmp::Reverse((due, owner)));
        if self.heap.len() > 2 * self.at.len() + 16 {
            self.heap = self
                .at
                .iter()
                .map(|(&o, &d)| std::cmp::Reverse((d, o)))
                .collect();
        }
    }

    /// Disarm `owner` (removed, or nothing due).
    pub(super) fn disarm(&mut self, owner: u64) {
        self.at.remove(&owner);
    }

    /// The owners due at `now`, earliest first; each is disarmed.
    pub(super) fn take_due(&mut self, now: u64) -> Vec<u64> {
        let mut due = Vec::new();
        while let Some(&std::cmp::Reverse((d, o))) = self.heap.peek() {
            if d > now {
                break;
            }
            self.heap.pop();
            if self.at.get(&o) == Some(&d) {
                self.at.remove(&o);
                due.push(o);
            }
        }
        due
    }

    #[cfg(test)]
    pub(super) fn armed(&self) -> usize {
        self.at.len()
    }

    #[cfg(test)]
    pub(super) fn heap_len(&self) -> usize {
        self.heap.len()
    }

    fn clear(&mut self) {
        self.heap.clear();
        self.at.clear();
    }
}

impl ProcessPmtu {
    /// An instance with its own accounting (tests isolate Devices this way).
    #[cfg(test)]
    pub(super) fn new() -> Self {
        Self::with_accounting(Arc::new(Accounting::new()))
    }

    /// An instance spending from `accounting`, on its clock: the epoch is
    /// the accounting instance's, so Device time and accounting time agree.
    pub(super) fn with_accounting(accounting: Arc<Accounting>) -> Self {
        Self {
            epoch: accounting.epoch(),
            accounting,
            next_owner: AtomicU64::new(1),
            next_output: AtomicU64::new(1),
            rr_cursor: AtomicU64::new(0),
            #[cfg(test)]
            manual_clock: AtomicU64::new(u64::MAX),
        }
    }

    /// Initiation arbitration: whether `owner` may ask for a grant now.
    /// The queue is the accounting authority's, shared with every FFI
    /// context; Device time is that authority's clock.
    fn init_turn(&self, owner: u64, urgent: bool, now: u64) -> bool {
        self.accounting
            .init_turn(Initiator::Device(owner), urgent, now)
    }

    fn init_deferred(&self, owner: u64, ready: Option<u64>) {
        self.accounting
            .init_deferred(Initiator::Device(owner), ready);
    }

    fn init_leave(&self, owner: u64) {
        self.accounting.init_leave(Initiator::Device(owner));
    }

    #[cfg(test)]
    pub(super) fn init_moves(&self) -> (u64, u64) {
        self.accounting.init_moves()
    }

    /// How many owners wait to initiate, process-wide.
    #[cfg(test)]
    pub(super) fn init_waiting(&self) -> usize {
        self.accounting.init_waiting()
    }

    /// The process's one instance, shared by every Device, spending from
    /// the process accounting authority every FFI context also uses.
    pub(super) fn global() -> &'static Arc<ProcessPmtu> {
        static GLOBAL: OnceLock<Arc<ProcessPmtu>> = OnceLock::new();
        GLOBAL.get_or_init(|| {
            Arc::new(ProcessPmtu::with_accounting(Arc::clone(
                Accounting::global(),
            )))
        })
    }

    /// Milliseconds on the process's monotonic epoch.
    pub(super) fn now(&self) -> MonotonicMillis {
        #[cfg(test)]
        {
            let manual = self.manual_clock.load(Ordering::Relaxed);
            if manual != u64::MAX {
                return MonotonicMillis(manual);
            }
        }
        let ms = Instant::now().duration_since(self.epoch).as_millis();
        MonotonicMillis(u64::try_from(ms).unwrap_or(u64::MAX))
    }

    fn reserve(&self, bytes: usize) -> bool {
        self.accounting.reserve(bytes)
    }

    fn release(&self, bytes: usize) {
        self.accounting.release(bytes)
    }

    #[cfg(test)]
    pub(super) fn pool_used(&self) -> usize {
        self.accounting.pool_used()
    }

    /// A never-reused identity; `None` once the counter is spent (fail closed).
    fn next_id(counter: &AtomicU64) -> Option<u64> {
        counter
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                if n == 0 {
                    None
                } else {
                    Some(n.checked_add(1).unwrap_or(0))
                }
            })
            .ok()
            .filter(|&n| n != 0)
    }

    pub(super) fn rr_cursor(&self) -> u64 {
        self.rr_cursor.load(Ordering::Relaxed)
    }

    /// The next owner identity, without spending it.
    #[cfg(test)]
    pub(super) fn peek_owner_id(&self) -> u64 {
        self.next_owner.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(super) fn with_counters(owner: u64, output: u64) -> Self {
        let p = Self::new();
        p.next_owner.store(owner, Ordering::Relaxed);
        p.next_output.store(output, Ordering::Relaxed);
        p
    }
}

/// The order a scheduling round services enabled peers in: after the owner
/// that last got an initiation, wrapping, so no peer is starved by map order
/// and the start does not reset every tick.
pub(super) fn round_robin<T: Clone>(owners: &BTreeMap<u64, T>, cursor: u64) -> Vec<(u64, T)> {
    owners
        .range(cursor.saturating_add(1)..)
        .chain(owners.range(..=cursor))
        .map(|(k, v)| (*k, v.clone()))
        .collect()
}

// ---------------------------------------------------------------- TUN facts

/// Local facts for source feedback, from the actual interface configuration.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct TunFacts {
    /// The deterministic feedback sources: the numerically lowest global
    /// unicast address of each family assigned to the TUN interface.
    pub(super) ipv4: Option<Ipv4Addr>,
    pub(super) ipv6: Option<Ipv6Addr>,
    /// IPv4 directed-broadcast addresses of the TUN's prefixes.
    pub(super) ipv4_broadcasts: Vec<Ipv4Addr>,
    /// IPv6 prefixes (address, prefix length) of the TUN, for subnet-router
    /// anycast, and the kernel's local anycast list.
    pub(super) ipv6_prefixes: Vec<(Ipv6Addr, u8)>,
    pub(super) ipv6_anycast: Vec<Ipv6Addr>,
    /// Whether the facts were read at all.
    pub(super) known: bool,
    /// Every local address (all interfaces), for override validation.
    pub(super) all: Vec<IpAddr>,
}

/// The facts of the interface `name` reports, read under that name and kept
/// only if `name` still reports it afterwards. A failed lookup, or a rename
/// while the facts were read, gives unknown facts (every local address, no
/// per-interface fact) rather than another interface's or empty ones.
pub(super) fn attached_tun_facts(name: impl Fn() -> Option<String>) -> TunFacts {
    let Some(before) = name() else {
        return tun_facts_for(None);
    };
    let facts = tun_facts_for(Some(&before));
    if name().as_deref() != Some(before.as_str()) {
        return tun_facts_for(None);
    }
    facts
}

/// Read the facts of interface `tun` (all interfaces' addresses always).
pub(super) fn tun_facts_for(tun: Option<&str>) -> TunFacts {
    let mut facts = TunFacts::default();
    let Ok(list) = interface_addresses() else {
        return facts;
    };
    // Known only when the named interface exists: a descriptor the Device
    // was handed (no interface of that name) has no truthful local facts,
    // and feedback is then suppressed rather than sourced from a guess.
    facts.known = tun.is_some_and(|t| list.iter().any(|(name, _, _)| name == t));
    for (name, addr, mask) in list {
        facts.all.push(addr);
        if Some(name.as_str()) != tun {
            continue;
        }
        match (addr, mask) {
            (IpAddr::V4(a), Some(IpAddr::V4(m))) => {
                if !(a.is_loopback() || a.is_unspecified() || a.is_multicast()) {
                    facts.ipv4 = Some(facts.ipv4.map_or(a, |b| b.min(a)));
                }
                let bits = u32::from(m);
                if bits != u32::MAX && bits != u32::MAX - 1 {
                    facts
                        .ipv4_broadcasts
                        .push(Ipv4Addr::from(u32::from(a) | !bits));
                }
            }
            (IpAddr::V6(a), Some(IpAddr::V6(m))) => {
                let global = !(a.is_loopback()
                    || a.is_unspecified()
                    || a.is_multicast()
                    || (a.segments()[0] & 0xffc0) == 0xfe80);
                if global {
                    facts.ipv6 = Some(facts.ipv6.map_or(a, |b| b.min(a)));
                }
                facts
                    .ipv6_prefixes
                    .push((a, u128::from(m).count_ones() as u8));
            }
            _ => {}
        }
    }
    if let Ok(text) = std::fs::read_to_string("/proc/net/anycast6") {
        for line in text.lines() {
            if let Some(hex) = line.split_whitespace().nth(2) {
                if let Ok(v) = u128::from_str_radix(hex, 16) {
                    facts.ipv6_anycast.push(Ipv6Addr::from(v));
                }
            }
        }
    }
    facts
}

fn interface_addresses() -> io::Result<Vec<(String, IpAddr, Option<IpAddr>)>> {
    let mut out = Vec::new();
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // Safety: getifaddrs writes a list head freed below exactly once.
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let decode = |sa: *const libc::sockaddr| -> Option<IpAddr> {
        if sa.is_null() {
            return None;
        }
        // Safety: a non-null sockaddr from getifaddrs of the family it names.
        unsafe {
            match (*sa).sa_family as libc::c_int {
                libc::AF_INET => {
                    let sin = &*(sa as *const libc::sockaddr_in);
                    Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(
                        sin.sin_addr.s_addr,
                    ))))
                }
                libc::AF_INET6 => {
                    let sin6 = &*(sa as *const libc::sockaddr_in6);
                    Some(IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.s6_addr)))
                }
                _ => None,
            }
        }
    };
    let mut cur = head;
    while !cur.is_null() {
        // Safety: a node of the list getifaddrs returned, not yet freed.
        let ifa = unsafe { &*cur };
        cur = ifa.ifa_next;
        if ifa.ifa_name.is_null() {
            continue;
        }
        let Some(addr) = decode(ifa.ifa_addr) else {
            continue;
        };
        // Safety: ifa_name is a NUL-terminated interface name.
        let name = unsafe { std::ffi::CStr::from_ptr(ifa.ifa_name) }
            .to_string_lossy()
            .into_owned();
        out.push((name, addr, decode(ifa.ifa_netmask)));
    }
    // Safety: the head getifaddrs returned, freed once.
    unsafe { libc::freeifaddrs(head) };
    Ok(out)
}

impl TunFacts {
    /// The feedback context for one original packet. A fact that was not
    /// read stays `None` and suppresses feedback where it matters.
    fn context(&self, settings: &PmtuSettings, original: &[u8]) -> FeedbackContext {
        let known = |b: bool| self.known.then_some(b);
        let (directed, not_unique) = match original.first().map(|b| b >> 4) {
            Some(4) if original.len() >= 20 => {
                let src = Ipv4Addr::new(original[12], original[13], original[14], original[15]);
                let dst = Ipv4Addr::new(original[16], original[17], original[18], original[19]);
                (
                    known(self.ipv4_broadcasts.contains(&dst)),
                    known(self.ipv4_broadcasts.contains(&src)),
                )
            }
            Some(6) if original.len() >= 40 => {
                let mut b = [0u8; 16];
                b.copy_from_slice(&original[8..24]);
                let src = Ipv6Addr::from(b);
                let router_anycast = self.ipv6_prefixes.iter().any(|&(p, len)| {
                    len < 128 && {
                        let mask = if len == 0 {
                            0
                        } else {
                            u128::MAX << (128 - len)
                        };
                        u128::from(src) == (u128::from(p) & mask)
                    }
                });
                (
                    Some(false),
                    known(router_anycast || self.ipv6_anycast.contains(&src)),
                )
            }
            _ => (None, None),
        };
        FeedbackContext {
            local_ipv4: settings.local_ipv4.or(self.ipv4),
            local_ipv6: settings.local_ipv6.or(self.ipv6),
            // The TUN is a layer-3 interface: there is no link-layer delivery
            // class other than unicast.
            link_layer: self.known.then_some(LinkLayer::Unicast),
            ipv4_directed_broadcast_destination: directed,
            source_not_unique: not_unique,
        }
    }
}

// ---------------------------------------------------------------- environment

/// A device's qualified shared socket of one family.
pub(super) struct SharedSocket {
    pub(super) sock: Socket,
    /// Never-reused semantic identity: what a pin compares.
    pub(super) sem: u64,
    /// Diagnostic identity, for observation only.
    pub(super) id: ListenerId,
    pub(super) readback: Readback,
}

/// What one owner call borrows from its Device.
pub(super) struct Env<'a> {
    pub(super) process: &'a ProcessPmtu,
    pub(super) diag: &'a DeviceUdpDiagnostics,
    pub(super) shared4: Option<&'a SharedSocket>,
    pub(super) shared6: Option<&'a SharedSocket>,
    pub(super) fwmark: Option<u32>,
    pub(super) sink: &'a dyn FeedbackSink,
    pub(super) tun: &'a TunFacts,
    /// Reads the clock after a send, for the actual acceptance time.
    pub(super) clock: &'a dyn Fn() -> MonotonicMillis,
}

impl<'a> Env<'a> {
    fn shared(&self, remote: SocketAddr) -> Option<&'a SharedSocket> {
        self.path().shared(remote)
    }

    pub(super) fn path(&self) -> PathFacts<'a> {
        PathFacts {
            shared4: self.shared4,
            shared6: self.shared6,
            fwmark: self.fwmark,
        }
    }
}

/// The egress facts a pin is made of: the device's qualified shared sockets
/// and its fwmark. All an admission needs to preview the path a reading's
/// answer would leave on, before anything is adopted.
#[derive(Clone, Copy)]
pub(super) struct PathFacts<'a> {
    pub(super) shared4: Option<&'a SharedSocket>,
    pub(super) shared6: Option<&'a SharedSocket>,
    pub(super) fwmark: Option<u32>,
}

impl<'a> PathFacts<'a> {
    fn shared(&self, remote: SocketAddr) -> Option<&'a SharedSocket> {
        match remote {
            SocketAddr::V4(_) => self.shared4,
            SocketAddr::V6(_) => self.shared6,
        }
    }
}

/// What the caller must do after an owner call, outside the owner.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Followup {
    /// Register a one-shot writable wait on the pinned socket.
    pub(super) arm_writable: Option<PmtuSocket>,
    /// The owner no longer waits on this socket: no output of it is blocked
    /// there any more (sent, expired, canceled, invalidated or re-pinned).
    pub(super) unwait: Option<PmtuSocket>,
    /// The tunnel's connection expired: close the connected socket.
    pub(super) shutdown_endpoint: bool,
}

// ---------------------------------------------------------------- outputs

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Class {
    Initiated,
    Response,
    Ordinary,
}

impl Class {
    fn index(self) -> usize {
        match self {
            Class::Initiated => 0,
            Class::Response => 1,
            Class::Ordinary => 2,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OutState {
    /// Serialized, not yet attempted (or writable again after WouldBlock).
    Ready,
    /// WouldBlock: waiting for a real writable event, same bytes.
    Blocked,
    /// Initiated only: fully accepted, metadata kept until ACK or timeout.
    Accepted { network_deadline: u64 },
}

/// What an output carries, for status and tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Kind {
    CapReq,
    Probe,
    /// A secondary request (tier I or R) at its readiness size.
    EchoReadiness,
    /// A secondary request at a probe size (base, floor, candidate,
    /// confirmation).
    EchoProbe,
    ControlAck,
    WgResponse,
    Data,
    Fragment,
    Timer,
    Drain,
    Handshake,
}

/// One live output: owned ciphertext, its Device identity and the
/// class-specific internal handle and binding it maps to.
struct Output {
    id: u64,
    kind: Kind,
    /// The controller/codec handle of an initiated output, the codec's
    /// response handle of an E response; `None` for owner-only outputs.
    internal: Option<SendHandle>,
    binding: Option<Binding>,
    path: u64,
    /// The profile generation the bytes were framed under.
    profile: u64,
    /// The session serial whose keys sealed a transport frame (data,
    /// fragment, drain, keepalive); `None` for handshake, junk, imitation
    /// and codec-managed outputs, whose eligibility is not a session's.
    session: Option<u64>,
    /// Application data (data, fragment, drain): it also needs the current
    /// directional permission and must fit the current ordinary cap.
    data: bool,
    /// The S4 prefix length W this transport frame was framed with (`None`:
    /// not transport -- handshake, cookie, junk or imitation -- which is
    /// never a correlation record).
    prefix: Option<u16>,
    /// How the producer framed these bytes (`emit`'s `produced`), for tests
    /// that check the window rule end to end.
    #[cfg(test)]
    produced: Option<PacketKind>,
    bytes: Vec<u8>,
    state: OutState,
    /// Local deadline: `now >= deadline` expires an unaccepted output.
    deadline: u64,
}

/// Why the owner canceled an output or dropped retained input. The accepted
/// controller `Reason` covers controller outcomes; these are the owner's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Cause {
    PathChanged,
    ProfileChanged,
    SessionChanged,
    Disabled,
    /// The local deadline passed before full acceptance.
    LocalExpiry,
    /// A retained original whose drain stopped early (R3 `partial_drop`).
    PartialDrop,
    /// A controller cancellation or terminal outcome.
    Controller(Reason),
    /// Application data whose directional permission was revoked.
    PermissionRevoked,
    /// Application data larger than the current ordinary cap.
    CapReduced,
    /// No writable wait could be arranged for a blocked output (descriptor
    /// clone or poller registration refused, or the Device's bound reached).
    WaitUnavailable,
    /// An unsent secondary request whose sealed inner flow -- the TUN source and
    /// the target it was written for -- is no longer the flow the current
    /// facts give: unknown facts, a target now local or a directed
    /// broadcast, a new source, or another target. A local refusal: never a
    /// Sent receipt, loss or confirmation.
    EchoFlowChanged,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct CancelRecord {
    pub(super) id: u64,
    pub(super) class: Class,
    pub(super) reason: Cause,
}

/// One retained inner original.
enum Retained {
    /// A first application packet waiting for readiness or a session.
    Initial {
        packet: Vec<u8>,
        reserved: usize,
        since: u64,
    },
    /// An IPv4 DF=0 original being fragmented, one fragment per dispatch.
    Fragments {
        cursor: Ipv4Fragmenter,
        reserved: usize,
    },
}

impl Retained {
    fn reserved(&self) -> usize {
        match self {
            Retained::Initial { reserved, .. } | Retained::Fragments { reserved, .. } => *reserved,
        }
    }
}

/// Bounded local counters; counts only, no bytes or addresses.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Counters {
    pub(super) sent: u64,
    pub(super) would_block: u64,
    pub(super) refused: u64,
    pub(super) emsgsize: u64,
    pub(super) queue_pressure: u64,
    pub(super) unknown: u64,
    pub(super) expired: u64,
    pub(super) canceled: u64,
    pub(super) deferred: u64,
    /// Blocked outputs with no writable wait to wake them (canceled).
    pub(super) wait_failed: u64,
    pub(super) encode_refused: u64,
    pub(super) gated_drops: u64,
    pub(super) busy_drops: u64,
    pub(super) pool_refusals: u64,
    pub(super) oversize_drops: u64,
    pub(super) partial_drops: u64,
    pub(super) feedback_generated: u64,
    pub(super) feedback_suppressed: u64,
    pub(super) feedback_injected: u64,
    pub(super) feedback_incomplete: u64,
    pub(super) ipv6_unsupported: u64,
    pub(super) malformed_inner: u64,
    pub(super) retained_dropped: u64,
    pub(super) inbound_gated: u64,
    pub(super) queue_drain_dropped: u64,
    pub(super) identity_exhausted: u64,
    pub(super) controller_errors: u64,
    pub(super) retired_input: u64,
    pub(super) control_malformed: u64,
    pub(super) response_dropped: u64,
    /// Mandatory WG responses refused before their handshake commit: no
    /// response class or identity to own them (the reading can be retried).
    pub(super) response_refused: u64,
    /// Error-queue entries drained (stage 7.L), whatever their outcome.
    pub(super) hint_drained: u64,
    /// Entries that made no report: truncated control, no extended error,
    /// another family, an unknown origin or no destination.
    pub(super) hint_malformed: u64,
    /// Reports the controller refused at entry (time regression or a fresh
    /// entry overflow), before classification: no report accounting.
    pub(super) hint_entry_faults: u64,
    /// Sends that failed on a queued asynchronous error (D-H6): terminal
    /// local refusals, never loss and never resent.
    pub(super) send_preempted: u64,
}

/// The egress path every producer of this peer uses now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Pin {
    to: SocketAddr,
    socket: PmtuSocket,
    fwmark: Option<u32>,
    route: Option<RouteFacts>,
    qualified: bool,
}

// ---------------------------------------------------------------- secondary

/// The inner endpoints of a secondary's requests, by tier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Flow {
    Echo(EchoFlow),
    Responder(ResponderFlow),
}

impl Flow {
    fn new(settings: &SecondarySettings, source: IpAddr) -> Option<Self> {
        match &settings.responder {
            None => EchoFlow::new(source, settings.target).map(Flow::Echo),
            Some(r) => ResponderFlow::new(source, settings.target, r.port).map(Flow::Responder),
        }
    }

    fn min_inner(self) -> usize {
        match self {
            Flow::Echo(f) => echo::min_inner(f.family()),
            Flow::Responder(f) => responder::min_inner(f.family()),
        }
    }
}

/// What names an epoch on the wire: the ICMP identifier of an echo, the
/// client port of a responder request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Label {
    Echo(u16),
    Port(u16),
}

/// One adapter epoch, by tier. A responder's holds no key: requests and
/// replies use the credential of the current settings, so a replaced one is
/// not kept for an epoch that is retained for claiming only.
enum Epoch {
    Echo(EchoEpoch),
    Responder(ResponderEpoch),
}

impl Epoch {
    /// Draw an epoch of `tier` from local entropy; `None` if a draw fails.
    fn draw(tier: Tier, entropy: &OwnerEntropy) -> Option<Self> {
        match tier {
            Tier::R => ResponderEpoch::draw(|d| entropy.draw(d)).map(Epoch::Responder),
            _ => EchoEpoch::draw(|d| entropy.draw(d)).map(Epoch::Echo),
        }
    }

    fn tier(&self) -> Tier {
        match self {
            Epoch::Echo(_) => Tier::I,
            Epoch::Responder(_) => Tier::R,
        }
    }

    fn label(&self) -> Label {
        match self {
            Epoch::Echo(e) => Label::Echo(e.identifier()),
            Epoch::Responder(e) => Label::Port(e.client_port()),
        }
    }
}

/// The verified reply of either tier, as the controller's event.
type Verified = Result<Event, Unmatched>;

/// A serialized secondary request, by tier.
enum Request {
    Echo(EchoPending),
    Responder(ResponderPending),
}

impl Request {
    fn probe(&self) -> &ProbeRequest {
        match self {
            Request::Echo(p) => &p.probe,
            Request::Responder(p) => &p.probe,
        }
    }

    fn flow(&self) -> Flow {
        match self {
            Request::Echo(p) => Flow::Echo(p.request.flow),
            Request::Responder(p) => Flow::Responder(p.request.flow),
        }
    }

    fn label(&self) -> Label {
        match self {
            Request::Echo(p) => Label::Echo(p.request.identifier),
            Request::Responder(p) => Label::Port(p.request.client_port),
        }
    }

    /// Whether the claimed reply `x` names an earlier attempt's sequence.
    fn other_attempt(&self, x: &[u8]) -> bool {
        match self {
            Request::Echo(p) => reply_sequence(x).is_some_and(|q| q != p.request.sequence as u16),
            Request::Responder(p) => {
                responder::ack_sequence(x).is_some_and(|q| q != p.request.sequence)
            }
        }
    }

    /// The structural match of `x` (contract sections 7.3 and 8.6) with the
    /// epoch and settings the adapter runs now.
    fn verify(
        &self,
        epoch: &Epoch,
        settings: &SecondarySettings,
        x: &[u8],
        receive: EchoReceive,
    ) -> Verified {
        match (self, epoch, &settings.responder) {
            (Request::Echo(p), Epoch::Echo(e), None) => {
                echo::match_echo_reply(p, e, x, receive).map(Event::EchoReply)
            }
            (Request::Responder(p), Epoch::Responder(_), Some(r)) => {
                responder::match_responder_reply(p, &r.credential, x, receive)
                    .map(Event::ResponderReply)
            }
            // A request of the tier configured before.
            _ => Err(Unmatched::Late),
        }
    }
}

/// The request a secondary adapter can still verify a reply to.
struct EchoTrack {
    pending: Request,
    /// When the controller emitted it: its local deadline minus this is T.
    emitted: u64,
    /// The full local Sent's time: the network deadline is this plus T.
    accepted_at: Option<u64>,
    /// The controller retired it (a cancellation): replies are late.
    retired: bool,
    /// Its evidence was produced: a second reply is a duplicate.
    consumed: bool,
}

/// Counts of claimed packets. Saturating, counts only.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct EchoCounters {
    pub(super) requests: u64,
    pub(super) claimed: u64,
    pub(super) verified: u64,
    pub(super) unowned: u64,
    pub(super) unmatched: [u64; Unmatched::ALL.len()],
}

impl EchoCounters {
    fn count(&mut self, why: Unmatched) {
        let i = Unmatched::ALL
            .iter()
            .position(|u| *u == why)
            .expect("listed");
        self.unmatched[i] = self.unmatched[i].saturating_add(1);
    }

    #[cfg(test)]
    pub(super) fn unmatched(&self, why: Unmatched) -> u64 {
        Unmatched::ALL
            .iter()
            .position(|u| *u == why)
            .map_or(0, |i| self.unmatched[i])
    }
}

/// The secondary adapter of one owner, tier I (stage 7.I) or R (stage 7.R)
/// as its settings say: its adapter epochs, the one request it can verify,
/// the fragment sink, a latched stop and counters.
/// The claim filter it installs in the codec is derived from these and the
/// controller's evidence generation after every owner entry.
struct EchoAdapter {
    settings: SecondarySettings,
    /// (evidence generation, flow, epoch): the current one and at most one
    /// retained previous one, claim-only until the controller's expiry. The
    /// retained one may be of the tier configured before.
    epochs: Vec<(u64, Flow, Epoch)>,
    /// An epoch drawn for the next evidence generation (by a prepared update
    /// or the owner's construction) that is bound once the generation and
    /// the inner source are known.
    spare: Option<Epoch>,
    /// The inner source of the target's family, from the TUN facts last
    /// seen (contract section 4.3).
    source: Option<IpAddr>,
    /// Epoch draws that failed after a generation change; the next owner
    /// entry draws again.
    epoch_failures: u64,
    pending: Option<EchoTrack>,
    sink: Option<FragmentSink>,
    /// Why the adapter stopped (`target_not_routed`,
    /// `secondary_unsupported_profile`): no request, no claim.
    stopped: Option<&'static str>,
    counters: EchoCounters,
    /// The last claimed reply's datagram size: a diagnostic, never evidence.
    reverse_envelope_u: Option<u32>,
}

impl EchoAdapter {
    fn new(settings: SecondarySettings) -> Self {
        Self {
            settings,
            epochs: Vec::new(),
            spare: None,
            source: None,
            epoch_failures: 0,
            pending: None,
            sink: None,
            stopped: None,
            counters: EchoCounters::default(),
            reverse_envelope_u: None,
        }
    }

    /// The claim filter now: the current epoch's discriminator, a retained
    /// previous one while the controller keeps it (contract section 6.2),
    /// and a live sink. Forgotten epochs are dropped.
    fn filter(&mut self, controller: &Controller, now: u64) -> Option<ClaimFilter> {
        if self.stopped.is_some() || controller.status().secondary_generation == 0 {
            return None;
        }
        let current = controller.status().binding.evidence;
        let retained = controller.retained_secondary_epoch();
        self.epochs.retain(|(g, _, _)| {
            *g == current || retained.is_some_and(|r| r.binding.evidence == *g)
        });
        self.sink = self.sink.filter(|s| now < s.expires);
        let mut f = ClaimFilter {
            sink: self.sink,
            ..ClaimFilter::default()
        };
        for (slot, (g, flow, epoch)) in self.epochs.iter().rev().take(2).enumerate() {
            let expires = match *g == current {
                true => None,
                false => retained.map(|r| r.expires.0),
            };
            match (flow, epoch) {
                (Flow::Echo(flow), Epoch::Echo(e)) => {
                    f.reserved[slot] = Some(Reservation {
                        flow: *flow,
                        identifier: e.identifier(),
                        expires,
                    });
                }
                (Flow::Responder(flow), Epoch::Responder(e)) => {
                    f.acks[slot] = Some(AckReservation {
                        flow: *flow,
                        client_port: e.client_port(),
                        expires,
                    });
                }
                _ => {}
            }
        }
        (!self.epochs.is_empty() || f.sink.is_some()).then_some(f)
    }

    /// The flow the current settings and source give, if any.
    fn flow(&self) -> Option<Flow> {
        self.source.and_then(|s| Flow::new(&self.settings, s))
    }
}

/// The ICMP sequence of a claimed unfragmented reply `x`.
fn reply_sequence(x: &[u8]) -> Option<u16> {
    let icmp = match x.first().map(|b| b >> 4) {
        Some(4) if x.len() >= 20 => usize::from(x[0] & 0x0f) * 4,
        Some(6) => 40,
        _ => return None,
    };
    x.get(icmp + 6..icmp + 8)
        .map(|b| u16::from_be_bytes([b[0], b[1]]))
}

/// The source address and epoch label of a claimed packet `x` -- the ICMP
/// identifier of an echo reply, the destination port of a responder ACK --
/// when it carries a transport header (not a non-initial fragment).
fn reply_fields(x: &[u8]) -> (Option<IpAddr>, Option<Label>) {
    let label = |protocol: u8, at: usize| {
        let word = |at: usize| x.get(at..at + 2).map(|b| u16::from_be_bytes([b[0], b[1]]));
        match protocol {
            17 => word(at + 2).map(Label::Port),
            _ => word(at + 4).map(Label::Echo),
        }
    };
    match x.first().map(|b| b >> 4) {
        Some(4) if x.len() >= 20 => {
            let src = IpAddr::from([x[12], x[13], x[14], x[15]]);
            (Some(src), label(x[9], usize::from(x[0] & 0x0f) * 4))
        }
        Some(6) if x.len() >= 40 => {
            let mut b = [0u8; 16];
            b.copy_from_slice(&x[8..24]);
            let label = match x[6] {
                44 => x.get(40).and_then(|next| label(*next, 48)),
                next => label(next, 40),
            };
            (Some(IpAddr::from(b)), label)
        }
        _ => (None, None),
    }
}

// ---------------------------------------------------------------- owner

/// The per-peer owner. See the module documentation.
pub(super) struct PeerPmtu {
    id: u64,
    process: Arc<ProcessPmtu>,
    settings: PmtuSettings,
    mandatory: MandatorySizes,
    controller: Controller,
    ctx: PmtuControl,
    entropy: OwnerEntropy,
    /// The controller's and context's shared path/profile generations.
    path_gen: u64,
    profile_gen: u64,
    family: Family,
    pin: Option<Pin>,
    outputs: [Option<Output>; 3],
    cancellations: Vec<CancelRecord>,
    /// The request the controller emitted and when, until serialized.
    pending_probe: Option<(ProbeRequest, u64)>,
    retained: Option<Retained>,
    feedback: FeedbackLimiter,
    counters: Counters,
    last_now: u64,
    last_cancel: Option<CancelRecord>,
    last_reason: Option<&'static str>,
    /// When the owner wants its next service (a deadline, a deferral).
    next_due: Option<u64>,
    /// Whether this owner has an entry in the process initiation queue.
    queued: bool,
    /// The socket this owner asked a writable wait on, while it waits.
    waiting: Option<PmtuSocket>,
    /// A never-reused output identity held for the next mandatory WG
    /// response, so a receive is admitted only when that response can be
    /// owned; replenished before the next receive, never reused.
    response_spare: Option<u64>,
    /// A fragment was already encrypted in this entry: at most one per
    /// scheduling dispatch.
    fragment_dispatched: bool,
    /// An explicit activation asked for one bounded handshake cycle while no
    /// session exists.
    wants_handshake: bool,
    /// A Noise refresh reported the connection expired; reported as a
    /// follow-up by the entry that saw it.
    connection_expired: bool,
    /// The terminal stop that disabled this owner's codec and controller,
    /// latched until an explicit `pmtu_policy=disabled` and a fresh opt-in.
    stopped: Option<&'static str>,
    /// `pmtu_os_hints`: whether OS reports may be applied, and whether the
    /// next qualified connected socket is created with the error option.
    os_hints: bool,
    /// The connected socket last checked for the error option: its semantic
    /// identity and whether it carries the option (read back, never set).
    hint_socket: Option<(u64, bool)>,
    /// The configured secondary's adapter (stages 7.I and 7.R), while one is
    /// set.
    echo: Option<EchoAdapter>,
    /// A one-shot preparation failure the next profile preparation reports.
    #[cfg(test)]
    inject_failure: Mutex<Option<ConfigRefusal>>,
    /// The next codec reconfiguration is refused, once.
    #[cfg(test)]
    refuse_codec_sizes: bool,
    /// Every emitted output's kind and length, for the producer tests.
    #[cfg(test)]
    pub(super) emitted: Vec<(Kind, usize)>,
    /// Every output identity this owner drew from the process (`None`: the
    /// allocator was spent) with the cancellation records pending at that
    /// instant, for the cancellation-priority tests.
    #[cfg(test)]
    draws: Vec<(Option<u64>, usize)>,
    /// Every full Sent offered to the correlation ring, by output kind, and
    /// whether it was stored.
    #[cfg(test)]
    pub(super) hint_records: Vec<(Kind, bool)>,
    /// The same offers: kind, how its producer framed it (`None` for an
    /// output whose kind alone decides), whether it carries a correlation
    /// window and its U.
    #[cfg(test)]
    pub(super) hint_offers: Vec<(Kind, Option<PacketKind>, bool, usize)>,
    /// Every classifier outcome of a drained report (`None`: entry fault).
    #[cfg(test)]
    pub(super) hint_outcomes: Vec<Option<crate::pmtu::hints::HintOutcome>>,
}

impl std::fmt::Debug for PeerPmtu {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerPmtu")
            .field("id", &self.id)
            .field("settings", &self.settings)
            .field("path_gen", &self.path_gen)
            .field("profile_gen", &self.profile_gen)
            .field(
                "outputs",
                &self.outputs.iter().filter(|o| o.is_some()).count(),
            )
            .field("counters", &self.counters)
            .finish()
    }
}

/// Why an opt-in or a settings change was refused, before anything changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ConfigRefusal {
    /// The profile cannot carry E's mandatory framing.
    UnrepresentableProfile,
    /// The profile's pre-handshake imitation has no provable size bound.
    ImitationUnbounded,
    /// A mandatory item does not fit the bootstrap or current cap.
    BootstrapProfileTooLarge,
    /// The controller refused the configuration.
    Invalid,
    /// No fresh nonce from the OS generator.
    Entropy,
    /// The process identity counter is spent.
    Exhausted,
    /// The peer's owner is stopped (`pmtu_stopped`): PMTU stays stopped
    /// until `pmtu_policy=disabled` and a fresh opt-in.
    RestartRequired,
}

/// The owner's entropy: the OS generator. Under test a budget of successful
/// draws can be set; once it is spent every draw fails, so a test can fail
/// any one draw -- a nonce, an epoch identifier, or the key after its
/// identifier (a partial draw).
pub(super) struct OwnerEntropy {
    #[cfg(test)]
    budget: Mutex<Option<usize>>,
}

impl OwnerEntropy {
    fn new() -> Self {
        Self {
            #[cfg(test)]
            budget: Mutex::new(None),
        }
    }

    fn draw(&self, dest: &mut [u8]) -> Result<(), EntropyFailure> {
        #[cfg(test)]
        {
            let mut budget = self.budget.lock();
            if let Some(n) = budget.as_mut() {
                if *n == 0 {
                    return Err(EntropyFailure);
                }
                *n -= 1;
            }
        }
        OsEntropy.fill(dest)
    }

    /// Allow `n` more successful draws, then fail every one; `None` lifts
    /// the limit.
    #[cfg(test)]
    pub(super) fn set_budget(&self, n: Option<usize>) {
        *self.budget.lock() = n;
    }
}

impl ControlEntropy for OwnerEntropy {
    fn fill(&mut self, dest: &mut [u8]) -> Result<(), EntropyFailure> {
        self.draw(dest)
    }
}

impl ControlEntropy for &OwnerEntropy {
    fn fill(&mut self, dest: &mut [u8]) -> Result<(), EntropyFailure> {
        self.draw(dest)
    }
}

fn fresh_nonce(entropy: &mut dyn ControlEntropy) -> Option<[u8; 16]> {
    #[cfg(test)]
    if let Some(n) = test_nonces::take() {
        return Some(n);
    }
    crate::noise::pmtu_control::fresh_nonce(entropy).ok()
}

/// A test seam for the owner's epoch nonces: queued values are used, in
/// order, before the OS generator (a trace that needs a known controller
/// jitter seed queues it for the owner's construction).
#[cfg(test)]
pub(super) mod test_nonces {
    use std::cell::RefCell;
    use std::collections::VecDeque;

    thread_local! {
        static QUEUE: RefCell<VecDeque<[u8; 16]>> = const { RefCell::new(VecDeque::new()) };
    }

    pub(in crate::device) fn push(n: [u8; 16]) {
        QUEUE.with(|q| q.borrow_mut().push_back(n));
    }

    pub(super) fn take() -> Option<[u8; 16]> {
        QUEUE.with(|q| q.borrow_mut().pop_front())
    }
}

/// The family floor U for `headers` actual outer IP header bytes.
/// Whether an output of `kind` is a transport-data datagram, which alone
/// carries a correlation window (contract §10.3). E control and data are
/// transport by their producer. A timer output or a WG answer is transport
/// only when the producing site recorded it so as it framed it (`produced`,
/// `Tunn::last_output_kind`): a keepalive, padded or not, or a queued data
/// frame -- never a handshake, cookie reply, junk or imitation datagram, and
/// never when nothing was recorded.
pub(super) fn carries_window(kind: Kind, produced: Option<PacketKind>) -> bool {
    match kind {
        Kind::CapReq
        | Kind::Probe
        | Kind::EchoReadiness
        | Kind::EchoProbe
        | Kind::ControlAck
        | Kind::Data
        | Kind::Fragment
        | Kind::Drain => true,
        Kind::WgResponse | Kind::Timer => matches!(
            produced,
            Some(PacketKind::TransportKeepalive | PacketKind::TransportData)
        ),
        Kind::Handshake => false,
    }
}

fn family_base(family: Family, headers: u32) -> Option<u32> {
    match family {
        Family::Ipv4 => Some(548),
        Family::Ipv6 => IpPacketBytes(1280)
            .udp_payload(headers)
            .ok()
            .map(UdpPayloadBytes::get),
    }
}

/// The local interface ceiling L as U for a pin: the route's egress link
/// MTU minus `headers` and UDP. No pin, nothing to cap (no egress either).
/// A pin whose route facts are unknown -- the lookup failed -- is capped at
/// the family floor, so an unknown route never authorizes a larger send.
fn local_u(pin: Option<Pin>, family: Family, headers: u32) -> u32 {
    match pin {
        None => MAX_U,
        Some(Pin { route: Some(r), .. }) => {
            r.if_mtu.saturating_sub(headers + pmtu_socket::UDP_HEADER)
        }
        Some(Pin { route: None, .. }) => family_base(family, headers).unwrap_or(548),
    }
}

/// The route facts of a pin's flow: its destination, fwmark and the routing
/// inputs of the socket it leaves from -- a connected socket's concrete
/// source address, the port and the socket's uid (a wildcard shared socket
/// stays sourceless). `None` when the lookup fails.
fn route_of(pin: &Pin, peer: &Peer, env: &Env) -> Option<RouteFacts> {
    let from = match pin.socket {
        PmtuSocket::Shared { .. } => env.shared(pin.to).map(|s| FlowSource::of(&s.sock)),
        PmtuSocket::Connected { .. } => peer.endpoint().conn.as_ref().map(FlowSource::of),
    };
    route_from(pin, from.unwrap_or_default())
}

/// [`route_of`] with the socket's routing inputs given.
fn route_from(pin: &Pin, from: FlowSource) -> Option<RouteFacts> {
    #[cfg(test)]
    if let Some(answer) = test_routes::answer(pin.to, pin.fwmark, from) {
        return answer;
    }
    pmtu_socket::route_facts_from(pin.to, pin.fwmark, from).ok()
}

/// A test seam for the route lookup: scripted route facts per destination
/// on this thread, else the kernel's answer.
#[cfg(test)]
pub(super) mod test_routes {
    use super::{FlowSource, RouteFacts};
    use std::cell::RefCell;
    use std::collections::{HashMap, VecDeque};
    use std::net::SocketAddr;

    type Answers = HashMap<SocketAddr, VecDeque<Option<RouteFacts>>>;

    thread_local! {
        static ROUTES: RefCell<HashMap<SocketAddr, Option<RouteFacts>>> = RefCell::new(HashMap::new());
        static SEQUENCE: RefCell<Answers> = RefCell::new(HashMap::new());
        static SEEN: RefCell<Vec<(SocketAddr, Option<u32>, FlowSource)>> = const { RefCell::new(Vec::new()) };
    }

    /// Answer lookups toward `to` with `facts` (`None`: the lookup fails).
    pub(in crate::device) fn script(to: SocketAddr, facts: Option<RouteFacts>) {
        ROUTES.with(|r| r.borrow_mut().insert(to, facts));
    }

    /// Answer the next lookups toward `to` with `answers`, one each, in
    /// order, before any [`script`]ed answer.
    pub(in crate::device) fn script_sequence(to: SocketAddr, answers: Vec<Option<RouteFacts>>) {
        SEQUENCE.with(|q| q.borrow_mut().insert(to, answers.into()));
    }

    /// Every lookup made on this thread, in order, with its inputs.
    pub(in crate::device) fn seen() -> Vec<(SocketAddr, Option<u32>, FlowSource)> {
        SEEN.with(|s| s.borrow().clone())
    }

    pub(super) fn answer(
        to: SocketAddr,
        fwmark: Option<u32>,
        from: FlowSource,
    ) -> Option<Option<RouteFacts>> {
        SEEN.with(|s| s.borrow_mut().push((to, fwmark, from)));
        let next = SEQUENCE.with(|q| q.borrow_mut().get_mut(&to).and_then(VecDeque::pop_front));
        next.or_else(|| ROUTES.with(|r| r.borrow().get(&to).copied()))
    }
}

fn headers_of(family: Family) -> u32 {
    match family {
        Family::Ipv4 => pmtu_socket::IPV4_HEADER,
        Family::Ipv6 => pmtu_socket::IPV6_HEADER,
    }
}

fn family_of(addr: Option<SocketAddr>) -> Family {
    match addr {
        Some(SocketAddr::V6(_)) => Family::Ipv6,
        _ => Family::Ipv4,
    }
}

/// The controller configuration of `settings` on a path of `family` with
/// `headers` outer IP bytes, the local interface U and qualification.
fn controller_config(
    settings: &PmtuSettings,
    mandatory: &MandatorySizes,
    peer: u64,
    family: Family,
    headers: u32,
    local_u: u32,
    qualified: bool,
) -> Result<Config, ConfigRefusal> {
    let u = |v: u32| UdpPayloadBytes::new(v).map_err(|_| ConfigRefusal::Invalid);
    let (initial, floor) = match family {
        Family::Ipv4 => (1200, 548),
        Family::Ipv6 => {
            let b = family_base(family, headers).ok_or(ConfigRefusal::Invalid)?;
            (b, b)
        }
    };
    let configured_max = IpPacketBytes(settings.max_outer)
        .udp_payload(headers)
        .map_err(|_| ConfigRefusal::Invalid)?;
    let bootstrap = settings.bootstrap_u.unwrap_or(floor);
    let mandatory_max = mandatory.max();
    Ok(Config {
        policy: settings.policy,
        tier: Tier::E,
        secondary: settings.secondary.as_ref().map(|e| SecondaryConfig {
            tier: e.tier(),
            inner_family: match e.target {
                IpAddr::V4(_) => Family::Ipv4,
                IpAddr::V6(_) => Family::Ipv6,
            },
            scope: e.scope,
            target: target_token(e),
            credential: e.responder.as_ref().map(|r| r.credential.token()),
        }),
        family,
        peer,
        profile_id: 1,
        actual_ip_headers: headers,
        outer_cap: IpPacketBytes(settings.max_outer),
        initial: u(initial)?,
        floor: u(floor)?,
        configured_max,
        fallback: settings.fallback_u.map(u).transpose()?,
        bootstrap: u(bootstrap)?,
        receive_max: u(settings.receive_max_u)?,
        local_max: u(local_u.min(MAX_U))?,
        serializer_max: u(MAX_U)?,
        mandatory_control: u(mandatory_max)?,
        capability_request: u(mandatory.cap_req)?,
        qualification: if qualified {
            Qualification::DIRECT_UDP
        } else {
            Qualification {
                direct_udp: true,
                no_fragmentation: false,
                cache_bypass: false,
                one_datagram: true,
                exact_receive: true,
            }
        },
        // The owner implements feedback injection, encrypted IPv4 fragment
        // outputs and explicit IPv6-unsupported handling (this module).
        inner_handling: InnerHandling::SUPPORTED,
    })
}

/// The codec sizes for a family's path under `settings` and a profile's
/// mandatory sizes: the advertised receive allowance, the local send bound
/// (`local_u`: the outer cap and interface as U), the response cap (the
/// family's bootstrap cap, raised to hold the mandatory ACK) and the family
/// floor. The one source of the codec's configuration at creation and at
/// every path or profile change.
fn codec_sizes(
    settings: &PmtuSettings,
    mandatory: &MandatorySizes,
    family: Family,
    headers: u32,
    local_u: u32,
) -> Result<ControlSizes, ConfigRefusal> {
    let floor = family_base(family, headers).ok_or(ConfigRefusal::Invalid)?;
    Ok(ControlSizes {
        receive_max_u: settings.receive_max_u,
        local_max_u: local_u.clamp(1, MAX_U),
        response_cap_u: settings
            .bootstrap_u
            .unwrap_or(floor)
            .max(mandatory.ack)
            .min(MAX_U),
        family_floor_u: floor,
    })
}

/// Validate a profile's mandatory sizes against `settings` before an opt-in
/// or update commits: E must be representable and every mandatory item must
/// fit the bootstrap cap (and the configured outer cap of either family).
pub(super) fn preflight(
    settings: &PmtuSettings,
    amnezia: &AmneziaConfig,
) -> Result<MandatorySizes, ConfigRefusal> {
    let mandatory = mandatory_sizes(amnezia).map_err(|e| match e {
        MandatoryRefusal::Unrepresentable => ConfigRefusal::UnrepresentableProfile,
        MandatoryRefusal::ImitationUnbounded => ConfigRefusal::ImitationUnbounded,
    })?;
    for (family, headers) in [(Family::Ipv4, 20), (Family::Ipv6, 40)] {
        let floor = family_base(family, headers).ok_or(ConfigRefusal::Invalid)?;
        let bootstrap = settings.bootstrap_u.unwrap_or(floor);
        let outer_u = settings
            .max_outer
            .checked_sub(headers + 8)
            .ok_or(ConfigRefusal::Invalid)?;
        if family == Family::Ipv4 && (mandatory.max() > bootstrap || bootstrap > outer_u) {
            return Err(ConfigRefusal::BootstrapProfileTooLarge);
        }
    }
    if let Some(f) = settings.fallback_u {
        if f < mandatory.max() {
            return Err(ConfigRefusal::BootstrapProfileTooLarge);
        }
    }
    Ok(mandatory)
}

/// The bootstrap rule on the family a peer actually uses: every mandatory
/// item fits the family's bootstrap cap, and that cap fits the family's
/// outer cap ([`preflight`] applies it to IPv4 for every opt-in; an IPv6
/// endpoint also needs it for IPv6, whose floor is 1232).
fn family_fit(
    settings: &PmtuSettings,
    mandatory: &MandatorySizes,
    family: Family,
) -> Result<(), ConfigRefusal> {
    let headers = headers_of(family);
    let floor = family_base(family, headers).ok_or(ConfigRefusal::Invalid)?;
    let bootstrap = settings.bootstrap_u.unwrap_or(floor);
    let outer_u = settings
        .max_outer
        .checked_sub(headers + pmtu_socket::UDP_HEADER)
        .ok_or(ConfigRefusal::Invalid)?;
    if mandatory.max() > bootstrap || bootstrap > outer_u {
        return Err(ConfigRefusal::BootstrapProfileTooLarge);
    }
    Ok(())
}

impl PeerPmtu {
    /// Build an owner for a peer at `endpoint`. Fallible steps -- preflight,
    /// controller validation, entropy, identity -- all happen here, before
    /// the caller changes any peer state.
    pub(super) fn new(
        process: &Arc<ProcessPmtu>,
        settings: PmtuSettings,
        amnezia: &AmneziaConfig,
        endpoint: Option<SocketAddr>,
    ) -> Result<Self, ConfigRefusal> {
        // Everything that can refuse runs first under a placeholder identity:
        // a refused configuration spends no owner identity.
        Self::validate(&settings, amnezia, endpoint)?;
        let entropy = OwnerEntropy::new();
        // A configured secondary's first adapter epoch (contract section 6.2),
        // bound to the first evidence generation once the inner source is
        // known.
        let echo = match &settings.secondary {
            Some(e) => {
                let mut a = EchoAdapter::new(e.clone());
                a.spare = Some(Epoch::draw(e.tier(), &entropy).ok_or(ConfigRefusal::Entropy)?);
                Some(a)
            }
            None => None,
        };
        // The identity its first mandatory WG response is owned under: an
        // owner that could never own one is refused before it exists.
        let response_spare =
            ProcessPmtu::next_id(&process.next_output).ok_or(ConfigRefusal::Exhausted)?;
        let id = ProcessPmtu::next_id(&process.next_owner).ok_or(ConfigRefusal::Exhausted)?;
        let (mandatory, family, controller, ctx) = Self::parts(&settings, amnezia, endpoint, id)?;
        Ok(Self {
            id,
            process: Arc::clone(process),
            settings,
            mandatory,
            controller,
            ctx,
            entropy,
            path_gen: 1,
            profile_gen: 1,
            family,
            pin: None,
            outputs: [None, None, None],
            cancellations: Vec::new(),
            pending_probe: None,
            retained: None,
            feedback: FeedbackLimiter::new(),
            counters: Counters::default(),
            last_now: 0,
            last_cancel: None,
            last_reason: None,
            next_due: None,
            queued: false,
            waiting: None,
            response_spare: Some(response_spare),
            fragment_dispatched: false,
            wants_handshake: false,
            connection_expired: false,
            stopped: None,
            os_hints: false,
            hint_socket: None,
            echo,
            #[cfg(test)]
            inject_failure: Mutex::new(None),
            #[cfg(test)]
            refuse_codec_sizes: false,
            #[cfg(test)]
            emitted: Vec::new(),
            #[cfg(test)]
            draws: Vec::new(),
            #[cfg(test)]
            hint_records: Vec::new(),
            #[cfg(test)]
            hint_offers: Vec::new(),
            #[cfg(test)]
            hint_outcomes: Vec::new(),
        })
    }

    /// Every fallible step of [`Self::new`] -- preflight, controller and
    /// codec validation, entropy -- with nothing spent and nothing changed.
    pub(super) fn validate(
        settings: &PmtuSettings,
        amnezia: &AmneziaConfig,
        endpoint: Option<SocketAddr>,
    ) -> Result<(), ConfigRefusal> {
        Self::parts(settings, amnezia, endpoint, u64::MAX).map(|_| ())
    }

    fn parts(
        settings: &PmtuSettings,
        amnezia: &AmneziaConfig,
        endpoint: Option<SocketAddr>,
        id: u64,
    ) -> Result<(MandatorySizes, Family, Controller, PmtuControl), ConfigRefusal> {
        let mandatory = preflight(settings, amnezia)?;
        let family = family_of(endpoint);
        family_fit(settings, &mandatory, family)?;
        let mut entropy = OsEntropy;
        let nonce = fresh_nonce(&mut entropy).ok_or(ConfigRefusal::Entropy)?;
        let headers = headers_of(family);
        let config = controller_config(settings, &mandatory, id, family, headers, MAX_U, false)?;
        let controller = Controller::new(config, nonce).map_err(|_| ConfigRefusal::Invalid)?;
        let outer_u = settings
            .max_outer
            .saturating_sub(headers + pmtu_socket::UDP_HEADER);
        let sizes = codec_sizes(settings, &mandatory, family, headers, outer_u)?;
        let ctx = PmtuControl::new(ControlConfig {
            enabled: true,
            peer: id,
            path: 1,
            profile: 1,
            supported_versions: crate::noise::pmtu_control::SUPPORTED_V1,
            receive_max_u: sizes.receive_max_u,
            local_max_u: sizes.local_max_u,
            response_cap_u: sizes.response_cap_u,
            family_floor_u: sizes.family_floor_u,
        })
        .ok_or(ConfigRefusal::Invalid)?;
        Ok((mandatory, family, controller, ctx))
    }

    pub(super) fn id(&self) -> u64 {
        self.id
    }
    pub(super) fn settings(&self) -> PmtuSettings {
        self.settings.clone()
    }
    #[cfg(test)]
    pub(super) fn counters(&self) -> Counters {
        self.counters
    }
    #[cfg(test)]
    pub(super) fn controller_status(&self) -> crate::pmtu::Status {
        self.controller.status()
    }
    #[cfg(test)]
    pub(super) fn codec_sizes(&self) -> ControlSizes {
        self.ctx.sizes()
    }
    #[cfg(test)]
    pub(super) fn path_generation(&self) -> u64 {
        self.path_gen
    }
    #[cfg(test)]
    pub(super) fn profile_generation(&self) -> u64 {
        self.profile_gen
    }
    #[cfg(test)]
    pub(super) fn set_profile_generation(&mut self, gen: u64) {
        self.profile_gen = gen;
    }
    #[cfg(test)]
    pub(super) fn set_path_generation(&mut self, gen: u64) {
        self.path_gen = gen;
    }
    pub(super) fn retained_bytes(&self) -> usize {
        self.retained.as_ref().map_or(0, Retained::reserved)
    }
    pub(super) fn outstanding(&self) -> usize {
        self.outputs.iter().filter(|o| o.is_some()).count()
    }
    /// The tier-I adapter's inner source as last bound (contract 4.3).
    #[cfg(test)]
    pub(super) fn echo_source_now(&self) -> Option<IpAddr> {
        self.echo.as_ref().and_then(|a| a.source)
    }
    /// The tracked tier-I request: its handle, and whether it was retired.
    #[cfg(test)]
    pub(super) fn echo_track(&self) -> Option<(SendHandle, bool)> {
        let t = self.echo.as_ref()?.pending.as_ref()?;
        Some((t.pending.probe().handle, t.retired))
    }
    /// The live outputs' identities and kinds, indexed by class.
    #[cfg(test)]
    pub(super) fn output_ids(&self) -> [Option<(u64, Kind)>; 3] {
        let f = |o: &Option<Output>| o.as_ref().map(|o| (o.id, o.kind));
        [
            f(&self.outputs[0]),
            f(&self.outputs[1]),
            f(&self.outputs[2]),
        ]
    }
    #[cfg(test)]
    pub(super) fn output_bytes(&self, class: Class) -> Option<&[u8]> {
        self.outputs[class.index()]
            .as_ref()
            .map(|o| o.bytes.as_slice())
    }
    /// The host cap U and the pinned route facts.
    #[cfg(test)]
    pub(super) fn host_cap(&self) -> (u32, Option<RouteFacts>) {
        (self.host_u(), self.pin.and_then(|p| p.route))
    }
    #[cfg(test)]
    pub(super) fn pinned_socket(&self) -> Option<PmtuSocket> {
        self.pinned()
    }

    fn pinned(&self) -> Option<PmtuSocket> {
        self.pin.map(|p| p.socket)
    }
    #[cfg(test)]
    pub(super) fn last_cancel(&self) -> Option<CancelRecord> {
        self.last_cancel
    }
    /// The identity reserved for the next mandatory WG response and the
    /// cancellation records pending, read without draining them (status
    /// would).
    #[cfg(test)]
    pub(super) fn response_reservation(&self) -> (Option<u64>, usize) {
        (self.response_spare, self.cancellations.len())
    }
    /// Every identity drawn so far, with the records pending at the draw.
    #[cfg(test)]
    pub(super) fn identity_draws(&self) -> &[(Option<u64>, usize)] {
        &self.draws
    }
    #[cfg(test)]
    pub(super) fn inbound_ready(&self) -> bool {
        self.ctx.inbound_ready()
    }
    #[cfg(test)]
    pub(super) fn has_inbound_negotiation(&self) -> bool {
        self.ctx.has_inbound_negotiation()
    }
    /// When this owner next needs service on its own: the controller's
    /// next deadline, the codec's, an owned output's local or network
    /// deadline, or an asked-for service (a deferral's retry time, the next
    /// fragment). Deadlines already applied at the last entry are not
    /// returned again, so an expired one is never polled.
    pub(super) fn next_due(&self) -> Option<u64> {
        let controller = self.controller.next_deadline().map(|d| d.0);
        let codec = self.ctx.next_deadline().map(|d| d.0);
        let outputs = self
            .outputs
            .iter()
            .flatten()
            .map(|o| match o.state {
                OutState::Accepted { network_deadline } => network_deadline,
                _ => o.deadline,
            })
            .min();
        let last = self.last_now;
        IntoIterator::into_iter([controller, codec, outputs])
            .flatten()
            .filter(|&d| d > last)
            .chain(self.next_due)
            .min()
    }

    /// Whether the controller's confirmation is due at `now`.
    fn confirmation_due_at(&self, now: u64) -> bool {
        self.controller
            .status()
            .confirmation_due
            .is_some_and(|d| d.0 <= now)
    }

    // ------------------------------------------------------------ caps

    fn s4_overhead(peer: &Peer) -> u32 {
        peer.tunnel.pmtu_transport_overhead()
    }

    /// The host cap: the profile's outer cap and the local interface, as U.
    fn host_u(&self) -> u32 {
        let headers = self.headers();
        let outer = self
            .settings
            .max_outer
            .saturating_sub(headers + pmtu_socket::UDP_HEADER);
        let local = local_u(self.pin, self.family, headers);
        outer.min(local).min(MAX_U)
    }

    fn headers(&self) -> u32 {
        match self.family {
            Family::Ipv4 => pmtu_socket::IPV4_HEADER,
            Family::Ipv6 => pmtu_socket::IPV6_HEADER,
        }
    }

    fn bootstrap_u(&self) -> u32 {
        let floor = family_base(self.family, self.headers()).unwrap_or(548);
        self.settings.bootstrap_u.unwrap_or(floor)
    }

    /// The finite per-call limits of every non-PROBE output: the operational
    /// cap when there is one, else the bootstrap cap; never above the host
    /// cap. `busy_response` (a receive whose mandatory WG response could not
    /// be owned) lowers both caps that admit one to 1 -- control for the
    /// response to an initiation, transport for the keepalive completing a
    /// handshake response -- so such a reading is refused before any
    /// handshake state moves. Receive budgets nothing else.
    fn limits(&self, busy_response: bool) -> Limits {
        self.limits_on(self.host_u(), None, busy_response)
    }

    /// [`Self::limits`] under the host cap `host`; `fresh` additionally caps
    /// the operational size with the initial size a new path's controller
    /// starts from.
    fn limits_on(&self, host: u32, fresh: Option<u32>, busy_response: bool) -> Limits {
        let s = self.controller.status();
        let host = host.max(1);
        let base = s
            .operational
            .map_or(self.bootstrap_u(), UdpPayloadBytes::get);
        let base = fresh.map_or(base, |f| base.min(f));
        let ordinary = base.min(host).max(1);
        let answer = if busy_response { 1 } else { ordinary };
        let candidate = s.hard_max.get().min(host).max(1);
        Limits::new(answer, answer, candidate)
            .unwrap_or_else(|| Limits::new(1, 1, 1).expect("1 is a valid finite limit"))
    }

    /// The effective inner MPS of the current operational cap.
    fn inner_mps(&self, peer: &Peer) -> Option<InnerIpBytes> {
        let s = self.controller.status();
        let cap = s.operational?.get().min(self.host_u());
        transport_plaintext_room(cap, Self::s4_overhead(peer).saturating_sub(32) as usize)
            .filter(|&n| n > 0)
            .map(|n| InnerIpBytes(n.min(65535)))
    }

    /// Whether application data may be sent now: preferred needs an
    /// operational cap; required needs this direction's confirmed base.
    fn data_permitted(&self) -> bool {
        if self.stopped.is_some() {
            return false;
        }
        let s = self.controller.status();
        match self.settings.policy {
            Policy::Disabled => false,
            Policy::Preferred => s.operational.is_some(),
            Policy::Required => s.confirmed.is_some() && s.operational.is_some(),
        }
    }

    /// Whether received data may reach the TUN: required needs the inbound
    /// negotiation and a validated base PROBE (inbound observation only).
    fn inbound_permitted(&self) -> bool {
        match self.settings.policy {
            Policy::Required => self.stopped.is_none() && self.ctx.inbound_ready(),
            _ => true,
        }
    }

    fn capture_t(&self) -> u64 {
        let srtt = self.controller.status().srtt_ms.unwrap_or(0);
        T_START_MS.max(srtt.saturating_mul(3))
    }

    // ------------------------------------------------------------ controller

    fn absorb(&mut self, now: u64, a: Actions) {
        if a.error.is_some() {
            self.counters.controller_errors += 1;
        }
        if let Some(c) = a.cancellation {
            // The controller canceled its initiated request: an unsent or
            // blocked output for that handle is discarded now, before any
            // further send, and the codec slot released.
            if self
                .pending_probe
                .is_some_and(|(p, _)| p.handle == c.handle)
            {
                self.pending_probe = None;
            }
            if let Some(t) = self
                .echo
                .as_mut()
                .and_then(|e| e.pending.as_mut())
                .filter(|t| t.pending.probe().handle == c.handle)
            {
                t.retired = true;
            }
            let matches = self.outputs[Class::Initiated.index()]
                .as_ref()
                .is_some_and(|o| o.internal == Some(c.handle));
            if matches {
                self.cancel_output(Class::Initiated, Cause::Controller(c.reason), now);
            }
        }
        if let Some(p) = a.probe {
            self.pending_probe = Some((p, now));
        }
    }

    fn event(&mut self, now: u64, event: Event) {
        // A stopped owner's controller stays disabled: nothing resumes it.
        if self.stopped.is_some() {
            return;
        }
        let a = self.controller.on_event(MonotonicMillis(now), event);
        self.absorb(now, a);
    }

    fn nonce(&mut self) -> Option<[u8; 16]> {
        fresh_nonce(&mut self.entropy)
    }

    /// Relay a session change the codec observed to the controller, once.
    fn sync_session(&mut self, peer: &Peer, now: u64) {
        if let Some(change) = peer.tunnel.pmtu_sync(&mut self.ctx) {
            match self.nonce() {
                Some(n) => self.event(
                    now,
                    Event::SessionChanged {
                        session: change.session,
                        epoch_nonce: n,
                    },
                ),
                None => {
                    self.counters.controller_errors += 1;
                    self.last_reason = Some("entropy_failure");
                }
            }
        }
    }

    /// The limits a reading from `from` must be admitted under: the current
    /// ones from the current endpoint, and for a reading that would move the
    /// endpoint, the limits of the candidate path its answer would leave on
    /// once adopted -- previewed, nothing adopted. The candidate is the pin
    /// [`Self::desired_pin`] makes after the move (the qualified shared
    /// socket of `from`'s family: a move closes any connected socket), with
    /// its route facts looked up now. Its host cap follows [`local_u`] (an
    /// unknown route is the family floor), and the operational size is the
    /// smaller of the current one and the initial size the new path's
    /// controller starts from: whichever of the two applies after the move
    /// (the new configuration admitted or not), the answer fits.
    fn admission_limits(
        &self,
        current: Option<SocketAddr>,
        moves: bool,
        from: SocketAddr,
        path: &PathFacts,
        busy_response: bool,
    ) -> Limits {
        if !moves || current == Some(from) {
            return self.limits(busy_response);
        }
        self.move_limits(self.candidate_pin(from, path), from, busy_response)
    }

    /// The pin [`Self::desired_pin`] makes once the endpoint has moved to
    /// `from` (the qualified shared socket of its family; a move closes any
    /// connected socket), with its route facts observed now.
    fn candidate_pin(&self, from: SocketAddr, path: &PathFacts) -> Option<Pin> {
        path.shared(from).map(|shared| {
            let mut pin = Pin {
                to: from,
                socket: PmtuSocket::Shared {
                    sem: shared.sem,
                    id: shared.id,
                },
                fwmark: path.fwmark,
                route: None,
                qualified: shared.readback.qualified(),
            };
            pin.route = route_from(&pin, FlowSource::of(&shared.sock));
            pin
        })
    }

    /// The host cap U a pin on a path of `family` gives (see [`Self::host_u`]).
    fn pin_host_u(&self, pin: Option<Pin>, family: Family) -> u32 {
        let headers = headers_of(family);
        self.settings
            .max_outer
            .saturating_sub(headers + pmtu_socket::UDP_HEADER)
            .min(local_u(pin, family, headers))
            .min(MAX_U)
    }

    /// The admission limits of a move to `pin` (toward `from`).
    fn move_limits(&self, pin: Option<Pin>, from: SocketAddr, busy_response: bool) -> Limits {
        let family = family_of(Some(from));
        let host = self.pin_host_u(pin, family);
        let initial = match family {
            Family::Ipv4 => 1200,
            Family::Ipv6 => family_base(family, headers_of(family)).unwrap_or(1232),
        };
        self.limits_on(host, Some(initial), busy_response)
    }

    /// The codec sizes and qualification of a path pinned to `pin` -- what
    /// [`Self::reconfigure_codec`] will compute once it is current.
    fn pin_codec(&self, pin: Option<Pin>, family: Family) -> Option<PathCodec> {
        codec_sizes(
            &self.settings,
            &self.mandatory,
            family,
            headers_of(family),
            self.pin_host_u(pin, family),
        )
        .ok()
        .map(|sizes| PathCodec {
            sizes,
            qualified: pin.is_some_and(|p| p.qualified),
        })
    }

    // ------------------------------------------------------------ path

    /// The egress the peer's state selects now.
    fn desired_pin(&self, peer: &Peer, env: &Env) -> Option<Pin> {
        let endpoint = peer.endpoint();
        let to = endpoint.addr?;
        let socket = if endpoint.conn.is_some() {
            // No semantic identity (not committed, or a spent allocator):
            // nothing can be pinned, so nothing is sent -- fail closed.
            PmtuSocket::Connected {
                sem: peer.assigned_connected_semantic()?,
                gen: peer.assigned_connected_generation(),
            }
        } else {
            {
                let shared = env.shared(to)?;
                PmtuSocket::Shared {
                    sem: shared.sem,
                    id: shared.id,
                }
            }
        };
        let qualified = match socket {
            // Connected sockets of an enabled peer are created qualified.
            PmtuSocket::Connected { .. } => peer.connected_qualified(),
            PmtuSocket::Shared { .. } => env.shared(to).is_some_and(|s| s.readback.qualified()),
        };
        Some(Pin {
            to,
            socket,
            fwmark: env.fwmark,
            route: None,
            qualified,
        })
    }

    /// Re-pin when a known path fact changed: endpoint, socket (shared to
    /// connected, replacement with the same address, retirement), fwmark.
    /// A change invalidates atomically: new generation, controller and codec
    /// told, every unsent output bound to the old path canceled.
    fn refresh_path(&mut self, peer: &Peer, env: &Env, now: u64) -> bool {
        let desired = self.desired_pin(peer, env);
        let same = match (self.pin, desired) {
            (Some(a), Some(b)) => a.to == b.to && a.socket == b.socket && a.fwmark == b.fwmark,
            (None, None) => true,
            _ => false,
        };
        if same {
            return false;
        }
        match desired {
            Some(mut pin) => {
                pin.route = route_of(&pin, peer, env);
                self.new_path(Some(pin), now, None)
            }
            None => self.new_path(None, now, None),
        }
    }

    /// Move to a new path generation `adopted` (from an authenticated
    /// adoption the codec already applied) or the next one.
    fn new_path(&mut self, pin: Option<Pin>, now: u64, adopted: Option<u64>) -> bool {
        let gen = match adopted {
            Some(g) if g > self.path_gen => g,
            _ => match self.path_gen.checked_add(1) {
                Some(g) => g,
                None => {
                    // Generations never wrap: a terminal stop.
                    self.counters.identity_exhausted += 1;
                    self.stop(now, "path_generation_exhausted");
                    return false;
                }
            },
        };
        self.pin = pin;
        self.path_gen = gen;
        // A new physical path clears the OS-hint observation (§11.4); the
        // ring and bound follow the controller's own path change.
        self.controller.clear_hint_observation();
        // The codec moves with the new path's sizes and qualification (an
        // adoption already moved it, with the same ones).
        let codec = self.pin_codec(pin, family_of(pin.map(|p| p.to)));
        self.ctx.path_changed_to(gen, codec);
        for class in [Class::Initiated, Class::Response, Class::Ordinary] {
            if self.outputs[class.index()]
                .as_ref()
                .is_some_and(|o| !matches!(o.state, OutState::Accepted { .. }))
            {
                self.cancel_output(class, Cause::PathChanged, now);
            }
        }
        self.pending_probe = None;
        let family = family_of(pin.map(|p| p.to));
        self.family = family;
        let headers = self.headers();
        let local_u = local_u(pin, family, headers);
        let qualified = pin.is_some_and(|p| p.qualified);
        self.reconfigure_codec(now);
        let effective = PmtuSettings {
            secondary: self
                .echo_target()
                .and_then(|_| self.settings.secondary.clone()),
            ..self.settings.clone()
        };
        let config = controller_config(
            &effective,
            &self.mandatory,
            self.id,
            family,
            headers,
            local_u.max(1),
            qualified,
        )
        .map(|mut c| {
            // The new path's outer family may make the secondary
            // unsupportable (section 4.4): it stops, E goes on.
            if c.secondary.is_some() && !c.secondary_accepted() {
                c.secondary = None;
                if let Some(a) = self.echo.as_mut() {
                    a.stopped = Some("secondary_unsupported_profile");
                    a.pending = None;
                }
            }
            c
        });
        match (config, self.nonce()) {
            (Ok(config), Some(n)) => self.event(
                now,
                Event::PathChanged {
                    path: gen,
                    config,
                    epoch_nonce: n,
                },
            ),
            _ => {
                self.counters.controller_errors += 1;
                self.last_reason = Some("path_config_refused");
            }
        }
        true
    }

    /// A same-path profile change (AWG framing, keys, keepalive, settings):
    /// new profile generation; the controller keeps a non-increasing cap.
    ///
    /// `strict` (a UAPI settings change) refuses an unfit profile before
    /// anything changes. A live device-wide change (AWG framing, keys,
    /// keepalive, padding clamp) cannot be refused per peer: it is applied,
    /// and an unfit profile makes the controller report
    /// `bootstrap_profile_too_large` visibly rather than silently disabling.
    #[cfg(test)]
    pub(super) fn profile_changed(
        &mut self,
        settings: PmtuSettings,
        amnezia: &AmneziaConfig,
        now: MonotonicMillis,
        strict: bool,
    ) -> Result<(), ConfigRefusal> {
        let prepared = self.prepare_profile(settings, amnezia, strict, None)?;
        self.commit_profile(prepared, now);
        Ok(())
    }

    /// Every fallible step of a profile change, with nothing on this owner
    /// changed: preflight, the controller configuration for the current
    /// path and -- when the section moves the endpoint to the other family
    /// -- for that family too, the codec sizes, the next generation and a
    /// fresh epoch nonce (from local entropy), all validated. Committing the
    /// result cannot fail.
    pub(super) fn prepare_profile(
        &self,
        settings: PmtuSettings,
        amnezia: &AmneziaConfig,
        strict: bool,
        endpoint: Option<SocketAddr>,
    ) -> Result<PreparedProfile, ConfigRefusal> {
        self.prepare_change(settings, amnezia, strict, endpoint, false)
    }

    /// [`Self::prepare_profile`]; with `restart`, `settings` also name the
    /// configured secondary again, whose adapter had stopped: it is validated
    /// and runs again with the very transition that applies any other change
    /// of theirs.
    fn prepare_change(
        &self,
        settings: PmtuSettings,
        amnezia: &AmneziaConfig,
        strict: bool,
        endpoint: Option<SocketAddr>,
        restart: bool,
    ) -> Result<PreparedProfile, ConfigRefusal> {
        // What the section leaves configured decides, running or stopped
        // (section 9.4a): the filter below is about the runtime only.
        if strict && settings.policy == Policy::Required && settings.secondary.is_some() {
            return Err(ConfigRefusal::Invalid);
        }
        let mandatory = match preflight(&settings, amnezia) {
            Ok(m) => m,
            Err(e) if strict => return Err(e),
            Err(_) => UNFIT_MANDATORY,
        };
        let headers = self.headers();
        let local_u = local_u(self.pin, self.family, headers);
        // The secondary the controller runs: the section's, unless an
        // unchanged one is stopped (a stop lasts until it is named again).
        let changed = restart || settings.secondary != self.settings.secondary;
        let secondary_only = changed
            && PmtuSettings {
                secondary: self.settings.secondary.clone(),
                ..settings.clone()
            } == self.settings;
        let running = changed || self.echo.as_ref().is_some_and(|a| a.stopped.is_none());
        let effective = PmtuSettings {
            secondary: settings.secondary.clone().filter(|_| running),
            ..settings.clone()
        };
        let mut config = controller_config(
            &effective,
            &mandatory,
            self.id,
            self.family,
            headers,
            local_u.max(1),
            self.pin.is_some_and(|p| p.qualified),
        )?;
        let mut fits = config.secondary_accepted();
        if secondary_only {
            // A same-path secondary update repeats the configuration in
            // force in every other field (section 9.4b part C), including a
            // local maximum the controller has since lowered.
            config = Config {
                secondary: config.secondary,
                ..self.controller.config()
            };
            fits &= config.secondary_accepted();
        }
        let mut secondary_dropped = false;
        if !fits {
            if strict {
                return Err(ConfigRefusal::Invalid);
            }
            config.secondary = None;
            secondary_dropped = true;
        }
        if !self.ctx.accepts(codec_sizes(
            &settings,
            &mandatory,
            self.family,
            headers,
            self.host_u(),
        )?) {
            return Err(ConfigRefusal::Invalid);
        }
        let installed = family_of(endpoint);
        if strict {
            family_fit(&settings, &mandatory, self.family)?;
        }
        if endpoint.is_some() && installed != self.family {
            if strict {
                family_fit(&settings, &mandatory, installed)?;
            }
            let headers = headers_of(installed);
            let other = controller_config(
                &effective, &mandatory, self.id, installed, headers, MAX_U, false,
            )?;
            if strict && other.secondary.is_some() && !other.secondary_accepted() {
                return Err(ConfigRefusal::Invalid);
            }
            let outer_u = settings
                .max_outer
                .saturating_sub(headers + pmtu_socket::UDP_HEADER);
            if !self.ctx.accepts(codec_sizes(
                &settings, &mandatory, installed, headers, outer_u,
            )?) {
                return Err(ConfigRefusal::Invalid);
            }
        }
        let gen = match secondary_only {
            true => self.profile_gen,
            false => self
                .profile_gen
                .checked_add(1)
                .ok_or(ConfigRefusal::Exhausted)?,
        };
        #[cfg(test)]
        if let Some(refusal) = self.inject_failure.lock().take() {
            return Err(refusal);
        }
        let nonce = fresh_nonce(&mut &self.entropy).ok_or(ConfigRefusal::Entropy)?;
        // Dry run on a scratch controller: the very configuration and nonce
        // the commit applies.
        Controller::new(config, nonce).map_err(|_| ConfigRefusal::Invalid)?;
        // Every committed change makes a new evidence generation, and a
        // running secondary a new adapter epoch with it (sections 6.2 and
        // 9.4b A.4): drawn here, so the commit installs it at once. A change
        // of the secondary itself is refused without one; any other change
        // proceeds, and the owner draws again at its next entry.
        let echo_epoch = match config.secondary {
            Some(s) => match Epoch::draw(s.tier, &self.entropy) {
                Some(e) => Some(e),
                None if changed => return Err(ConfigRefusal::Entropy),
                None => None,
            },
            None => None,
        };
        Ok(PreparedProfile {
            settings,
            mandatory,
            gen,
            config,
            nonce,
            secondary_only,
            restart,
            secondary_dropped,
            echo_epoch,
            echo_source: None,
        })
    }

    /// The controller's view of the secondary after a committed change: the
    /// adapter follows the settings, and with them drops a replaced
    /// credential; a dropped secondary is stopped visibly.
    fn update_echo(&mut self, settings: Option<SecondarySettings>, dropped: bool, restart: bool) {
        match settings {
            None => {
                // A disable removes the claim filter, the retained epoch and
                // the fragment sink at once (section 6.2, SU-D/SU-E).
                self.echo = None;
                self.ctx.set_claim(None);
            }
            Some(e) => {
                let a = self.echo.get_or_insert_with(|| EchoAdapter::new(e.clone()));
                if a.settings != e || restart {
                    a.stopped = None;
                }
                a.settings = e;
                if dropped {
                    a.stopped = Some("secondary_unsupported_profile");
                    a.pending = None;
                }
            }
        }
    }

    /// Apply a prepared profile change exactly as validated; infallible. A
    /// plan prepared against a generation that is no longer the current one
    /// is stale -- something committed in between -- and is never applied:
    /// E stops fail-closed and visibly (`stale_profile_plan`) instead.
    pub(super) fn commit_profile(&mut self, mut p: PreparedProfile, now: MonotonicMillis) {
        if self.stopped.is_some() {
            return;
        }
        let epoch = p.echo_epoch.take();
        // The section removes a secondary that had stopped: the controller's
        // configuration has carried none since the stop.
        let removes_stopped = self.echo.is_some()
            && p.settings.secondary.is_none()
            && self.controller.config().secondary.is_none();
        if p.secondary_only {
            if p.gen != self.profile_gen {
                self.fail_closed(now, "stale_profile_plan");
                return;
            }
            // One same-path configuration change (section 9.4b): E restarts,
            // the pending request is retired by the controller, nothing is
            // raised; never a selection or readiness event.
            let now = now.0.max(self.last_now);
            let echo = p.settings.secondary.clone();
            self.update_echo(echo, p.secondary_dropped, p.restart);
            self.settings = p.settings;
            self.commit_event(
                now,
                Event::SecondaryChanged {
                    config: p.config,
                    epoch_nonce: p.nonce,
                },
                removes_stopped,
            );
            self.install_echo_epoch(epoch, p.echo_source, now);
            return;
        }
        if Some(p.gen) != self.profile_gen.checked_add(1) {
            self.fail_closed(now, "stale_profile_plan");
            return;
        }
        let now = now.0.max(self.last_now);
        let echo = p.settings.secondary.clone();
        self.settings = p.settings;
        self.mandatory = p.mandatory;
        self.profile_gen = p.gen;
        self.ctx.profile_changed(self.profile_gen);
        self.reconfigure_codec(now);
        for class in [Class::Initiated, Class::Response, Class::Ordinary] {
            if self.outputs[class.index()]
                .as_ref()
                .is_some_and(|o| !matches!(o.state, OutState::Accepted { .. }))
            {
                self.cancel_output(class, Cause::ProfileChanged, now);
            }
        }
        self.pending_probe = None;
        self.update_echo(echo, p.secondary_dropped, p.restart);
        self.commit_event(
            now,
            Event::ProfileChanged {
                profile: self.profile_gen,
                config: p.config,
                epoch_nonce: p.nonce,
            },
            removes_stopped,
        );
        self.install_echo_epoch(epoch, p.echo_source, now);
    }

    /// The controller's one transition of a committed change. A request that
    /// waited to be sealed goes with the transition that retires it, never
    /// without one.
    fn commit_event(&mut self, now: u64, event: Event, removes_stopped: bool) {
        if self.stopped.is_some() {
            return;
        }
        let now_ms = MonotonicMillis(now);
        let a = match removes_stopped {
            true => self.controller.stopped_secondary_removed(now_ms, event),
            false => self.controller.on_event(now_ms, event),
        };
        if a.error.is_none() {
            self.pending_probe = None;
        }
        self.absorb(now, a);
    }

    /// An owner just attached with a configured secondary: its first epoch is
    /// bound and its discriminator reserved before any traffic is read.
    pub(super) fn echo_attached(&mut self, now: MonotonicMillis) {
        let now = now.0.max(self.last_now);
        self.install_echo_epoch(None, None, now);
    }

    /// After a committed change: the prepared epoch becomes the new evidence
    /// generation's, and the claim filter shows its discriminator at once --
    /// while E is still selected and before any secondary request exists
    /// (sections 6.1, 6.2 and 9.4b A.4).
    fn install_echo_epoch(&mut self, epoch: Option<Epoch>, source: Option<IpAddr>, now: u64) {
        if let Some(a) = self.echo.as_mut().filter(|a| a.stopped.is_none()) {
            if source.is_some() {
                a.source = source;
            }
            if epoch.is_some() {
                a.spare = epoch;
            }
        }
        self.ensure_echo_epoch();
        self.refresh_claim(now);
    }

    /// Bind an adapter epoch to the controller's current evidence generation
    /// (section 6.2: a new epoch with every evidence-generation change): the
    /// prepared one if it waits, else a fresh draw. A failed draw leaves the
    /// generation without an epoch -- nothing is reserved for it, and a
    /// request is refused locally -- and the next owner entry draws again.
    fn ensure_echo_epoch(&mut self) {
        if self.stopped.is_some() {
            return;
        }
        let status = self.controller.status();
        if status.secondary_generation == 0 {
            return;
        }
        let generation = status.binding.evidence;
        let PeerPmtu { echo, entropy, .. } = self;
        let Some(a) = echo.as_mut().filter(|a| a.stopped.is_none()) else {
            return;
        };
        let Some(flow) = a.flow() else {
            return;
        };
        if a.epochs
            .iter()
            .any(|(g, f, _)| *g == generation && *f == flow)
        {
            return;
        }
        let tier = a.settings.tier();
        let epoch = match a.spare.take().filter(|e| e.tier() == tier) {
            Some(e) => e,
            None => match Epoch::draw(tier, entropy) {
                Some(e) => e,
                None => {
                    a.epoch_failures = a.epoch_failures.saturating_add(1);
                    return;
                }
            },
        };
        a.epochs.retain(|(g, _, _)| *g != generation);
        a.epochs.push((generation, flow, epoch));
        while a.epochs.len() > 2 {
            a.epochs.remove(0);
        }
    }

    /// A live device-wide change this owner could not prepare: E stops
    /// visibly (controller and codec disabled, unsent outputs canceled)
    /// rather than continuing on the old profile's facts.
    pub(super) fn fail_closed(&mut self, now: MonotonicMillis, reason: &'static str) {
        let now = now.0.max(self.last_now);
        self.counters.controller_errors += 1;
        self.stop(now, reason);
    }

    /// The terminal stop: codec and controller disabled, unsent outputs
    /// canceled, the retained original released, and the stop latched --
    /// no later event reaches the controller and no profile or activation
    /// applies -- until the operator disables PMTU for the peer and opts in
    /// again, which builds a new owner. The first cause is kept.
    fn stop(&mut self, now: u64, reason: &'static str) {
        self.last_reason = Some(reason);
        self.ctx.disable();
        for class in [Class::Initiated, Class::Response, Class::Ordinary] {
            if self.outputs[class.index()]
                .as_ref()
                .is_some_and(|o| !matches!(o.state, OutState::Accepted { .. }))
            {
                self.cancel_output(class, Cause::ProfileChanged, now);
            }
        }
        self.pending_probe = None;
        self.drop_retained(Cause::Disabled, now);
        self.wants_handshake = false;
        self.event(now, Event::Disable);
        self.stopped.get_or_insert(reason);
    }

    /// Give the codec the sizes of the current settings, profile, family and
    /// route, after the path or profile generation moved (the codec has
    /// already ended the old discovery state). Sizes it cannot hold
    /// disable E visibly rather than leaving it on stale facts.
    fn reconfigure_codec(&mut self, now: u64) {
        let sizes = codec_sizes(
            &self.settings,
            &self.mandatory,
            self.family,
            self.headers(),
            self.host_u(),
        );
        #[cfg(test)]
        let sizes = sizes.and_then(|s| match std::mem::take(&mut self.refuse_codec_sizes) {
            true => Err(ConfigRefusal::Invalid),
            false => Ok(s),
        });
        if !sizes.is_ok_and(|sizes| self.ctx.reconfigure(sizes)) {
            self.counters.controller_errors += 1;
            self.stop(now, "codec_config_refused");
        }
    }

    /// Explicit activation (UAPI `pmtu_activate=true`): one bounded demand.
    pub(super) fn activate(&mut self, now: MonotonicMillis) {
        if self.stopped.is_some() {
            return;
        }
        let now = now.0.max(self.last_now);
        if let Some(n) = self.nonce() {
            self.event(now, Event::Activate { epoch_nonce: n });
        }
        // With no session the demand may request one ordinary, bounded WG
        // handshake cycle; WireGuard's own retry/expiry rules bound it.
        self.wants_handshake = true;
        // Serviced at the next due tick, not the next 250 ms round.
        self.next_due = Some(now);
    }

    // ------------------------------------------------------------ outputs

    fn cancel_output(&mut self, class: Class, reason: Cause, now: u64) {
        let Some(out) = self.outputs[class.index()].take() else {
            return;
        };
        match (class, out.internal) {
            (Class::Initiated, Some(h)) => {
                self.ctx
                    .initiated_completion(h, Completion::Canceled, MonotonicMillis(now));
            }
            (Class::Response, Some(h)) => {
                self.ctx
                    .response_completion(h, Completion::Canceled, MonotonicMillis(now));
            }
            _ => {}
        }
        if matches!(out.kind, Kind::Fragment) {
            // An unsent fragment of a retained original: the cursor is
            // terminated as a partial drop, never replayed.
            self.drop_retained(Cause::PartialDrop, now);
        }
        self.counters.canceled += 1;
        let record = CancelRecord {
            id: out.id,
            class,
            reason,
        };
        self.last_cancel = Some(record);
        if self.cancellations.len() < MAX_CANCELLATIONS {
            self.cancellations.push(record);
        }
        // The bytes go with `out`: a canceled datagram is never sent.
    }

    /// Reserve a class and a never-reused output identity, or refuse.
    fn allocate(&mut self, env: &Env, class: Class) -> Option<u64> {
        if self.outputs[class.index()].is_some() || !self.cancellations.is_empty() {
            return None;
        }
        let drawn = ProcessPmtu::next_id(&env.process.next_output);
        #[cfg(test)]
        self.draws.push((drawn, self.cancellations.len()));
        match drawn {
            Some(id) => Some(id),
            None => {
                self.counters.identity_exhausted += 1;
                self.last_reason = Some("output_identity_exhausted");
                None
            }
        }
    }

    /// Drain the bounded cancellation records: the owner is its own host,
    /// so the records are consumed once every canceled byte is discarded.
    fn drain_cancellations(&mut self) {
        // A record's output left its class, bytes and all, when canceled.
        let live = |id| self.outputs.iter().flatten().any(|o| o.id == id);
        debug_assert!(!self.cancellations.iter().any(|r| live(r.id)));
        self.cancellations.clear();
    }

    /// Whether a receive may admit a mandatory WG response: the response
    /// class free and an identity reserved for it (taken from the process
    /// now if the last one was used; a spent allocator leaves none, and the
    /// response-producing reading is refused before its commit).
    ///
    /// Cancellation priority: no new identity is drawn while a cancellation
    /// record is pending. Every canceled output's bytes and codec completion
    /// were disposed of when it was canceled, and the owner is the records'
    /// host, so pending records -- from a configuration commit or from this
    /// entry -- are consumed here, before the draw. An identity reserved
    /// earlier is kept and needs no draw.
    fn response_admissible(&mut self) -> bool {
        if self.outputs[Class::Response.index()].is_some() {
            return false;
        }
        if self.response_spare.is_none() {
            self.drain_cancellations();
            self.response_spare = ProcessPmtu::next_id(&self.process.next_output);
            #[cfg(test)]
            self.draws
                .push((self.response_spare, self.cancellations.len()));
            if self.response_spare.is_none() {
                self.counters.identity_exhausted += 1;
                self.last_reason = Some("output_identity_exhausted");
            }
        }
        self.response_spare.is_some()
    }

    /// The ordinary transport cap now: what data must still fit.
    fn ordinary_cap(&self) -> u32 {
        let base = self
            .controller
            .status()
            .operational
            .map_or(self.bootstrap_u(), UdpPayloadBytes::get);
        base.min(self.host_u())
    }

    /// Why an unaccepted output may no longer be sent, if it may not: the
    /// facts it was bound to at serialization -- path, profile, the session
    /// whose keys sealed it, for application data the directional
    /// permission, and for every kind the byte cap that kind is sent under
    /// (a PROBE its candidate budget, everything else -- WG answers, keepalives,
    /// control, data -- the ordinary cap) -- rechecked against the current
    /// ones, so retained bytes are never sent above a cap that has since
    /// fallen (a lease expiry, a lower route). A WG handshake or junk
    /// datagram has no session or permission binding: it bootstraps the
    /// session that data needs.
    fn output_invalid(&self, peer: &Peer, class: Class) -> Option<Cause> {
        let out = self.outputs[class.index()].as_ref()?;
        if matches!(out.state, OutState::Accepted { .. }) {
            return None;
        }
        if out.path != self.path_gen {
            return Some(Cause::PathChanged);
        }
        if out.profile != self.profile_gen {
            return Some(Cause::ProfileChanged);
        }
        if let Some(serial) = out.session {
            if !peer.tunnel.pmtu_serial_usable(serial) {
                return Some(Cause::SessionChanged);
            }
        }
        if out.data && !self.data_permitted() {
            return Some(Cause::PermissionRevoked);
        }
        let cap = match out.kind {
            Kind::Probe | Kind::EchoProbe => self.probe_cap(),
            _ => self.ordinary_cap(),
        };
        if out.bytes.len() > cap as usize {
            return Some(Cause::CapReduced);
        }
        if matches!(out.kind, Kind::EchoReadiness | Kind::EchoProbe) && !self.echo_flow_holds(out) {
            return Some(Cause::EchoFlowChanged);
        }
        None
    }

    /// Whether an unsent secondary request may still leave: the adapter is live,
    /// the current facts give it a flow (a known source that clears the
    /// target), and that flow is the one the tracked request was sealed for.
    /// Retained bytes are never sent for a flow the facts no longer allow.
    fn echo_flow_holds(&self, out: &Output) -> bool {
        let Some(a) = self.echo.as_ref().filter(|a| a.stopped.is_none()) else {
            return false;
        };
        let current = a.flow();
        let sealed = a
            .pending
            .as_ref()
            .filter(|t| !t.retired && out.internal == Some(t.pending.probe().handle))
            .map(|t| t.pending.flow());
        current.is_some() && current == sealed
    }

    /// Release an output whose bindings no longer hold. Every cause but a
    /// changed echo flow is one the controller already knows (a path,
    /// profile or session change, a lease); an echo flow is the owner's own
    /// facts, so the controller is told once, as a local refusal -- local
    /// pressure, never a loss -- after the codec slot and the bytes went.
    fn invalidate(&mut self, class: Class, cause: Cause, now: u64) {
        let (internal, binding) = self.outputs[class.index()]
            .as_ref()
            .map_or((None, None), |o| (o.internal, o.binding));
        self.cancel_output(class, cause, now);
        if cause == Cause::EchoFlowChanged {
            if let (Class::Initiated, Some(handle), Some(binding)) = (class, internal, binding) {
                // Its tracked request never left: a reply to it is late.
                if let Some(t) = self
                    .echo
                    .as_mut()
                    .and_then(|e| e.pending.as_mut())
                    .filter(|t| t.pending.probe().handle == handle)
                {
                    t.retired = true;
                }
                self.event(
                    now,
                    Event::LocalFailure {
                        binding,
                        handle,
                        failure: LocalFailure::Refused,
                    },
                );
            }
        }
    }

    /// The finite candidate budget a PROBE is sent under (see [`Self::limits`]).
    fn probe_cap(&self) -> u32 {
        self.controller
            .status()
            .hard_max
            .get()
            .min(self.host_u().max(1))
            .max(1)
    }

    /// Expire outputs whose local deadline passed (`now >= deadline`) or
    /// whose bindings no longer hold, and release initiated metadata whose
    /// network deadline passed or whose codec request ended.
    fn expire_outputs(&mut self, peer: &Peer, now: u64) {
        for class in [Class::Initiated, Class::Response, Class::Ordinary] {
            let Some(out) = self.outputs[class.index()].as_ref() else {
                continue;
            };
            match out.state {
                OutState::Accepted { network_deadline } => {
                    let live = self.ctx.initiated_handle() == out.internal;
                    if now >= network_deadline || !live {
                        self.outputs[class.index()] = None;
                    }
                }
                _ if now >= out.deadline => {
                    self.counters.expired += 1;
                    self.cancel_output(class, Cause::LocalExpiry, now);
                }
                _ => {
                    if let Some(cause) = self.output_invalid(peer, class) {
                        self.invalidate(class, cause, now);
                    }
                }
            }
        }
    }

    /// One send attempt of a ready output, under peer ownership, with every
    /// invalidation and deadline processed first.
    fn transmit(&mut self, peer: &mut Peer, env: &Env, class: Class, now: u64) -> Followup {
        let follow = Followup::default();
        let Some(out) = self.outputs[class.index()].as_ref() else {
            return follow;
        };
        if out.state != OutState::Ready {
            return follow;
        }
        if let Some(cause) = self.output_invalid(peer, class) {
            self.invalidate(class, cause, now);
            return follow;
        }
        if now >= out.deadline {
            self.counters.expired += 1;
            self.cancel_output(class, Cause::LocalExpiry, now);
            return follow;
        }
        let eligible = match (class, out.internal) {
            (Class::Initiated, Some(h)) => self.ctx.may_send_initiated(h, MonotonicMillis(now)),
            (Class::Response, Some(h)) => self.ctx.may_send_response(h, MonotonicMillis(now)),
            _ => true,
        };
        if !eligible {
            self.cancel_output(class, Cause::SessionChanged, now);
            return follow;
        }
        let Some(pin) = self.pin else {
            self.cancel_output(class, Cause::PathChanged, now);
            return follow;
        };
        let shared = env.shared(pin.to).map(|s| &s.sock);
        let outcome =
            udp_diagnostics::pmtu_send_step(env.diag, peer, pin.socket, shared, pin.to, &out.bytes);
        let accepted_at = (env.clock)().0.max(now);
        // D-H6: a send that failed while the hints socket's error queue held
        // an asynchronous error was preempted by it (lab Q-L4: the kernel
        // reports the queued error to the send and transmits nothing). The
        // queue is drained, the output released once as a terminal local
        // refusal -- never a loss, never resent -- and the drained entries
        // classified. A definite WouldBlock keeps its same-bytes retry.
        let drained = match outcome {
            SendOutcome::Failed {
                kind,
                errno: Some(_),
            } if kind != io::ErrorKind::WouldBlock => self.drain_on_failure(peer, pin),
            _ => None,
        };
        let follow = match &drained {
            Some((records, _)) if records.iter().any(errqueue::is_remote) => {
                self.counters.send_preempted += 1;
                self.last_reason = Some("send_preempted_by_async_error");
                let (internal, binding) = self.outputs[class.index()]
                    .as_ref()
                    .map_or((None, None), |o| (o.internal, o.binding));
                self.terminal(class, internal, binding, LocalFailure::Refused, now);
                Followup::default()
            }
            _ => self.complete(class, pin.socket, outcome, accepted_at, now),
        };
        if let Some((records, sem)) = drained {
            self.ingest_records(peer, &records, sem, now);
        }
        follow
    }

    /// The entries queued on the pinned hints socket after a failed send,
    /// with the socket's identity; `None` when the pin is not a connected
    /// socket carrying the error option (nothing can be queued there).
    fn drain_on_failure(
        &mut self,
        peer: &Peer,
        pin: Pin,
    ) -> Option<(Vec<errqueue::ErrRecord>, u64)> {
        let PmtuSocket::Connected { sem, .. } = pin.socket else {
            return None;
        };
        if self.connected_hint_socket(peer) != Some((sem, true)) {
            return None;
        }
        let endpoint = peer.endpoint();
        let conn = endpoint.conn.as_ref()?;
        let records = errqueue::read_errqueue(conn, pin.to.is_ipv6(), errqueue::DRAIN_LIMIT);
        Some((records, sem))
    }

    /// The owner's interpretation of one actual attempt's result; the only
    /// place a send outcome changes controller, codec or slot state.
    fn complete(
        &mut self,
        class: Class,
        socket: PmtuSocket,
        outcome: SendOutcome,
        accepted_at: u64,
        now: u64,
    ) -> Followup {
        let mut follow = Followup::default();
        let Some(out) = self.outputs[class.index()].as_ref() else {
            return follow;
        };
        let len = out.bytes.len();
        let (internal, binding, kind) = (out.internal, out.binding, out.kind);
        match outcome {
            SendOutcome::Accepted(n) if n == len => {
                self.counters.sent += 1;
                // Correlation bytes come only from a full local Sent, before
                // the ciphertext is released.
                self.record_hint(class, socket, accepted_at);
                match (class, internal, binding) {
                    (Class::Initiated, Some(h), Some(b)) => {
                        let bytes = len as u32;
                        let at = MonotonicMillis(accepted_at);
                        self.event(
                            accepted_at,
                            Event::Sent {
                                binding: b,
                                handle: h,
                                bytes,
                                accepted_at: at,
                            },
                        );
                        self.ctx.initiated_completion(
                            h,
                            Completion::Sent {
                                bytes,
                                accepted_at: at,
                            },
                            at,
                        );
                        if let Some(t) = self
                            .echo
                            .as_mut()
                            .and_then(|e| e.pending.as_mut())
                            .filter(|t| t.pending.probe().handle == h)
                        {
                            t.accepted_at.get_or_insert(accepted_at);
                        }
                        let t = self.capture_t();
                        if let Some(o) = self.outputs[class.index()].as_mut() {
                            o.state = OutState::Accepted {
                                network_deadline: accepted_at.saturating_add(t),
                            };
                            // Accepted ciphertext is never resent: release it.
                            o.bytes = Vec::new();
                        }
                    }
                    (Class::Response, Some(h), _) => {
                        self.ctx.response_completion(
                            h,
                            Completion::Sent {
                                bytes: len as u32,
                                accepted_at: MonotonicMillis(accepted_at),
                            },
                            MonotonicMillis(accepted_at),
                        );
                        self.outputs[class.index()] = None;
                    }
                    _ => {
                        self.outputs[class.index()] = None;
                        if kind == Kind::Fragment {
                            self.next_due = Some(now);
                        }
                    }
                }
            }
            SendOutcome::Accepted(_) => {
                // A short positive send is a terminal unknown outcome.
                self.counters.unknown += 1;
                self.terminal(class, internal, binding, LocalFailure::OutcomeUnknown, now);
            }
            SendOutcome::Failed {
                kind: io::ErrorKind::WouldBlock,
                ..
            } => {
                self.counters.would_block += 1;
                if let (Class::Initiated, Some(h), Some(b)) = (class, internal, binding) {
                    self.event(
                        now,
                        Event::LocalFailure {
                            binding: b,
                            handle: h,
                            failure: LocalFailure::WouldBlock,
                        },
                    );
                    self.ctx
                        .initiated_completion(h, Completion::WouldBlock, MonotonicMillis(now));
                } else if let (Class::Response, Some(h)) = (class, internal) {
                    self.ctx
                        .response_completion(h, Completion::WouldBlock, MonotonicMillis(now));
                }
                if let Some(o) = self.outputs[class.index()].as_mut() {
                    o.state = OutState::Blocked;
                }
                follow.arm_writable = Some(socket);
            }
            SendOutcome::Failed { errno, .. } => {
                // A bare EMSGSIZE is not a numeric MTU; ENOBUFS is queue
                // pressure, not loss. Both are local, terminal refusals.
                match errno {
                    Some(libc::EMSGSIZE) => self.counters.emsgsize += 1,
                    Some(libc::ENOBUFS) => self.counters.queue_pressure += 1,
                    _ => self.counters.refused += 1,
                }
                self.terminal(class, internal, binding, LocalFailure::Refused, now);
            }
            SendOutcome::Retired => {
                self.cancel_output(class, Cause::PathChanged, now);
            }
        }
        follow
    }

    fn terminal(
        &mut self,
        class: Class,
        internal: Option<SendHandle>,
        binding: Option<Binding>,
        failure: LocalFailure,
        now: u64,
    ) {
        let completion = match failure {
            LocalFailure::OutcomeUnknown => Completion::OutcomeUnknown,
            _ => Completion::Refused,
        };
        match (class, internal, binding) {
            (Class::Initiated, Some(h), Some(b)) => {
                self.event(
                    now,
                    Event::LocalFailure {
                        binding: b,
                        handle: h,
                        failure,
                    },
                );
                self.ctx
                    .initiated_completion(h, completion, MonotonicMillis(now));
            }
            (Class::Response, Some(h), _) => {
                self.ctx
                    .response_completion(h, completion, MonotonicMillis(now));
            }
            _ => {}
        }
        let was_fragment = self.outputs[class.index()]
            .as_ref()
            .is_some_and(|o| o.kind == Kind::Fragment);
        self.outputs[class.index()] = None;
        if was_fragment {
            self.drop_retained(Cause::PartialDrop, now);
        }
    }

    /// Store owned ciphertext in a reserved class and send it once.
    /// `produced` is, for a timer output or a WG answer, the kind the
    /// producing site recorded when it framed these bytes
    /// (`Tunn::last_output_kind`, read right after the producer returned):
    /// only a transport keepalive or data frame among them carries a
    /// correlation window. Every other kind is known by its producer here.
    #[allow(clippy::too_many_arguments)]
    fn emit(
        &mut self,
        peer: &mut Peer,
        env: &Env,
        id: u64,
        class: Class,
        kind: Kind,
        internal: Option<SendHandle>,
        binding: Option<Binding>,
        bytes: Vec<u8>,
        deadline: Option<u64>,
        now: u64,
        produced: Option<PacketKind>,
    ) -> Followup {
        // An initiated output keeps its request's local deadline; every
        // other output gets one captured T from now.
        let deadline = deadline.unwrap_or_else(|| now.saturating_add(self.capture_t()));
        #[cfg(test)]
        self.emitted.push((kind, bytes.len()));
        if kind == Kind::Fragment {
            self.fragment_dispatched = true;
        }
        let data = matches!(kind, Kind::Data | Kind::Fragment | Kind::Drain);
        // Transport frames are bound to the session that sealed them; a timer
        // output produced without a session (initiation, junk) is not.
        let session = match kind {
            Kind::Data | Kind::Fragment | Kind::Drain | Kind::Timer => {
                peer.tunnel.pmtu_current_session()
            }
            _ => None,
        };
        // W is the profile's S4 prefix at framing time; an output framed
        // under an older profile is canceled before it is ever sent, so this
        // is also the W of the datagram the kernel sees. A timer output or a
        // WG answer has one only when its producer framed it as transport (a
        // keepalive, padded or not); a handshake, cookie reply, junk or
        // imitation datagram has none. Neither its length nor its first byte
        // decides that.
        let prefix = if carries_window(kind, produced) {
            u16::try_from(Self::s4_overhead(peer).saturating_sub(32)).ok()
        } else {
            None
        };
        self.outputs[class.index()] = Some(Output {
            id,
            kind,
            internal,
            binding,
            path: self.path_gen,
            profile: self.profile_gen,
            session,
            data,
            prefix,
            #[cfg(test)]
            produced,
            bytes,
            state: OutState::Ready,
            deadline,
        });
        self.transmit(peer, env, class, now)
    }
}

// ---------------------------------------------------------------- OS hints

/// The value the controller never sees as a socket identity of a report: a
/// flow with no current connected socket compares unequal to a retired
/// socket's reports, which carry 0 (semantic identities start at 1).
const NO_CONNECTED_SOCKET: u64 = u64::MAX;

impl PeerPmtu {
    /// Whether OS hints are requested for this owner (`pmtu_os_hints=on`).
    #[cfg(test)]
    pub(super) fn os_hints(&self) -> bool {
        self.os_hints
    }

    /// `pmtu_os_hints`: turning hints on affects only the next qualified
    /// connected socket's creation (no socket is replaced, no path change);
    /// turning them off is immediate for effects -- entries are still
    /// drained and counted `hints_disabled` -- and clears the diagnostic
    /// observation. Bounds keep their own release rules (contract §11.4).
    pub(super) fn set_os_hints(&mut self, on: bool) {
        if self.os_hints && !on {
            self.controller.clear_hint_observation();
        }
        self.os_hints = on;
    }

    /// The current qualified connected socket's identity and whether it
    /// carries the error option, read back once per socket.
    fn connected_hint_socket(&mut self, peer: &Peer) -> Option<(u64, bool)> {
        let sem = peer.assigned_connected_semantic()?;
        if !peer.connected_qualified() {
            return Some((sem, false));
        }
        if let Some(known) = self.hint_socket.filter(|&(s, _)| s == sem) {
            return Some(known);
        }
        let endpoint = peer.endpoint();
        let conn = endpoint.conn.as_ref()?;
        let ipv6 = endpoint.addr.is_some_and(|a| a.is_ipv6());
        let has = pmtu_socket::recverr_enabled(conn, ipv6).unwrap_or(false);
        self.hint_socket = Some((sem, has));
        Some((sem, has))
    }

    /// The status word of `pmtu_os_hints`.
    fn os_hints_state(&mut self, peer: &Peer) -> &'static str {
        if !self.os_hints {
            return "off";
        }
        match self.connected_hint_socket(peer) {
            None => "unavailable_no_connected_socket",
            Some((_, false)) => "pending",
            Some((_, true)) => "on",
        }
    }

    /// The peer-side facts of the classifier's flow: the current connected
    /// socket (or none), the endpoint, the owner's state and hint setting.
    /// The controller supplies path, family, headers, operational and floor.
    fn hint_flow(&self) -> HintFlow {
        let (socket, endpoint) = match self.pin {
            Some(Pin {
                socket: PmtuSocket::Connected { sem, .. },
                to,
                ..
            }) => (sem, Some(to)),
            Some(pin) => (NO_CONNECTED_SOCKET, Some(pin.to)),
            None => (NO_CONNECTED_SOCKET, None),
        };
        HintFlow {
            active: self.stopped.is_none(),
            hints_enabled: self.os_hints,
            // Only a connected socket ever carries the option (H-LIFE).
            shared_socket: false,
            family: self.family,
            ip_headers: self.headers(),
            path: self.path_gen,
            socket,
            endpoint,
            operational: None,
            floor: UdpPayloadBytes::new(family_base(self.family, self.headers()).unwrap_or(548))
                .expect("a family floor is a valid U"),
            window_ms: T_START_MS,
        }
    }

    /// Record a fully Sent transport-data datagram on the hints socket in
    /// the correlation ring, through the 7.0 controller entry: its actual
    /// bytes, send-time W, U, handle and class, binding, socket, endpoint
    /// and acceptance time. A timer output or WG answer qualifies only when
    /// its producer framed it as transport (`emit`). Nothing else is ever
    /// recorded.
    fn record_hint(&mut self, class: Class, socket: PmtuSocket, accepted_at: u64) {
        let recorded = self.try_record_hint(class, socket, accepted_at);
        #[cfg(test)]
        if let Some(out) = self.outputs[class.index()].as_ref() {
            self.hint_records.push((out.kind, recorded));
            self.hint_offers.push((
                out.kind,
                out.produced,
                out.prefix.is_some(),
                out.bytes.len(),
            ));
        }
        let _ = recorded;
    }

    fn try_record_hint(&mut self, class: Class, socket: PmtuSocket, accepted_at: u64) -> bool {
        let PmtuSocket::Connected { sem, .. } = socket else {
            return false;
        };
        if !self.os_hints || self.stopped.is_some() || self.hint_socket != Some((sem, true)) {
            return false;
        }
        let Some(to) = self.pin.map(|p| p.to) else {
            return false;
        };
        let flow = HintFlow {
            socket: sem,
            endpoint: Some(to),
            ..self.hint_flow()
        };
        let current = self.controller.status().binding;
        let Some(out) = self.outputs[class.index()].as_ref() else {
            return false;
        };
        let Some(prefix_len) = out.prefix else {
            return false;
        };
        let (handle, class) = match class {
            Class::Initiated => match out.internal {
                Some(h) => (h, SentClass::Initiated),
                None => return false,
            },
            Class::Response => (SendHandle(out.id), SentClass::Response),
            Class::Ordinary => (SendHandle(out.id), SentClass::Ordinary),
        };
        let sent = SentDatagram {
            handle,
            class,
            transport_data: true,
            accepted_bytes: out.bytes.len() as u32,
            payload: &out.bytes,
            prefix_len,
            binding: out.binding.unwrap_or(current),
            socket: sem,
            endpoint: to,
            sent_at: MonotonicMillis(accepted_at),
        };
        self.controller.record_hint_sent(sent, flow)
    }

    /// Adapt and classify drained entries, received at `now` on the socket
    /// whose identity is `socket` (0: a retired socket), through the 7.0
    /// controller entry; the controller's actions go through the ordinary
    /// owner absorption. Grades, duplicates and report counters are the
    /// classifier's; this counts only what never became a report.
    fn ingest_records(
        &mut self,
        _peer: &Peer,
        records: &[errqueue::ErrRecord],
        socket: u64,
        now: u64,
    ) {
        for rec in records {
            self.counters.hint_drained += 1;
            let report = match errqueue::adapt(rec, socket, MonotonicMillis(now)) {
                Ok(report) => report,
                Err(_) => {
                    self.counters.hint_malformed += 1;
                    continue;
                }
            };
            let flow = self.hint_flow();
            let (outcome, actions) =
                self.controller
                    .ingest_hint(MonotonicMillis(now), flow, report);
            if outcome.is_none() {
                self.counters.hint_entry_faults += 1;
            }
            #[cfg(test)]
            self.hint_outcomes.push(outcome);
            // A stopped owner's controller stays disabled: its reports are
            // classified (`inactive`) and nothing else happens.
            if self.stopped.is_none() {
                self.absorb(now, actions);
            }
        }
    }
}

// ---------------------------------------------------------------- owner work

impl Followup {
    fn merge(&mut self, other: Followup) {
        self.arm_writable = self.arm_writable.or(other.arm_writable);
        self.unwait = self.unwait.or(other.unwait);
        self.shutdown_endpoint |= other.shutdown_endpoint;
    }
}

impl PeerPmtu {
    /// Deadlines, session and controller time at `now`, before anything
    /// uses a cap or evidence. Never moves time backwards.
    /// Refresh Noise's cached clock -- key age, session retirement, cookie
    /// and handshake expiry -- through the finite-budget timer path with no
    /// output storage: a demand it selects is given back on that capacity
    /// refusal, so nothing is produced that nobody owns and no handshake
    /// demand is consumed. Every owner entry does this before it
    /// authenticates, dispatches E, serializes or retries anything.
    fn refresh_noise(&mut self, tunnel: &mut crate::noise::Tunn) {
        let budget = self.limits(false).ordinary_budget();
        if let TunnResult::Err(WireGuardError::ConnectionExpired) =
            tunnel.update_timers_with_budget(&mut [], budget)
        {
            self.connection_expired = true;
        }
    }

    /// Deadlines, Noise key age, session and controller time at `now`,
    /// before anything uses a cap, evidence or an owned output. Never moves
    /// time backwards.
    fn advance(&mut self, peer: &mut Peer, now: u64) -> u64 {
        let now = now.max(self.last_now);
        self.last_now = now;
        self.refresh_noise(&mut peer.tunnel);
        self.sync_session(peer, now);
        self.event(now, Event::Tick);
        self.expire_outputs(peer, now);
        self.expire_retained(peer, now);
        now
    }

    fn enter(&mut self, peer: &mut Peer, env: &Env, now: u64) -> u64 {
        let now = now.max(self.last_now);
        self.fragment_dispatched = false;
        self.refresh_path(peer, env, now);
        // Whether the pinned connected socket carries the error option: read
        // back once per socket, before anything is sent on it.
        let _ = self.connected_hint_socket(peer);
        // The echo source from the current facts first: expiry rechecks
        // every unsent secondary request against it, so retained bytes never
        // outlive the flow they were sealed for.
        if let Some(a) = self.echo.as_mut() {
            a.source = echo_source(&self.settings, env.tun, a.settings.target);
        }
        let now = self.advance(peer, now);
        self.ensure_echo_epoch();
        now
    }

    /// The common end of an owner entry: a connection expiry the Noise
    /// refresh saw becomes a follow-up, and drained cancellation records.
    fn finish(&mut self, mut f: Followup) -> Followup {
        f.shutdown_endpoint |= std::mem::take(&mut self.connection_expired);
        self.drain_cancellations();
        let now = self.last_now;
        self.ensure_echo_epoch();
        self.refresh_claim(now);
        // A writable wait lasts exactly as long as blocked work on its socket:
        // once nothing is blocked there -- sent, expired, canceled,
        // invalidated, or the owner re-pinned -- the wait is given up.
        if let Some(socket) = self.waiting {
            if !self.blocked_on(socket.sem()) {
                self.waiting = None;
                f.unwait = Some(socket);
            }
        }
        if let Some(socket) = f.arm_writable {
            self.waiting = Some(socket);
        }
        f
    }

    /// Whether an output of this owner is blocked on the socket `sem` it is
    /// pinned to: what a writable wait on that socket is for.
    pub(super) fn blocked_on(&self, sem: u64) -> bool {
        self.pinned().map(PmtuSocket::sem) == Some(sem)
            && self
                .outputs
                .iter()
                .flatten()
                .any(|o| o.state == OutState::Blocked)
    }

    fn pin_now(&self, peer: &Peer, env: &Env) -> Option<Pin> {
        self.desired_pin(peer, env).map(|mut p| {
            p.route = route_of(&p, peer, env);
            p
        })
    }

    fn ordinary_free(&self) -> bool {
        self.outputs[Class::Ordinary.index()].is_none() && self.cancellations.is_empty()
    }

    /// Drive Noise's timers under a finite budget before any E work. With
    /// the ordinary class busy the timers still run -- key age, expiry and
    /// session retirement are refreshed -- but with no storage, so no output
    /// can be produced that nobody owns (a refused demand is given back).
    fn drive_noise(&mut self, peer: &mut Peer, env: &Env, now: u64) -> Followup {
        let mut follow = Followup::default();
        let limits = self.limits(false);
        let id = if self.ordinary_free() {
            self.allocate(env, Class::Ordinary)
        } else {
            None
        };
        let Some(id) = id else {
            let _ = peer
                .tunnel
                .update_timers_with_budget(&mut [], limits.ordinary_budget());
            return follow;
        };
        let mut out = vec![0u8; MAX_U as usize];
        let bytes = match peer
            .tunnel
            .update_timers_with_budget(&mut out, limits.ordinary_budget())
        {
            TunnResult::WriteToNetwork(packet) => packet.to_vec(),
            TunnResult::Err(WireGuardError::ConnectionExpired) => {
                follow.shutdown_endpoint = true;
                return follow;
            }
            _ => return follow,
        };
        // How the timer site framed these bytes, read before anything else
        // can produce output.
        let produced = Some(peer.tunnel.last_output_kind());
        follow.merge(self.emit(
            peer,
            env,
            id,
            Class::Ordinary,
            Kind::Timer,
            None,
            None,
            bytes,
            None,
            now,
            produced,
        ));
        follow
    }

    /// Everything that may be sent now, in priority order: the initiated
    /// request, a queued response, retained inner work, legacy-queue drain.
    fn pump(&mut self, peer: &mut Peer, env: &Env, now: u64) -> Followup {
        let mut f = Followup::default();
        f.merge(self.encode_pending(peer, env, now));
        f.merge(self.poll_response(peer, env, now));
        f.merge(self.pump_retained(peer, env, now));
        f.merge(self.drain_legacy(peer, env, now));
        f
    }

    fn encode_pending(&mut self, peer: &mut Peer, env: &Env, now: u64) -> Followup {
        let Some((request, emitted)) = self.pending_probe else {
            return Followup::default();
        };
        if self.outputs[Class::Initiated.index()].is_some() {
            return Followup::default();
        }
        // Process-wide arbitration before any admission check: the owner
        // waits its turn among every Device's initiators.
        self.queued = true;
        if !env
            .process
            .init_turn(self.id, self.confirmation_due_at(now), now)
        {
            return Followup::default();
        }
        let Some(id) = self.allocate(env, Class::Initiated) else {
            return Followup::default();
        };
        let limits = self.limits(false);
        let mut dst = vec![0u8; request.target.get() as usize];
        let srtt_ms = self.controller.status().srtt_ms;
        let input = EncodeInput {
            request: &request,
            emitted_at: MonotonicMillis(emitted),
            srtt_ms,
            limits,
            now: MonotonicMillis(now),
        };
        let encoded = match request.kind {
            RequestKind::SecondaryReadiness | RequestKind::SecondaryProbe => {
                self.encode_echo(peer, env, input, &mut dst)
            }
            _ => {
                let mut admission = env.process.accounting.admission();
                peer.tunnel
                    .pmtu_encode(&mut self.ctx, &mut admission, input, &mut dst)
                    .map(|e| (e.bytes.len(), e.serialized(), e.handle, e.binding, e.kind))
            }
        };
        match encoded {
            Ok((len, serialized, handle, binding, kind)) => {
                dst.truncate(len);
                self.pending_probe = None;
                self.queued = false;
                env.process.init_leave(self.id);
                self.event(now, serialized);
                env.process.rr_cursor.store(self.id, Ordering::Relaxed);
                let kind = match kind {
                    RequestKind::Capability => Kind::CapReq,
                    RequestKind::Probe => Kind::Probe,
                    RequestKind::SecondaryReadiness => Kind::EchoReadiness,
                    _ => Kind::EchoProbe,
                };
                self.emit(
                    peer,
                    env,
                    id,
                    Class::Initiated,
                    kind,
                    Some(handle),
                    Some(binding),
                    dst,
                    Some(request.local_deadline.0),
                    now,
                    None,
                )
            }
            Err(Refusal::Deferred { retry_at }) => {
                // Global or per-peer pacing: wait, spend nothing, never spin.
                self.counters.deferred += 1;
                self.next_due = Some(retry_at.0);
                env.process.init_deferred(self.id, Some(retry_at.0));
                Followup::default()
            }
            Err(Refusal::InitiationBusy) => Followup::default(),
            Err(_) => {
                env.process.init_deferred(self.id, None);
                // A local refusal before serialization: no nonce or token was
                // spent. The controller records it as local pressure.
                self.counters.encode_refused += 1;
                self.pending_probe = None;
                self.event(
                    now,
                    Event::LocalFailure {
                        binding: request.binding,
                        handle: request.handle,
                        failure: LocalFailure::Refused,
                    },
                );
                Followup::default()
            }
        }
    }

    /// Serialize a secondary request (contract sections 4, 7.2 and 8.3): the
    /// epoch of the request's evidence generation (drawn when that generation
    /// began: for an echo a nonzero identifier and a fresh `K_fill`, for a
    /// responder a client port and epoch), a fresh nonzero nonce per attempt
    /// drawn only after every codec refusal, and the exact inner packet
    /// sealed by `pmtu_seal_inner`. The adapter keeps what a reply must
    /// repeat. A stopped adapter, an unknown source or an entropy failure is
    /// a local refusal before anything is spent.
    fn encode_echo(
        &mut self,
        peer: &mut Peer,
        env: &Env,
        input: EncodeInput<'_>,
        dst: &mut [u8],
    ) -> Result<(usize, Event, SendHandle, Binding, RequestKind), Refusal> {
        let request = *input.request;
        let emitted = input.emitted_at.0;
        let generation = self.controller.status().secondary_generation;
        let Some(settings) = self
            .echo
            .as_ref()
            .filter(|a| a.stopped.is_none())
            .map(|a| a.settings.clone())
        else {
            return Err(Refusal::Disabled);
        };
        let source =
            echo_source(&self.settings, env.tun, settings.target).ok_or(Refusal::Disabled)?;
        let flow = Flow::new(&settings, source).ok_or(Refusal::Disabled)?;
        let target = TargetId {
            id: target_token(&settings),
            generation,
        };
        let PeerPmtu {
            echo, entropy, ctx, ..
        } = self;
        let adapter = echo.as_mut().expect("checked above");
        let evidence = request.binding.evidence;
        // The epoch was drawn when this evidence generation began (section
        // 6.2); without one (a failed draw, retried at the next entry) the
        // request is refused locally, before anything is spent.
        let epoch = &adapter
            .epochs
            .iter()
            .find(|(g, f, _)| *g == evidence && *f == flow)
            .ok_or(Refusal::EntropyFailure)?
            .2;
        let mut built = None;
        let mut build = |inner: &mut [u8]| {
            if inner.len() < flow.min_inner() {
                return Err(Refusal::SizeMismatch);
            }
            let nonce = draw_nonce(&mut *entropy).map_err(|_| Refusal::EntropyFailure)?;
            let sequence = request.id.sequence;
            built = Some(match (epoch, flow, &settings.responder) {
                (Epoch::Echo(e), Flow::Echo(f), None) => Request::Echo(EchoPending {
                    request: echo::write_request(e, f, sequence, nonce, inner)
                        .map_err(|_| Refusal::SizeMismatch)?,
                    probe: request,
                    target,
                }),
                (Epoch::Responder(e), Flow::Responder(f), Some(r)) => {
                    let u = request.target.get();
                    Request::Responder(ResponderPending {
                        request: responder::write_request(
                            &r.credential,
                            e,
                            f,
                            sequence,
                            nonce,
                            u,
                            inner,
                        )
                        .map_err(|_| Refusal::SizeMismatch)?,
                        probe: request,
                        target,
                    })
                }
                _ => return Err(Refusal::Disabled),
            });
            Ok(())
        };
        let encoded = {
            let mut admission = env.process.accounting.admission();
            peer.tunnel
                .pmtu_seal_inner(ctx, &mut admission, input, &mut build, dst)
                .map(|e| (e.bytes.len(), e.serialized(), e.handle, e.binding, e.kind))?
        };
        let pending = built.expect("built before the seal");
        adapter.counters.requests = adapter.counters.requests.saturating_add(1);
        adapter.pending = Some(EchoTrack {
            pending,
            emitted,
            accepted_at: None,
            retired: false,
            consumed: false,
        });
        Ok(encoded)
    }

    /// One claimed packet (contract sections 5.4, 6 and 7.3): the AllowedIPs
    /// step first -- an unowned source is dropped, counted, and stops the
    /// adapter -- then the fragment rules, then the structural match against
    /// the one tracked request and its epoch. A verified reply goes to the
    /// controller, which applies the phase-2 eligibility rules. Every claimed
    /// packet is consumed; none reaches the TUN.
    fn echo_received(
        &mut self,
        rx: SecondaryRx,
        x: &[u8],
        owns: &dyn Fn(IpAddr) -> bool,
        now: u64,
    ) {
        let generation = self.controller.status().binding.evidence;
        let Some(a) = self.echo.as_mut() else {
            return;
        };
        a.counters.claimed = a.counters.claimed.saturating_add(1);
        a.reverse_envelope_u = Some(rx.facts.original_u);
        let (source, label) = reply_fields(x);
        if !source.is_some_and(owns) {
            a.counters.unowned = a.counters.unowned.saturating_add(1);
            self.echo_not_routed(now);
            return;
        }
        match rx.claim {
            Claim::FirstFragment {
                source,
                destination,
                protocol,
                id,
            } => {
                a.counters.count(Unmatched::Fragment);
                // Section 6.4: the pending request's network deadline, or
                // arrival + T_start when no request is pending. The tracked
                // record of a retired, answered or expired request is kept
                // only to classify late replies: it is no pending request.
                let arrival = rx.facts.arrived_at.0;
                let deadline = a
                    .pending
                    .as_ref()
                    .filter(|t| !t.retired && !t.consumed)
                    .and_then(|t| {
                        t.accepted_at
                            .map(|at| at + (t.pending.probe().local_deadline.0 - t.emitted))
                    })
                    .filter(|&d| arrival < d);
                a.sink = Some(FragmentSink {
                    source,
                    destination,
                    protocol,
                    id,
                    expires: deadline.unwrap_or(arrival + T_START_MS),
                });
                return;
            }
            Claim::Fragment => {
                a.counters.count(Unmatched::Fragment);
                return;
            }
            Claim::Reply => {}
        }
        if rx.facts.path_adopted {
            // The adoption retired the request before this dispatch.
            a.counters.count(Unmatched::StalePath);
            return;
        }
        let Some(track) = a
            .pending
            .as_mut()
            .filter(|t| label == Some(t.pending.label()))
        else {
            // No request carries this identifier. The current epoch's: a
            // reply with nothing pending (section 6.3). A retained previous
            // epoch's: claim-only, never evidence (section 6.2).
            let current = a
                .epochs
                .iter()
                .any(|(g, _, e)| *g == generation && Some(e.label()) == label);
            let previous = a.epochs.iter().any(|(_, _, e)| Some(e.label()) == label);
            a.counters.count(match (current, previous) {
                (true, _) => Unmatched::Late,
                (false, true) => Unmatched::PreviousEpoch,
                (false, false) if a.pending.is_none() => Unmatched::Late,
                (false, false) => Unmatched::Identifier,
            });
            return;
        };
        let Some((_, _, epoch)) = a.epochs.iter().find(|(g, f, e)| {
            *g == track.pending.probe().binding.evidence
                && *f == track.pending.flow()
                && e.label() == track.pending.label()
        }) else {
            a.counters.count(Unmatched::Late);
            return;
        };
        let receive = EchoReceive {
            decrypt_session: rx.facts.decrypt_session,
            exact: rx.facts.exact,
            arrived_at: rx.facts.arrived_at,
        };
        if track.consumed {
            // Evidence was produced: an identical reply is a duplicate.
            a.counters
                .count(match track.pending.verify(epoch, &a.settings, x, receive) {
                    Ok(_) => Unmatched::Duplicate,
                    Err(why) => why,
                });
            return;
        }
        // A reply to no live request: the tracked one was retired, its
        // network deadline passed (`now >= deadline`, deadlines first), or
        // it answers an earlier attempt (section 6.3).
        let deadline = track
            .accepted_at
            .map(|at| at + (track.pending.probe().local_deadline.0 - track.emitted));
        if track.retired
            || deadline.is_some_and(|d| rx.facts.arrived_at.0 >= d)
            || track.pending.other_attempt(x)
        {
            a.counters.count(Unmatched::Late);
            return;
        }
        let reply = match track.pending.verify(epoch, &a.settings, x, receive) {
            Err(why) => {
                a.counters.count(why);
                return;
            }
            Ok(v) => v,
        };
        track.consumed = true;
        a.counters.verified = a.counters.verified.saturating_add(1);
        let handle = track.pending.probe().handle;
        self.event(now, reply);
        // The reply ends the request's codec lifecycle as a matched ACK does,
        // so its accepted output no longer holds the initiated slot until the
        // old network deadline: the next request goes out at its own slot.
        if self.ctx.secondary_receipt(handle, rx.facts.arrived_at) {
            self.release_answered(handle);
        }
    }

    /// Drop the accepted initiated output of `handle` once its codec request
    /// has ended; an output of any other handle, or one not yet accepted, is
    /// kept (a pre-Sent answer is completed by the Sent itself).
    fn release_answered(&mut self, handle: SendHandle) {
        let live = self.ctx.initiated_handle();
        let slot = &mut self.outputs[Class::Initiated.index()];
        if live != Some(handle)
            && slot.as_ref().is_some_and(|o| {
                o.internal == Some(handle) && matches!(o.state, OutState::Accepted { .. })
            })
        {
            *slot = None;
        }
    }

    /// AllowedIPs drift (contract section 7.1): the target no longer routes
    /// to this peer. The adapter stops -- no request, no claim -- and the
    /// controller removes the secondary with reason `target_not_routed`, by
    /// the same one transition as a disable: E restarts and no cap rises.
    pub(super) fn echo_not_routed(&mut self, now: u64) {
        let Some(a) = self.echo.as_mut().filter(|a| a.stopped.is_none()) else {
            return;
        };
        a.stopped = Some("target_not_routed");
        a.pending = None;
        a.epochs.clear();
        a.sink = None;
        self.ctx.set_claim(None);
        if self.stopped.is_some() {
            return;
        }
        match self.nonce() {
            Some(n) => {
                let actions = self
                    .controller
                    .secondary_not_routed(MonotonicMillis(now), n);
                self.absorb(now, actions);
            }
            None => self.counters.controller_errors += 1,
        }
    }

    /// The secondary target while the adapter is configured and running.
    pub(super) fn echo_target(&self) -> Option<IpAddr> {
        self.echo
            .as_ref()
            .filter(|a| a.stopped.is_none())
            .map(|a| a.settings.target)
    }

    /// Install the current claim filter in the codec.
    fn refresh_claim(&mut self, now: u64) {
        let filter = match self.echo.as_mut() {
            Some(a) if self.stopped.is_none() => a.filter(&self.controller, now),
            _ => None,
        };
        self.ctx.set_claim(filter);
    }

    fn poll_response(&mut self, peer: &mut Peer, env: &Env, now: u64) -> Followup {
        if !self.ctx.response_pending() || self.outputs[Class::Response.index()].is_some() {
            return Followup::default();
        }
        let Some(id) = self.allocate(env, Class::Response) else {
            return Followup::default();
        };
        let limits = self.limits(false);
        let mut dst = vec![0u8; self.mandatory.ack as usize];
        let polled = {
            let mut admission = env.process.accounting.admission();
            peer.tunnel
                .pmtu_poll(
                    &mut self.ctx,
                    &mut admission,
                    limits,
                    MonotonicMillis(now),
                    &mut dst,
                )
                .map(|o| (o.bytes.len(), o.handle))
        };
        match polled {
            Ok((len, handle)) => {
                dst.truncate(len);
                self.emit(
                    peer,
                    env,
                    id,
                    Class::Response,
                    Kind::ControlAck,
                    Some(handle),
                    None,
                    dst,
                    None,
                    now,
                    None,
                )
            }
            Err(Refusal::Deferred { retry_at }) => {
                self.counters.deferred += 1;
                self.next_due = Some(retry_at.0);
                Followup::default()
            }
            Err(Refusal::NothingQueued) => Followup::default(),
            Err(_) => {
                self.counters.response_dropped += 1;
                Followup::default()
            }
        }
    }

    /// Reserve, copy and keep at most one initial application packet while
    /// readiness or a session is pending. Never refreshes activation.
    fn retain_initial(&mut self, packet: &[u8], now: u64) {
        if self.retained.is_some() {
            self.counters.busy_drops += 1;
            return;
        }
        if packet.len() > MAX_ORIGINAL || !self.process.reserve(packet.len()) {
            self.counters.pool_refusals += 1;
            return;
        }
        self.retained = Some(Retained::Initial {
            packet: packet.to_vec(),
            reserved: packet.len(),
            since: now,
        });
    }

    /// Release the retained original, once, with a visible reason.
    fn drop_retained(&mut self, reason: Cause, _now: u64) {
        if let Some(r) = self.retained.take() {
            self.process.release(r.reserved());
            match reason {
                Cause::PartialDrop => self.counters.partial_drops += 1,
                _ => self.counters.retained_dropped += 1,
            }
        }
    }

    /// Terminate a retained initial packet whose wait can no longer end in
    /// delivery: activation failed or expired, the handoff expired, or no
    /// session appeared within WireGuard's handshake-attempt horizon.
    fn expire_retained(&mut self, peer: &Peer, now: u64) {
        let Some(Retained::Initial { since, .. }) = self.retained.as_ref() else {
            return;
        };
        let since = *since;
        let s = self.controller.status();
        let failed = matches!(s.state, State::Error | State::Disabled)
            || (matches!(
                s.reason,
                Reason::ActivationExpired | Reason::ReadinessHandoffExpired
            ) && !self.data_permitted());
        let no_session = !peer.tunnel.pmtu_has_usable_session()
            && now.saturating_sub(since) >= INITIAL_SESSION_WAIT_MS;
        if failed || no_session {
            self.drop_retained(Cause::Controller(s.reason), now);
        }
    }

    fn start_handshake(&mut self, peer: &mut Peer, env: &Env, now: u64) -> Followup {
        if !self.ordinary_free() {
            return Followup::default();
        }
        let Some(id) = self.allocate(env, Class::Ordinary) else {
            return Followup::default();
        };
        let limits = self.limits(false);
        let mut out = vec![0u8; MAX_U as usize];
        let bytes = match peer.tunnel.format_handshake_initiation_with_budget(
            &mut out,
            false,
            limits.ordinary_budget(),
        ) {
            TunnResult::WriteToNetwork(packet) => packet.to_vec(),
            _ => return Followup::default(),
        };
        self.emit(
            peer,
            env,
            id,
            Class::Ordinary,
            Kind::Handshake,
            None,
            None,
            bytes,
            None,
            now,
            None,
        )
    }

    /// One application packet from the TUN, which the host has already
    /// consumed: sent, fragmented, answered with feedback, retained once, or
    /// dropped and counted. Never queued in the legacy handshake queue.
    fn send_application(
        &mut self,
        peer: &mut Peer,
        env: &Env,
        packet: &[u8],
        now: u64,
    ) -> Followup {
        if self.stopped.is_some() {
            // Outbound data stays blocked until an explicit restart; nothing
            // is held for it.
            self.counters.gated_drops += 1;
            return Followup::default();
        }
        if !peer.tunnel.pmtu_has_usable_session() {
            self.event(now, Event::RealTraffic { accepted: false });
            self.retain_initial(packet, now);
            return self.start_handshake(peer, env, now);
        }
        if !self.data_permitted() {
            // A valid write blocked by required-mode readiness: one demand,
            // never a refresh; the packet is held once or dropped.
            self.event(now, Event::RealTraffic { accepted: false });
            if self.retained.is_some() {
                self.counters.gated_drops += 1;
            } else {
                self.retain_initial(packet, now);
            }
            return Followup::default();
        }
        let Some(inner) = self.inner_mps(peer) else {
            self.counters.gated_drops += 1;
            return Followup::default();
        };
        match classify_inner(packet, inner) {
            Ok(InnerDisposition::Fits { .. }) => {
                if !self.ordinary_free() {
                    self.counters.busy_drops += 1;
                    return Followup::default();
                }
                let Some(id) = self.allocate(env, Class::Ordinary) else {
                    self.counters.busy_drops += 1;
                    return Followup::default();
                };
                let limits = self.limits(false);
                let mut out = vec![0u8; MAX_U as usize];
                let bytes = match peer.tunnel.encapsulate_with_budget(
                    packet,
                    &mut out,
                    limits.ordinary_budget(),
                ) {
                    TunnResult::WriteToNetwork(wire) => wire.to_vec(),
                    _ => {
                        self.counters.refused += 1;
                        return Followup::default();
                    }
                };
                self.event(now, Event::RealTraffic { accepted: true });
                self.emit(
                    peer,
                    env,
                    id,
                    Class::Ordinary,
                    Kind::Data,
                    None,
                    None,
                    bytes,
                    None,
                    now,
                    None,
                )
            }
            Ok(InnerDisposition::Ipv4FragmentationRequired { .. }) => {
                if self.retained.is_some() {
                    self.counters.busy_drops += 1;
                    return Followup::default();
                }
                if !self.process.reserve(packet.len()) {
                    self.counters.pool_refusals += 1;
                    return Followup::default();
                }
                match Ipv4Fragmenter::new(packet.to_vec(), inner, self.path_gen) {
                    Ok(cursor) => {
                        self.retained = Some(Retained::Fragments {
                            cursor,
                            reserved: packet.len(),
                        });
                        self.event(now, Event::RealTraffic { accepted: true });
                        self.pump_retained(peer, env, now)
                    }
                    Err(_) => {
                        self.process.release(packet.len());
                        self.counters.malformed_inner += 1;
                        Followup::default()
                    }
                }
            }
            Ok(InnerDisposition::Ipv4DfDenied { .. }) | Ok(InnerDisposition::Ipv6TooBig { .. }) => {
                self.counters.oversize_drops += 1;
                self.feedback(env, packet, inner, now);
                Followup::default()
            }
            Ok(InnerDisposition::Ipv6PathUnsupported { .. }) => {
                self.counters.ipv6_unsupported += 1;
                Followup::default()
            }
            Err(_) => {
                self.counters.malformed_inner += 1;
                Followup::default()
            }
        }
    }

    /// Generate and inject source feedback for `original`, once. Generation
    /// is not injection; a failed write is recorded, not retried or refunded.
    fn feedback(&mut self, env: &Env, original: &[u8], inner: InnerIpBytes, now: u64) {
        let context = env.tun.context(&self.settings, original);
        let mut buf = [0u8; 1280];
        let outcome = {
            let mut shared = env.process.accounting.feedback();
            make_feedback(
                original,
                inner,
                &context,
                MonotonicMillis(now),
                &mut self.feedback,
                &mut shared,
                &mut buf,
            )
        };
        match outcome {
            Ok(FeedbackOutcome::Generated { len, .. }) => {
                self.counters.feedback_generated += 1;
                match inject_feedback(env.sink, &buf[..len]) {
                    Ok(Injection::Injected { .. }) => self.counters.feedback_injected += 1,
                    _ => self.counters.feedback_incomplete += 1,
                }
            }
            _ => self.counters.feedback_suppressed += 1,
        }
    }

    /// Retained work: retry the initial packet once readiness permits, or
    /// encrypt at most one IPv4 fragment, rechecking cap and permission.
    fn pump_retained(&mut self, peer: &mut Peer, env: &Env, now: u64) -> Followup {
        match self.retained.take() {
            None => Followup::default(),
            Some(Retained::Initial {
                packet,
                reserved,
                since,
            }) => {
                if peer.tunnel.pmtu_has_usable_session()
                    && self.data_permitted()
                    && self.ordinary_free()
                {
                    self.process.release(reserved);
                    self.send_application(peer, env, &packet, now)
                } else {
                    self.retained = Some(Retained::Initial {
                        packet,
                        reserved,
                        since,
                    });
                    Followup::default()
                }
            }
            Some(Retained::Fragments {
                mut cursor,
                reserved,
            }) => {
                if !self.ordinary_free() || self.fragment_dispatched {
                    self.retained = Some(Retained::Fragments { cursor, reserved });
                    return Followup::default();
                }
                let inner = match (self.data_permitted(), self.inner_mps(peer)) {
                    (true, Some(inner)) => inner,
                    _ => {
                        let _ = cursor.cancel();
                        self.retained = Some(Retained::Fragments { cursor, reserved });
                        self.drop_retained(Cause::PartialDrop, now);
                        return Followup::default();
                    }
                };
                let Some(id) = self.allocate(env, Class::Ordinary) else {
                    self.retained = Some(Retained::Fragments { cursor, reserved });
                    return Followup::default();
                };
                let mut fragment = vec![0u8; inner.0 as usize];
                match cursor.next_fragment(inner, self.path_gen, &mut fragment) {
                    Ok(FragmentStep::Fragment(info)) => {
                        fragment.truncate(info.len);
                        let limits = self.limits(false);
                        let mut out = vec![0u8; MAX_U as usize];
                        let bytes = match peer.tunnel.encapsulate_with_budget(
                            &fragment,
                            &mut out,
                            limits.ordinary_budget(),
                        ) {
                            TunnResult::WriteToNetwork(wire) => Some(wire.to_vec()),
                            _ => None,
                        };
                        if info.final_piece {
                            self.process.release(reserved);
                        } else {
                            self.retained = Some(Retained::Fragments { cursor, reserved });
                        }
                        match bytes {
                            Some(bytes) => self.emit(
                                peer,
                                env,
                                id,
                                Class::Ordinary,
                                Kind::Fragment,
                                None,
                                None,
                                bytes,
                                None,
                                now,
                                None,
                            ),
                            None => {
                                self.drop_retained(Cause::PartialDrop, now);
                                Followup::default()
                            }
                        }
                    }
                    Ok(FragmentStep::Complete) => {
                        self.process.release(reserved);
                        Followup::default()
                    }
                    Ok(FragmentStep::Canceled(_)) | Err(_) => {
                        // A cap or path change mid-drain: the rest is a
                        // partial drop; accepted fragments are not replayed.
                        self.process.release(reserved);
                        self.counters.partial_drops += 1;
                        Followup::default()
                    }
                }
            }
        }
    }

    /// Drain a packet the legacy queue already owned when opt-in began,
    /// under the current finite cap and only while data is permitted.
    fn drain_legacy(&mut self, peer: &mut Peer, env: &Env, now: u64) -> Followup {
        if peer.tunnel.pmtu_queued_packets() == 0
            || !peer.tunnel.pmtu_has_usable_session()
            || !self.data_permitted()
            || !self.ordinary_free()
        {
            return Followup::default();
        }
        let Some(id) = self.allocate(env, Class::Ordinary) else {
            return Followup::default();
        };
        let limits = self.limits(false);
        let mut out = vec![0u8; MAX_U as usize];
        let (result, dropped) = peer.tunnel.pmtu_drain_queued(&mut out, limits);
        self.counters.queue_drain_dropped += dropped as u64;
        let bytes = match result {
            TunnResult::WriteToNetwork(wire) => wire.to_vec(),
            _ => return Followup::default(),
        };
        self.emit(
            peer,
            env,
            id,
            Class::Ordinary,
            Kind::Drain,
            None,
            None,
            bytes,
            None,
            now,
            None,
        )
    }

    /// The common tail of an enabled receive: adoption before anything
    /// else, then deliver or gate inner output, own any WG response, feed
    /// evidence, then pump.
    #[allow(clippy::too_many_arguments)]
    fn finish_read(
        &mut self,
        peer: &mut Peer,
        env: &Env,
        result: TunnResult<'_>,
        report: ReadReport,
        claimed: Option<&[u8]>,
        owns: &dyn Fn(IpAddr) -> bool,
        adopted: Option<(SocketAddr, u64, Option<Option<Pin>>)>,
        now: u64,
    ) -> Followup {
        let mut follow = Followup::default();
        // How the receive's producer framed a WG answer, read before the
        // adoption below touches the tunnel.
        let produced =
            matches!(result, TunnResult::WriteToNetwork(_)).then(|| peer.tunnel.last_output_kind());
        // The old path's identities die before any evidence from this read
        // reaches the controller (the codec already invalidated its own).
        // A move admitted against an observed candidate adopts exactly that
        // pin -- its route, socket and ceiling -- not a later observation.
        if let (true, Some((from, candidate, admitted))) = (report.path_adopted, adopted) {
            peer.tunnel.discard_imitation_hint();
            peer.adopt_endpoint(from);
            let pin = match admitted {
                Some(pin) => pin,
                None => self.pin_now(peer, env),
            };
            self.new_path(pin, now, Some(candidate));
        }
        match result {
            TunnResult::WriteToTunnelV4(packet, addr) => {
                if owns(addr.into()) && self.inbound_permitted() {
                    env.sink.write4(packet);
                } else {
                    self.counters.inbound_gated += 1;
                }
            }
            TunnResult::WriteToTunnelV6(packet, addr) => {
                if owns(addr.into()) && self.inbound_permitted() {
                    env.sink.write6(packet);
                } else {
                    self.counters.inbound_gated += 1;
                }
            }
            TunnResult::WriteToNetwork(packet) => {
                // A receive-generated WG response, admitted before the commit
                // with the response class free and its identity reserved.
                // Cancellation records this entry made (an expiry, an
                // adoption's invalidation) are consumed first: the owner is
                // their host, and their bytes are already discarded.
                let bytes = packet.to_vec();
                let reserved = match self.outputs[Class::Response.index()] {
                    None => self.response_spare.take(),
                    Some(_) => None,
                };
                if reserved.is_some() {
                    self.drain_cancellations();
                }
                match reserved {
                    Some(id) => follow.merge(self.emit(
                        peer,
                        env,
                        id,
                        Class::Response,
                        Kind::WgResponse,
                        None,
                        None,
                        bytes,
                        None,
                        now,
                        produced,
                    )),
                    None => self.counters.response_dropped += 1,
                }
            }
            TunnResult::Err(WireGuardError::OutputBudgetExceeded) => {
                // A mandatory response that could not be owned: refused
                // before its commit, so the same datagram can be retried.
                self.counters.response_refused += 1;
            }
            TunnResult::Done | TunnResult::Err(_) => {}
        }
        if report.refused == Some(Refusal::RetiredInput) {
            self.counters.retired_input += 1;
        }
        if matches!(
            report.control,
            Some(Disposition::Malformed(_)) | Some(Disposition::UnknownEnvelope)
        ) {
            self.counters.control_malformed += 1;
        }
        if let Some(evidence) = report.evidence {
            self.event(now, evidence.event());
        }
        if let (Some(rx), Some(x)) = (report.secondary, claimed) {
            self.echo_received(rx, x, owns, now);
        }
        self.sync_session(peer, now);
        follow.merge(self.pump(peer, env, now));
        follow
    }
}

// ---------------------------------------------------------------- device state

/// A Device's DPLPMTUD state: its qualified shared sockets (created with the
/// first opt-in, rebuilt with the listener pair), the enabled peers by owner
/// id for fair scheduling, and the TUN facts feedback is built from.
pub(super) struct DevicePmtu {
    pub(super) process: Arc<ProcessPmtu>,
    pub(super) shared4: Option<SharedSocket>,
    pub(super) shared6: Option<SharedSocket>,
    /// Descriptors the qualified sockets' receive events are registered under.
    pub(super) fds: Vec<std::os::unix::io::RawFd>,
    pub(super) owners: BTreeMap<u64, Arc<Mutex<Peer>>>,
    pub(super) tun: Mutex<TunFacts>,
    /// Validated secondary settings of disabled peers, stored inert (D-SEL3),
    /// by public key. No owner, socket, request or claim exists for them.
    pub(super) inert: Mutex<HashMap<[u8; 32], SecondarySettings>>,
    /// Test seam: the TUN facts of a socketpair TUN, which has no interface
    /// to read them from. A refresh installs these instead.
    #[cfg(test)]
    pub(super) tun_override: Mutex<Option<TunFacts>>,
    /// Coalesced per-owner wakeups.
    pub(super) due: Mutex<DueQueue>,
    /// Writable waits, one registration per socket identity.
    pub(super) waits: Mutex<WritableWaits>,
    /// Datagrams the shared-port receive handlers took, by role (legacy
    /// listener, qualified socket): which members of the reuse-port group
    /// a test's traffic reached.
    #[cfg(test)]
    pub(super) received: [std::sync::atomic::AtomicUsize; 2],
}

/// One Device's writable waits: at most one poller registration per
/// qualified socket identity, on a duplicate of its descriptor, whatever
/// number of owners and blocked outputs wait on it. Waiters are weak: the
/// poller holds no peer alive. The registration's handler captures only
/// the duplicate and the identity; it takes the entry, wakes the waiters
/// and closes itself. An entry whose readiness never comes is retired with
/// its socket or owners and reaped under the Device write lock.
#[derive(Default)]
pub(super) struct WritableWaits {
    entries: HashMap<u64, WaitEntry>,
    /// A registration lost its last waiter outside the write lock: the next
    /// due tick reaps it ([`reap_wanted_waits`]).
    pub(super) reap_wanted: bool,
    /// Arms refused: clone or registration failure, or the bound.
    pub(super) failures: u64,
    #[cfg(test)]
    pub(super) fail_clone: bool,
    #[cfg(test)]
    pub(super) cap: Option<usize>,
}

struct WaitEntry {
    socket: PmtuSocket,
    fd: std::os::unix::io::RawFd,
    /// Whether the registration on `fd` still exists. A hang-up (a retired
    /// connected socket) makes the event loop cancel the handler without
    /// running it, so the entry can outlive its registration, and `fd` may
    /// then name an unrelated registration that reused the number; the
    /// handler's [`WaitDup`] clears this before its descriptor closes, and
    /// the reaper clears by `fd` only while it is set.
    registered: Arc<AtomicBool>,
    waiters: HashMap<u64, std::sync::Weak<Mutex<Peer>>>,
}

/// A writable registration's duplicate descriptor, owned by its handler.
/// Dropping it (the handler ran and closed, the event loop canceled it, or
/// the registration was refused) first marks the registration gone, then
/// closes the descriptor -- promptly, so a retired connected socket does not
/// stay in the kernel's lookup through this duplicate.
struct WaitDup {
    _dup: Socket,
    registered: Arc<AtomicBool>,
}

impl Drop for WaitDup {
    fn drop(&mut self) {
        self.registered.store(false, Ordering::Release);
    }
}

impl WritableWaits {
    /// The most registrations a Device holds: its two shared sockets and one
    /// connected socket per owner, twice over for retired ones not yet
    /// reaped.
    fn cap(&self, owners: usize) -> usize {
        #[cfg(test)]
        if let Some(cap) = self.cap {
            return cap;
        }
        2 * (owners + 2) + 8
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.entries.len()
    }

    #[cfg(test)]
    pub(super) fn waiters(&self, sem: u64) -> usize {
        self.entries.get(&sem).map_or(0, |e| e.waiters.len())
    }

    #[cfg(test)]
    pub(super) fn fd(&self, sem: u64) -> Option<std::os::unix::io::RawFd> {
        self.entries.get(&sem).map(|e| e.fd)
    }
}

/// What a Device does with an owner call's follow-up, under the peer lock.
pub(super) type Follow<'a> = dyn Fn(&Arc<Mutex<Peer>>, &mut Peer, Followup) + 'a;

impl DevicePmtu {
    pub(super) fn new(process: Arc<ProcessPmtu>) -> Self {
        Self {
            process,
            shared4: None,
            shared6: None,
            fds: Vec::new(),
            owners: BTreeMap::new(),
            tun: Mutex::new(TunFacts::default()),
            inert: Mutex::new(HashMap::new()),
            #[cfg(test)]
            tun_override: Mutex::new(None),
            due: Mutex::new(DueQueue::default()),
            waits: Mutex::new(WritableWaits::default()),
            #[cfg(test)]
            received: Default::default(),
        }
    }

    /// Re-read the facts of the interface attached to `iface`, under the
    /// name the kernel gives it now (`TunSocket::interface_name`), never the
    /// UAPI label: for an embedder-provided descriptor that label is the
    /// decimal fd, and a saved name goes stale on a rename.
    pub(super) fn refresh_tun(&self, iface: &super::tun::TunSocket) {
        #[cfg(test)]
        if let Some(facts) = self.tun_override.lock().clone() {
            *self.tun.lock() = facts;
            return;
        }
        *self.tun.lock() = attached_tun_facts(|| iface.interface_name().ok());
    }

    /// Arrange `p`'s next wakeup from its owner's next due time, no earlier
    /// than the next millisecond; nothing due disarms it.
    pub(super) fn note(&self, p: &Peer, now: MonotonicMillis) {
        let Some(o) = p.pmtu.as_ref() else {
            return;
        };
        let mut due = self.due.lock();
        match o.next_due() {
            Some(d) => due.arm(o.id(), d.max(now.0.saturating_add(1))),
            None => due.disarm(o.id()),
        }
    }

    /// Forget an owner leaving this Device.
    pub(super) fn forget(&self, owner: u64) {
        self.due.lock().disarm(owner);
    }

    pub(super) fn forget_all(&self) {
        self.due.lock().clear();
    }

    /// One scheduling round over the enabled peers: owners whose
    /// confirmation is due first, then the rest, each in round-robin order
    /// from the process cursor, each at most once per round. Initiation
    /// order across Devices is the process queue's, not this round's.
    pub(super) fn service_round(&self, env: &Env, follow: &Follow) {
        if self.owners.is_empty() {
            return;
        }
        let order = round_robin(&self.owners, self.process.rr_cursor());
        let now = (env.clock)();
        let (first, rest): (Vec<_>, Vec<_>) = order
            .into_iter()
            .partition(|(_, peer)| confirmation_due(&peer.lock(), now));
        for (_, peer) in first.into_iter().chain(rest) {
            let mut p = peer.lock();
            if p.pmtu.is_none() {
                continue;
            }
            let f = service(&mut p, env, (env.clock)());
            follow(&peer, &mut p, f);
        }
    }

    /// Service the owners whose due time has come, earliest first, once.
    pub(super) fn due_round(&self, env: &Env, follow: &Follow) {
        let ids = self.due.lock().take_due((env.clock)().0);
        for id in ids {
            let Some(peer) = self.owners.get(&id) else {
                continue;
            };
            let mut p = peer.lock();
            if p.pmtu.as_ref().map(|o| o.id()) != Some(id) {
                continue;
            }
            let f = service(&mut p, env, (env.clock)());
            follow(peer, &mut p, f);
        }
    }

    /// Whether any qualified shared socket exists.
    pub(super) fn has_sockets(&self) -> bool {
        self.shared4.is_some() || self.shared6.is_some()
    }

    /// The egress facts an anonymous reading's admission previews.
    pub(super) fn path_facts(&self, fwmark: Option<u32>) -> PathFacts<'_> {
        PathFacts {
            shared4: self.shared4.as_ref(),
            shared6: self.shared6.as_ref(),
            fwmark,
        }
    }

    pub(super) fn env<'a>(
        &'a self,
        diag: &'a DeviceUdpDiagnostics,
        fwmark: Option<u32>,
        sink: &'a dyn FeedbackSink,
        tun: &'a TunFacts,
        clock: &'a dyn Fn() -> MonotonicMillis,
    ) -> Env<'a> {
        Env {
            process: &self.process,
            diag,
            shared4: self.shared4.as_ref(),
            shared6: self.shared6.as_ref(),
            fwmark,
            sink,
            tun,
            clock,
        }
    }
}

/// A prepared, registered qualified pair not yet committed.
pub(super) struct PreparedSockets {
    shared4: Option<SharedSocket>,
    shared6: Option<SharedSocket>,
    fds: Vec<std::os::unix::io::RawFd>,
}

impl super::Device {
    /// Create, read back, clone and register a qualified shared pair on
    /// `port`, with the device's fwmark. On any error, everything this call
    /// registered is removed and the device is unchanged.
    pub(super) fn prepare_pmtu_sockets(
        &self,
        port: u16,
        ipv6: bool,
    ) -> Result<PreparedSockets, super::Error> {
        let mut prepared = PreparedSockets {
            shared4: None,
            shared6: None,
            fds: Vec::new(),
        };
        let families: &[bool] = if ipv6 { &[false, true] } else { &[false] };
        for &v6 in families {
            let result = (|| -> Result<(), super::Error> {
                let sock = pmtu_socket::new_shared(v6, port, self.fwmark)?;
                let readback = pmtu_socket::readback(&sock, v6)?;
                let clone = sock.try_clone()?;
                let id = ListenerId {
                    family: if v6 {
                        udp_diagnostics::Family::V6
                    } else {
                        udp_diagnostics::Family::V4
                    },
                    gen: udp_diagnostics::allocate_generation(),
                };
                let fd = self.register_udp_handler(clone, id, super::ListenerRole::Qualified)?;
                prepared.fds.push(fd);
                let sem = pmtu_socket::semantic_id().ok_or_else(|| {
                    super::Error::Socket(io::Error::other(
                        "qualified socket semantic identities exhausted",
                    ))
                })?;
                let shared = SharedSocket {
                    sock,
                    sem,
                    id,
                    readback,
                };
                if v6 {
                    prepared.shared6 = Some(shared);
                } else {
                    prepared.shared4 = Some(shared);
                }
                Ok(())
            })();
            if let Err(e) = result {
                for fd in prepared.fds.drain(..) {
                    // Safety (as in `open_listen_socket`): reached only under
                    // the device write lock or before the loop starts.
                    unsafe { self.queue.clear_event_by_fd(fd) };
                }
                return Err(e);
            }
        }
        Ok(prepared)
    }

    /// Replace the qualified pair; nothing here can fail. Enabled peers pinned
    /// to the old pair see a new socket generation at their next entry: a
    /// known path change, never a silent continuation.
    pub(super) fn commit_pmtu_sockets(&mut self, prepared: PreparedSockets) {
        for fd in std::mem::replace(&mut self.pmtu.fds, prepared.fds) {
            // Safety: as above.
            unsafe { self.queue.clear_event_by_fd(fd) };
        }
        self.pmtu.shared4 = prepared.shared4;
        self.pmtu.shared6 = prepared.shared6;
        self.reap_pmtu_waits();
    }

    /// Give this Device another process's PMTU resources (a test's manual
    /// clock) before any peer opts in.
    #[cfg(test)]
    pub(super) fn set_pmtu_process(&mut self, process: Arc<ProcessPmtu>) {
        assert!(self.pmtu.owners.is_empty());
        self.pmtu.process = process;
    }

    /// The first opt-in on this device creates its qualified pair.
    pub(super) fn ensure_pmtu_sockets(&mut self) -> Result<(), super::Error> {
        if self.pmtu.has_sockets() || self.udp4.is_none() {
            return Ok(());
        }
        let prepared = self.prepare_pmtu_sockets(self.listen_port, self.udp6.is_some())?;
        self.commit_pmtu_sockets(prepared);
        Ok(())
    }

    /// Readiness of an enabled peer's connected socket: drain at most
    /// [`errqueue::DRAIN_LIMIT`] error-queue entries before any ordinary
    /// receive, so a queued error can neither fill the queue nor keep the
    /// level-triggered poller busy, and classify them. A current socket
    /// without the option has nothing queued and costs no call; a retired
    /// socket's entries are classified as from identity 0 (stale).
    pub(super) fn pmtu_errqueue_ready(
        &self,
        peer: &Arc<Mutex<Peer>>,
        udp: &Socket,
        endpoint: SocketAddr,
        lifetime: &ConnLifetime,
        sink: &dyn FeedbackSink,
    ) {
        let mut p = peer.lock();
        if p.pmtu.is_none() {
            return;
        }
        let current = p.is_current_connection(lifetime, endpoint);
        let socket = if current {
            let known = with_owner(&mut p, |o, p| o.connected_hint_socket(p)).flatten();
            match known {
                Some((sem, true)) => sem,
                _ => return,
            }
        } else {
            0
        };
        let records = errqueue::read_errqueue(udp, endpoint.is_ipv6(), errqueue::DRAIN_LIMIT);
        if records.is_empty() {
            return;
        }
        let tun = self.pmtu.tun.lock().clone();
        let process = &self.pmtu.process;
        let clock = || process.now();
        let env = self
            .pmtu
            .env(&self.udp_diag, self.fwmark, sink, &tun, &clock);
        let f = hint_records(&mut p, &env, &records, socket, process.now());
        self.pmtu_followup(peer, &mut p, f);
    }

    /// Act on an owner call's follow-up, still under the peer lock, and
    /// arrange the owner's next wakeup.
    pub(super) fn pmtu_followup(&self, peer: &Arc<Mutex<Peer>>, p: &mut Peer, f: Followup) {
        if f.shutdown_endpoint {
            p.shutdown_endpoint();
        }
        if let (Some(socket), Some(owner)) = (f.unwait, p.pmtu.as_ref().map(|o| o.id())) {
            self.pmtu_unwait(owner, socket);
        }
        if let Some(socket) = f.arm_writable {
            self.arm_pmtu_writable(peer, p, socket);
        }
        self.pmtu.note(p, self.pmtu.process.now());
    }

    /// Wait for `socket` to become writable on behalf of `p`'s owner, whose
    /// output on it is blocked. Coalesced: an existing registration for the
    /// socket's identity gains this owner as a waiter; otherwise one
    /// one-shot registration is made on a duplicate descriptor, so the
    /// socket's own read handler is untouched. A clone or registration
    /// failure, or the Device's bound, is a bounded visible result: the
    /// owner's blocked outputs are canceled (`WaitUnavailable`) rather than
    /// retained with nothing to wake them.
    pub(super) fn arm_pmtu_writable(
        &self,
        peer: &Arc<Mutex<Peer>>,
        p: &mut Peer,
        socket: PmtuSocket,
    ) {
        let Some(owner) = p.pmtu.as_ref().map(|o| o.id()) else {
            return;
        };
        let sem = socket.sem();
        let mut waits = self.pmtu.waits.lock();
        if let Some(entry) = waits.entries.get_mut(&sem) {
            if entry.registered.load(Ordering::Acquire) {
                entry.waiters.insert(owner, Arc::downgrade(peer));
                return;
            }
            // Its registration was canceled without running (a hang-up):
            // nothing would wake a waiter that joined it. Its descriptor is
            // closed, or about to be by the canceling worker, so the entry
            // just goes, and a fresh registration replaces it.
            waits.entries.remove(&sem);
        }
        let dup = match socket {
            _ if waits.entries.len() >= waits.cap(self.pmtu.owners.len()) => None,
            #[cfg(test)]
            _ if waits.fail_clone => None,
            PmtuSocket::Shared { sem, .. } => {
                [self.pmtu.shared4.as_ref(), self.pmtu.shared6.as_ref()]
                    .iter()
                    .flatten()
                    .find(|s| s.sem == sem)
                    .and_then(|s| s.sock.try_clone().ok())
            }
            PmtuSocket::Connected { sem, .. } if p.assigned_connected_semantic() == Some(sem) => {
                p.endpoint().conn.as_ref().and_then(|c| c.try_clone().ok())
            }
            PmtuSocket::Connected { .. } => None,
        };
        let registered = dup.and_then(|dup| {
            let fd = std::os::unix::io::AsRawFd::as_raw_fd(&dup);
            let registered = Arc::new(AtomicBool::new(true));
            let mut waiters = HashMap::new();
            waiters.insert(owner, Arc::downgrade(peer));
            // Recorded before the registration: a readiness reported at once
            // to another worker finds the entry (it waits for this lock).
            waits.entries.insert(
                sem,
                WaitEntry {
                    socket,
                    fd,
                    registered: Arc::clone(&registered),
                    waiters,
                },
            );
            let owned = WaitDup {
                _dup: dup,
                registered,
            };
            let handler: super::Handler = Box::new(move |d, t| {
                let _owned = &owned;
                d.pmtu_writable_ready(sem, t);
                super::Action::Close
            });
            match self.queue.new_write_event(fd, handler) {
                Ok(_) => Some(()),
                Err(_) => {
                    waits.entries.remove(&sem);
                    None
                }
            }
        });
        if registered.is_none() {
            waits.failures += 1;
            drop(waits);
            wait_unavailable(p, socket, self.pmtu.process.now());
        }
    }

    /// `owner` no longer waits on `socket`. Its waiter goes now; a
    /// registration left with no waiter cannot be cleared under this read
    /// lock (its handler may be running on another worker), so it is marked
    /// for the next due tick, which reaps it under the write lock. Until
    /// then it is still the socket's one registration: an owner that blocks
    /// on the socket again joins it instead of making another.
    fn pmtu_unwait(&self, owner: u64, socket: PmtuSocket) {
        let mut waits = self.pmtu.waits.lock();
        if let Some(entry) = waits.entries.get_mut(&socket.sem()) {
            entry.waiters.remove(&owner);
            if entry.waiters.is_empty() {
                waits.reap_wanted = true;
            }
        }
    }

    /// A writable registration fired: wake every live waiter once, outside
    /// the registry lock, through the production writable entry.
    fn pmtu_writable_ready(&self, sem: u64, t: &mut super::ThreadData) {
        let Some(entry) = self.pmtu.waits.lock().entries.remove(&sem) else {
            return;
        };
        let tun = self.pmtu.tun.lock().clone();
        let process = &self.pmtu.process;
        let clock = || process.now();
        let sink: &super::tun::TunSocket = &t.iface;
        let env = self
            .pmtu
            .env(&self.udp_diag, self.fwmark, sink, &tun, &clock);
        for (owner, weak) in entry.waiters {
            let Some(peer) = weak.upgrade() else {
                continue;
            };
            let mut p = peer.lock();
            if p.pmtu.as_ref().map(|o| o.id()) != Some(owner) {
                continue;
            }
            let f = writable(&mut p, &env, entry.socket, process.now());
            self.pmtu_followup(&peer, &mut p, f);
        }
    }

    /// Release every writable registration nobody can use any more: its
    /// socket was retired (a replaced shared pair, a connected socket no
    /// longer assigned), or its waiters are gone, removed or pinned
    /// elsewhere. Only under the Device write lock, when no handler runs, so
    /// clearing a registration is safe.
    pub(super) fn reap_pmtu_waits(&mut self) {
        type Waiters = Vec<(u64, std::sync::Weak<Mutex<Peer>>)>;
        let snapshot: Vec<(PmtuSocket, Waiters)> = self
            .pmtu
            .waits
            .lock()
            .entries
            .values()
            .map(|e| {
                let waiters = e.waiters.iter().map(|(&o, w)| (o, w.clone())).collect();
                (e.socket, waiters)
            })
            .collect();
        let shared: Vec<u64> = [self.pmtu.shared4.as_ref(), self.pmtu.shared6.as_ref()]
            .iter()
            .flatten()
            .map(|s| s.sem)
            .collect();
        let mut dead = Vec::new();
        let mut gone = Vec::new();
        for (socket, waiters) in snapshot {
            let sem = socket.sem();
            let is_live = |owner: u64, weak: &std::sync::Weak<Mutex<Peer>>| {
                self.pmtu.owners.contains_key(&owner)
                    && weak.upgrade().is_some_and(|peer| {
                        let p = peer.lock();
                        let current = match socket {
                            PmtuSocket::Shared { .. } => shared.contains(&sem),
                            PmtuSocket::Connected { .. } => {
                                p.assigned_connected_semantic() == Some(sem)
                            }
                        };
                        current
                            && p.pmtu
                                .as_ref()
                                .is_some_and(|o| o.id() == owner && o.blocked_on(sem))
                    })
            };
            let (live, stale): (Vec<_>, Vec<_>) = waiters
                .into_iter()
                .partition(|(owner, weak)| is_live(*owner, weak));
            if live.is_empty() {
                dead.push(sem);
            } else {
                gone.extend(stale.into_iter().map(|(owner, _)| (sem, owner)));
            }
        }
        let mut waits = self.pmtu.waits.lock();
        // A registration another owner still needs stays; only its waiters
        // that no longer wait leave it.
        for (sem, owner) in gone {
            if let Some(entry) = waits.entries.get_mut(&sem) {
                entry.waiters.remove(&owner);
            }
        }
        for sem in dead {
            if let Some(entry) = waits.entries.remove(&sem) {
                // A canceled registration's number may belong to another.
                if entry.registered.load(Ordering::Acquire) {
                    // Safety: under the Device write lock (`&mut self`), so
                    // no handler of this registration is running.
                    unsafe { self.queue.clear_event_by_fd(entry.fd) };
                }
            }
        }
        waits.reap_wanted = false;
    }

    /// The 250 ms round over every enabled peer ([`DevicePmtu::service_round`]).
    pub(super) fn pmtu_service_round(&self, t: &mut super::ThreadData) {
        if self.pmtu.owners.is_empty() {
            return;
        }
        let tun = self.pmtu.tun.lock().clone();
        let process = &self.pmtu.process;
        let clock = || process.now();
        let sink: &super::tun::TunSocket = &t.iface;
        let env = self
            .pmtu
            .env(&self.udp_diag, self.fwmark, sink, &tun, &clock);
        self.pmtu
            .service_round(&env, &|peer, p, f| self.pmtu_followup(peer, p, f));
    }

    /// The due-time tick ([`DevicePmtu::due_round`]).
    pub(super) fn pmtu_due_round(&self, t: &mut super::ThreadData) {
        if self.pmtu.owners.is_empty() {
            return;
        }
        let tun = self.pmtu.tun.lock().clone();
        let process = &self.pmtu.process;
        let clock = || process.now();
        let sink: &super::tun::TunSocket = &t.iface;
        let env = self
            .pmtu
            .env(&self.udp_diag, self.fwmark, sink, &tun, &clock);
        self.pmtu
            .due_round(&env, &|peer, p, f| self.pmtu_followup(peer, p, f));
    }

    /// Resolve a staged section's PMTU keys before the section changes
    /// anything: owner built, settings validated, first-opt-in sockets made.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn pmtu_prepare(
        &mut self,
        key: &crate::x25519::PublicKey,
        update: &PmtuUpdate,
        endpoint: Option<SocketAddr>,
        keepalive: Option<(u16, u16)>,
        preshared_key: Option<[u8; 32]>,
        replace_ips: bool,
        allowed_ips: &[super::peer::AllowedIP],
    ) -> Result<Plan, ConfigRefusal> {
        let current = self.peers.get(key).cloned();
        let inert = self.pmtu.inert.lock().get(key.as_bytes()).cloned();
        // A section that names, keeps or sources a secondary is validated against
        // the interface as it is now: the cached facts are refreshed only
        // while owners are active, so a first configuration (or one with
        // only inert settings) would otherwise see none (section 7.1). Only
        // such a section can produce a secondary, so only it needs routes.
        let echo_facts = update.names_secondary()
            || update.local_ipv4.is_some()
            || update.local_ipv6.is_some()
            || inert.is_some()
            || current.as_ref().is_some_and(|p| {
                p.lock()
                    .pmtu
                    .as_ref()
                    .is_some_and(|o| o.settings().secondary.is_some())
            });
        // Where an address routes once this section is applied: the
        // section's prefixes (added, or replacing the peer's) over every
        // other peer's, longest prefix first, as `merge_peer` installs them.
        // Built only for a section that can produce a secondary: the route
        // check is never reached otherwise.
        let mut index: super::allowed_ips::AllowedIps<bool> = super::allowed_ips::AllowedIps::new();
        if echo_facts {
            for (owner, addr, cidr) in self.peers_by_ip.iter() {
                let mine = current.as_ref().is_some_and(|c| Arc::ptr_eq(c, owner));
                if !(mine && replace_ips) {
                    index.insert(addr, cidr as u32, mine);
                }
            }
            for ip in allowed_ips {
                index.insert(ip.addr, u32::from(ip.cidr), true);
            }
            self.pmtu.refresh_tun(&self.iface);
        }
        let routed = |a: IpAddr| index.find(a).copied().unwrap_or(false);
        let tun = self.pmtu.tun.lock().clone();
        let check = EchoCheck {
            tun: &tun,
            routed: &routed,
        };
        let guard = current.as_ref().map(|p| p.lock());
        let owner = guard.as_ref().and_then(|g| g.pmtu.as_deref());
        let endpoint = endpoint.or_else(|| guard.as_ref().and_then(|g| g.endpoint().addr));
        let ordinary = guard
            .as_ref()
            .is_some_and(|g| g.ordinary_change(keepalive, preshared_key));
        let process = Arc::clone(&self.pmtu.process);
        let amnezia = self.config.amnezia.clone();
        prepare_with(
            &process,
            owner,
            inert,
            &check,
            update,
            &amnezia,
            endpoint,
            ordinary,
            &mut || {
                self.ensure_pmtu_sockets()
                    .map_err(|_| ConfigRefusal::Invalid)
            },
        )
    }

    /// After any section changed AllowedIPs: an echo target that no longer
    /// routes to its peer stops that adapter (`target_not_routed`).
    pub(super) fn pmtu_recheck_routes(&self) {
        let now = self.pmtu.process.now().0;
        for peer in self.pmtu.owners.values() {
            let target = peer.lock().pmtu.as_ref().and_then(|o| o.echo_target());
            let Some(target) = target else {
                continue;
            };
            if !self.peer_owns(peer, target) {
                let mut p = peer.lock();
                if let Some(o) = p.pmtu.as_mut() {
                    o.echo_not_routed(now);
                }
                self.pmtu.note(&p, MonotonicMillis(now));
            }
        }
    }

    /// Apply a prepared plan; infallible.
    pub(super) fn pmtu_apply(&mut self, key: &crate::x25519::PublicKey, plan: Plan) {
        if let Plan::Hints(inner, on) = plan {
            self.pmtu_apply(key, *inner);
            if let Some(peer) = self.peers.get(key).cloned() {
                if let Some(o) = peer.lock().pmtu.as_mut() {
                    o.set_os_hints(on);
                }
            }
            return;
        }
        match plan {
            Plan::Inert(e) => {
                let mut inert = self.pmtu.inert.lock();
                match e {
                    Some(e) => inert.insert(*key.as_bytes(), e),
                    None => inert.remove(key.as_bytes()),
                };
                return;
            }
            Plan::DisableInert(e) => {
                self.pmtu_apply(key, Plan::Disable);
                self.pmtu.inert.lock().insert(*key.as_bytes(), e);
                return;
            }
            Plan::Attach(..) => {
                self.pmtu.inert.lock().remove(key.as_bytes());
            }
            _ => {}
        }
        let Some(peer) = self.peers.get(key).cloned() else {
            return;
        };
        let mut p = peer.lock();
        let now = self.pmtu.process.now();
        match plan {
            Plan::Keep => {}
            Plan::Attach(owner, activate) => {
                let id = owner.id();
                // A legacy connected socket would carry the legacy policy:
                // close it, so the next upgrade is qualified.
                if p.endpoint().conn.is_some() && !p.connected_qualified() {
                    p.shutdown_endpoint();
                }
                p.pmtu = Some(owner);
                if let Some(o) = p.pmtu.as_mut() {
                    o.echo_attached(now);
                }
                if activate {
                    if let Some(o) = p.pmtu.as_mut() {
                        o.activate(now);
                    }
                }
                self.pmtu.owners.insert(id, Arc::clone(&peer));
                self.pmtu.refresh_tun(&self.iface);
            }
            Plan::Update(prepared, activate) => {
                if let Some(o) = p.pmtu.as_mut() {
                    o.commit_profile(*prepared, now);
                    if activate {
                        o.activate(now);
                    }
                }
            }
            Plan::Live(prepared, activate) => {
                if let Some(o) = p.pmtu.as_mut() {
                    match *prepared {
                        Ok(prepared) => o.commit_profile(prepared, now),
                        Err(_) => o.fail_closed(now, "profile_refused"),
                    }
                    if activate {
                        o.activate(now);
                    }
                }
            }
            Plan::Disable => {
                if let Some(id) = p.pmtu.as_ref().map(|o| o.id()) {
                    self.pmtu.owners.remove(&id);
                    self.pmtu.forget(id);
                }
                disable(&mut p, now);
                drop(p);
                self.reap_pmtu_waits();
                return;
            }
            Plan::Activate => {
                if let Some(o) = p.pmtu.as_mut() {
                    o.activate(now);
                }
            }
            Plan::Hints(..) | Plan::Inert(_) | Plan::DisableInert(_) => {
                unreachable!("applied above")
            }
        }
        self.pmtu.note(&p, now);
        drop(p);
        // A profile commit cancels unsent outputs; their waits go with them.
        self.reap_pmtu_waits();
    }
}

/// Reap writable registrations left without waiters, if any were, under the
/// write lock -- taken the way the Device's other in-loop writers take it
/// (other workers yield). Run by the due tick, so cleanup needs no later
/// configuration write or readiness event; bounded by the registrations a
/// Device may hold.
pub(super) fn reap_wanted_waits(d: &mut super::dev_lock::LockReadGuard<'_, super::Device>) {
    let wanted = d.pmtu.waits.lock().reap_wanted;
    if wanted {
        d.try_writeable(
            |device| device.trigger_yield(),
            |device| {
                device.cancel_yield();
                device.reap_pmtu_waits();
            },
        );
    }
}

/// Whether an enabled peer's confirmation is due at `now`.
pub(super) fn confirmation_due(peer: &Peer, now: MonotonicMillis) -> bool {
    peer.pmtu.as_ref().is_some_and(|o| {
        o.controller
            .status()
            .confirmation_due
            .is_some_and(|d| d <= now)
    })
}

/// A live device-wide profile change (AWG framing, keys, keepalive, padding
/// clamp) for an enabled peer; nothing for a legacy one. It cannot be
/// refused per peer: an unfit profile is applied and reported by the
/// controller; one that cannot even be prepared stops E fail-closed.
pub(super) fn live_profile(peer: &mut Peer, amnezia: &AmneziaConfig, now: MonotonicMillis) {
    if let Some(o) = peer.pmtu.as_mut().filter(|o| o.stopped.is_none()) {
        let settings = o.settings();
        match o.prepare_profile(settings, amnezia, false, None) {
            Ok(prepared) => o.commit_profile(prepared, now),
            Err(_) => o.fail_closed(now, "profile_refused"),
        }
    }
}

/// A validated profile change, ready to commit.
pub(super) struct PreparedProfile {
    settings: PmtuSettings,
    mandatory: MandatorySizes,
    gen: u64,
    config: Config,
    nonce: [u8; 16],
    /// Only the secondary changed: one `SecondaryChanged` (section 9.4b),
    /// no profile generation.
    secondary_only: bool,
    /// The section names the stopped secondary again: its adapter runs from
    /// the commit on, with whatever else the commit changes.
    restart: bool,
    /// A live change made the configured secondary unsupportable: it stops
    /// with `secondary_unsupported_profile` while E continues (section 4.4).
    secondary_dropped: bool,
    /// The running secondary's adapter epoch for the generation the commit
    /// starts (section 9.4b A.4); drawn into its wiped storage.
    echo_epoch: Option<Epoch>,
    /// The echo's inner source under the Device's TUN facts at preparation.
    echo_source: Option<IpAddr>,
}

impl PreparedProfile {
    /// Bind the echo's inner source under the TUN facts `tun`.
    fn with_source(mut self, tun: &TunFacts) -> Self {
        self.echo_source = self
            .settings
            .secondary
            .as_ref()
            .and_then(|e| echo_source(&self.settings, tun, e.target));
        self
    }
}

/// The plan a staged peer section's PMTU keys resolve to, prepared with
/// every fallible step done before the section changes any peer state.
pub(super) enum Plan {
    /// Nothing PMTU-related to do.
    Keep,
    /// Attach a fully built owner.
    Attach(Box<PeerPmtu>, bool),
    /// Commit a profile change already prepared against the existing owner:
    /// the section's new PMTU settings, together with any keepalive or key
    /// change the same section makes.
    Update(Box<PreparedProfile>, bool),
    /// The section changes only the keepalive or key of an enabled peer: the
    /// same-path profile transition with its current settings, prepared like
    /// a live device-wide change (it cannot refuse the section; a change that
    /// could not be prepared stops E fail-closed when applied).
    Live(Box<Result<PreparedProfile, ConfigRefusal>>, bool),
    /// Explicit disable.
    Disable,
    /// Only an explicit activation.
    Activate,
    /// `pmtu_os_hints` for the owner the inner plan leaves: applied after
    /// it, never a profile transition (stage 7.L).
    Hints(Box<Plan>, bool),
    /// A disabled peer without an owner: store (or clear) its validated
    /// secondary, inert -- no owner, socket, request or claim (D-SEL3).
    Inert(Option<SecondarySettings>),
    /// Explicit disable that keeps the validated secondary stored inert.
    DisableInert(SecondarySettings),
}

/// Resolve `update` against a peer's current owner settings, building any
/// new owner and validating any change first. Nothing is changed here.
///
/// `endpoint` is the endpoint the section installs (its own, else the
/// peer's), so the family that will actually be used is the one validated.
/// `ordinary` says whether the same section changes the peer's keepalive or
/// key (`Peer::ordinary_change`): for an enabled peer that is a profile
/// transition too, and the plan carries exactly one transition for the
/// section's combined change. `ensure` makes the Device's qualified sockets
/// for a first opt-in; it runs only after the new owner's configuration
/// validated, and before an owner identity is spent.
#[cfg(test)]
pub(super) fn prepare(
    process: &Arc<ProcessPmtu>,
    current: Option<&PeerPmtu>,
    update: &PmtuUpdate,
    amnezia: &AmneziaConfig,
    endpoint: Option<SocketAddr>,
    ordinary: bool,
    ensure: &mut dyn FnMut() -> Result<(), ConfigRefusal>,
) -> Result<Plan, ConfigRefusal> {
    let tun = TunFacts::default();
    let check = EchoCheck {
        tun: &tun,
        routed: &|_| true,
    };
    prepare_with(
        process, current, None, &check, update, amnezia, endpoint, ordinary, ensure,
    )
}

/// [`prepare`] with the peer's inert stored echo (`inert`, a disabled
/// peer's validated secondary) and the Device facts its target is checked
/// against (contract sections 7.1 and 9.4a).
#[allow(clippy::too_many_arguments)]
pub(super) fn prepare_with(
    process: &Arc<ProcessPmtu>,
    current: Option<&PeerPmtu>,
    inert: Option<SecondarySettings>,
    check: &EchoCheck,
    update: &PmtuUpdate,
    amnezia: &AmneziaConfig,
    endpoint: Option<SocketAddr>,
    ordinary: bool,
    ensure: &mut dyn FnMut() -> Result<(), ConfigRefusal>,
) -> Result<Plan, ConfigRefusal> {
    // `pmtu_os_hints` is resolved apart from the profile settings: a change
    // of it alone makes no profile transition.
    let profile = PmtuUpdate {
        os_hints: None,
        ..update.clone()
    };
    let plan = prepare_profile_plan(
        process, current, inert, check, &profile, amnezia, endpoint, ordinary, ensure,
    )?;
    let Some(on) = update.os_hints else {
        return Ok(plan);
    };
    let owner_after = match plan {
        Plan::Disable | Plan::Inert(_) | Plan::DisableInert(_) => false,
        Plan::Attach(..) => true,
        _ => current.is_some(),
    };
    if !owner_after {
        // No owner keeps it, as for every other `pmtu_*` key of a peer
        // that is (or becomes) disabled.
        return Ok(plan);
    }
    if current.is_some_and(|o| o.stopped.is_some() && o.os_hints != on) {
        return Err(ConfigRefusal::RestartRequired);
    }
    Ok(Plan::Hints(Box::new(plan), on))
}

/// Validate the secondary of a disabled section as an active configuration
/// would be, before it is stored inert.
fn validate_inert(
    next: &PmtuSettings,
    amnezia: &AmneziaConfig,
    endpoint: Option<SocketAddr>,
) -> Result<(), ConfigRefusal> {
    if next.secondary.is_none() {
        return Ok(());
    }
    let active = PmtuSettings {
        policy: Policy::Preferred,
        ..next.clone()
    };
    PeerPmtu::validate(&active, amnezia, endpoint).map(|_| ())
}

/// Detach the owner; a secondary the section leaves stays stored inert.
fn disable_plan(secondary: Option<SecondarySettings>) -> Plan {
    match secondary {
        Some(e) => Plan::DisableInert(e),
        None => Plan::Disable,
    }
}

#[allow(clippy::too_many_arguments)]
fn prepare_profile_plan(
    process: &Arc<ProcessPmtu>,
    current: Option<&PeerPmtu>,
    inert: Option<SecondarySettings>,
    check: &EchoCheck,
    update: &PmtuUpdate,
    amnezia: &AmneziaConfig,
    endpoint: Option<SocketAddr>,
    ordinary: bool,
    ensure: &mut dyn FnMut() -> Result<(), ConfigRefusal>,
) -> Result<Plan, ConfigRefusal> {
    if let Some(o) = current.filter(|o| o.stopped.is_some()) {
        // A stopped owner: only an explicit disable changes it. Ordinary or
        // unchanged values make no transition; any PMTU change or activation
        // is refused before the section changes anything.
        let base = o.settings();
        // A contradictory secondary fails the section here as it does for a
        // running owner; before 7.R it was read as "unchanged".
        let next = update
            .apply(base.clone())
            .map_err(|_| ConfigRefusal::Invalid)?;
        if next.policy == Policy::Disabled {
            // A secondary the section names is validated, then stored inert,
            // as for a running owner (section 9.4a). One it only keeps was
            // validated when it was accepted and is again on activation: a
            // plain disable is the way out of a stop and never fails.
            if update.names_secondary() {
                validate_echo(&next, check)?;
                validate_inert(&next, amnezia, endpoint)?;
            }
            return Ok(disable_plan(next.secondary));
        }
        return if next == base && !update.activate {
            Ok(Plan::Keep)
        } else {
            Err(ConfigRefusal::RestartRequired)
        };
    }
    // No PMTU setting changes: only an ordinary change of an enabled peer
    // makes a transition, with its current settings.
    let unchanged = |activate: bool| match current {
        Some(o) if ordinary => Plan::Live(
            Box::new(
                o.prepare_profile(o.settings(), amnezia, false, endpoint)
                    .map(|p| p.with_source(check.tun)),
            ),
            activate,
        ),
        _ if activate => Plan::Activate,
        _ => Plan::Keep,
    };
    if update.is_empty() {
        return Ok(unchanged(false));
    }
    let base = current.map_or_else(
        || PmtuSettings {
            secondary: inert.clone(),
            ..PmtuSettings::default()
        },
        PeerPmtu::settings,
    );
    // The section's secondary keys are validated in full under every
    // policy, disabled included, before anything changes (D-SEL3): a
    // contradictory set or an unusable target fails the section.
    let echo_keys = update.names_secondary();
    let next = update
        .apply(base.clone())
        .map_err(|_| ConfigRefusal::Invalid)?;
    let activating = current.is_none() && next.policy != Policy::Disabled;
    if echo_keys || activating {
        validate_echo(&next, check)?;
    }
    // D-SEL3 (sections 9.4 and 9.4a): a secondary a disabled section stores inert
    // is validated as an active configuration would be -- SZ-ACCEPT against
    // the section's bootstrap and family floor, and every field it needs --
    // before anything is stored, with the same refusal as for preferred.
    if next.policy == Policy::Disabled && (echo_keys || current.is_some()) {
        validate_inert(&next, amnezia, endpoint)?;
    }
    // A stopped secondary adapter restarts when the section names the
    // secondary again, even with unchanged values.
    let restart = echo_keys
        && next.secondary.is_some()
        && current
            .and_then(|o| o.echo.as_ref())
            .is_some_and(|a| a.stopped.is_some());
    match (current, next.policy) {
        (None, Policy::Disabled) if next.secondary != inert => Ok(Plan::Inert(next.secondary)),
        (None, Policy::Disabled) => Ok(Plan::Keep),
        (Some(_), Policy::Disabled) => Ok(disable_plan(next.secondary)),
        (None, _) => {
            PeerPmtu::validate(&next, amnezia, endpoint)?;
            ensure()?;
            let mut owner = PeerPmtu::new(process, next.clone(), amnezia, endpoint)?;
            if let Some(a) = owner.echo.as_mut() {
                a.source = echo_source(&next, check.tun, a.settings.target);
            }
            Ok(Plan::Attach(Box::new(owner), update.activate))
        }
        (Some(_), _) if next == base && !restart => Ok(unchanged(update.activate)),
        (Some(owner), _) => Ok(Plan::Update(
            Box::new(
                owner
                    .prepare_change(next, amnezia, true, endpoint, restart)?
                    .with_source(check.tun),
            ),
            update.activate,
        )),
    }
}

// ---------------------------------------------------------------- entry points

/// Run `f` with the peer's owner taken out, so the owner and the rest of the
/// peer borrow apart; the owner always goes back. `None` for a legacy peer.
fn with_owner<R>(peer: &mut Peer, f: impl FnOnce(&mut PeerPmtu, &mut Peer) -> R) -> Option<R> {
    let mut owner = peer.pmtu.take()?;
    let r = f(&mut owner, peer);
    peer.pmtu = Some(owner);
    Some(r)
}

/// The scheduled service of one enabled peer: Noise timers first (finite
/// budget, even with slots busy), then controller deadlines, then whatever
/// may be sent. Bounded: at most one output per class per call.
pub(super) fn service(peer: &mut Peer, env: &Env, now: MonotonicMillis) -> Followup {
    with_owner(peer, |o, p| {
        let now = o.enter(p, env, now.0);
        o.next_due = None;
        let mut f = o.drive_noise(p, env, now);
        o.sync_session(p, now);
        o.event(now, Event::Tick);
        if o.wants_handshake {
            o.wants_handshake = false;
            if !p.tunnel.pmtu_has_usable_session() {
                f.merge(o.start_handshake(p, env, now));
            }
        }
        f.merge(o.pump(p, env, now));
        o.finish(f)
    })
    .unwrap_or_default()
}

/// Authenticate one anonymous-ingress reading for an enabled peer, under
/// its lock: once, with the response-storage preflight of the owner's
/// finite limits (a response that could not be owned -- the class busy, no
/// identity -- refuses response-producing kinds before any state moves).
pub(super) fn authenticate(
    peer: &mut Peer,
    packet: Packet,
    dst: &mut [u8],
    arrival: Option<(SocketAddr, PathFacts)>,
) -> Result<Authenticated, WireGuardError> {
    let current = peer.endpoint().addr;
    let Peer { pmtu, tunnel, .. } = peer;
    let Some(o) = pmtu.as_mut() else {
        return tunnel.authenticate(packet, dst);
    };
    // Key age first: reject-after-time holds for this reading even when no
    // timer callback has run since the session aged out.
    o.refresh_noise(tunnel);
    let busy = !o.response_admissible();
    // A handshake message from a new source is answered on the path it
    // would move the endpoint to: its answer is admitted under that path's
    // previewed limits. (Only these two kinds are answered here, and they
    // passed mac1 and the rate limiter; a transport frame from a new source
    // is previewed at the commit, once authenticated.)
    let limits = match (arrival, &packet) {
        (Some((from, path)), Packet::HandshakeInit(_) | Packet::HandshakeResponse(_)) => {
            let from = super::peer::canonical_endpoint(from);
            o.admission_limits(current, true, from, &path, busy)
        }
        _ => o.limits(busy),
    };
    let result = tunnel.authenticate_with_budget(packet, dst, limits.ordinary_budget());
    if matches!(result, Err(WireGuardError::OutputBudgetExceeded)) {
        o.counters.response_refused += 1;
    }
    result
}

/// Commit a reading [`authenticate`] accepted on a shared socket, through
/// the E-aware commit, adopting an authenticated new source before dispatch.
#[allow(clippy::too_many_arguments)]
pub(super) fn commit_shared(
    peer: &mut Peer,
    env: &Env,
    packet: Authenticated,
    from: SocketAddr,
    datagram: &[u8],
    hint: Option<crate::noise::amnezia::AmneziaImitationProtocol>,
    owns: &dyn Fn(IpAddr) -> bool,
    now: MonotonicMillis,
    dst: &mut [u8],
) -> Followup {
    with_owner(peer, |o, p| {
        let now = o.enter(p, env, now.0);
        let from = super::peer::canonical_endpoint(from);
        let new_source = packet.moves_endpoint() && p.endpoint().addr != Some(from);
        let candidate = match new_source {
            true => o.path_gen.checked_add(1).unwrap_or(o.path_gen),
            false => o.path_gen,
        };
        let replaced = new_source.then(|| p.tunnel.begin_new_path());
        // Admitted again after this entry's own expiry, path and cap
        // changes: the commit re-admits the answer under these limits.
        // A move is admitted under the previewed limits of the path it
        // moves to, before anything is committed: a refused answer leaves
        // the endpoint, the old path and the handshake as they were.
        // The route observed here is the one admission and adoption both
        // use: one candidate pin, kept through the commit.
        let busy = !o.response_admissible();
        let admitted = new_source.then(|| o.candidate_pin(from, &env.path()));
        let limits = match admitted {
            Some(pin) => o.move_limits(pin, from, busy),
            None => o.limits(busy),
        };
        let codec = admitted.and_then(|pin| o.pin_codec(pin, family_of(Some(from))));
        let ingress = Ingress {
            original_u: datagram.len() as u32,
            truncated: datagram.len() >= super::MAX_UDP_SIZE,
            retired: false,
            candidate_path: candidate,
            source: Some(from),
            limits,
            now: MonotonicMillis(now),
            candidate: codec,
        };
        let (result, report) = p.tunnel.pmtu_commit_authenticated(
            &mut o.ctx,
            &mut o.entropy,
            ingress,
            packet,
            datagram,
            hint,
            dst,
        );
        if !report.path_adopted {
            if let Some(window) = replaced {
                p.tunnel.restore_udp_window(window);
            }
        }
        let adopted = Some((from, candidate, admitted));
        let f = match report.secondary {
            // A claimed packet returns `Done`: its inner bytes are still in
            // `dst` for the matcher.
            Some(rx) => {
                drop(result);
                let x = dst.get(..rx.ip_len);
                o.finish_read(p, env, TunnResult::Done, report, x, owns, adopted, now)
            }
            None => o.finish_read(p, env, result, report, None, owns, adopted, now),
        };
        o.finish(f)
    })
    .unwrap_or_default()
}

/// One datagram from an enabled peer's connected socket: one authentication
/// through `Tunn::pmtu_read`. An empty datagram is a receive no-op.
pub(super) fn ingress_connected(
    peer: &mut Peer,
    env: &Env,
    datagram: &[u8],
    from: SocketAddr,
    owns: &dyn Fn(IpAddr) -> bool,
    now: MonotonicMillis,
    dst: &mut [u8],
) -> Followup {
    if datagram.is_empty() {
        return Followup::default();
    }
    with_owner(peer, |o, p| {
        let now = o.enter(p, env, now.0);
        let busy = !o.response_admissible();
        let ingress = Ingress {
            original_u: datagram.len() as u32,
            truncated: datagram.len() >= super::MAX_UDP_SIZE,
            retired: false,
            candidate_path: o.path_gen,
            source: Some(from),
            limits: o.limits(busy),
            now: MonotonicMillis(now),
            candidate: None,
        };
        let (result, report) =
            p.tunnel
                .pmtu_read(&mut o.ctx, &mut o.entropy, ingress, datagram, dst);
        let f = match report.secondary {
            Some(rx) => {
                drop(result);
                let x = dst.get(..rx.ip_len);
                o.finish_read(p, env, TunnResult::Done, report, x, owns, None, now)
            }
            None => o.finish_read(p, env, result, report, None, owns, None, now),
        };
        o.finish(f)
    })
    .unwrap_or_default()
}

/// Error-queue entries drained from an enabled peer's connected socket
/// (identity `socket`, 0 when retired) at `now`: one owner entry that
/// classifies each through the 7.0 controller and then lets the ordinary
/// scheduler run, as after any other event.
pub(super) fn hint_records(
    peer: &mut Peer,
    env: &Env,
    records: &[errqueue::ErrRecord],
    socket: u64,
    now: MonotonicMillis,
) -> Followup {
    with_owner(peer, |o, p| {
        let now = o.enter(p, env, now.0);
        o.ingest_records(p, records, socket, now);
        let f = o.pump(p, env, now);
        o.finish(f)
    })
    .unwrap_or_default()
}

/// Whether a qualified connected socket for this peer is created with the
/// error option: an enabled, unstopped owner with `pmtu_os_hints=on`.
pub(super) fn wants_hints(peer: &Peer) -> bool {
    peer.pmtu
        .as_ref()
        .is_some_and(|o| o.os_hints && o.stopped.is_none())
}

/// One packet read from the TUN for an enabled peer.
pub(super) fn tun_write(
    peer: &mut Peer,
    env: &Env,
    packet: &[u8],
    now: MonotonicMillis,
) -> Followup {
    with_owner(peer, |o, p| {
        let now = o.enter(p, env, now.0);
        let mut f = o.send_application(p, env, packet, now);
        f.merge(o.pump(p, env, now));
        o.finish(f)
    })
    .unwrap_or_default()
}

/// A real writable event on `socket`: resend the same bytes of every output
/// blocked on it, once each, if still valid. No fresh encryption.
pub(super) fn writable(
    peer: &mut Peer,
    env: &Env,
    socket: PmtuSocket,
    now: MonotonicMillis,
) -> Followup {
    with_owner(peer, |o, p| {
        let now = o.enter(p, env, now.0);
        let mut f = Followup::default();
        if o.pin.map(|pin| pin.socket) != Some(socket) {
            // A stale wake: nothing to resend, but the entry's own work
            // (cancellations, a connection expiry) still completes.
            return o.finish(f);
        }
        for class in [Class::Initiated, Class::Response, Class::Ordinary] {
            let Some(out) = o.outputs[class.index()].as_mut() else {
                continue;
            };
            if out.state != OutState::Blocked {
                continue;
            }
            out.state = OutState::Ready;
            let (internal, binding) = (out.internal, out.binding);
            match (class, internal, binding) {
                (Class::Initiated, Some(h), Some(b)) => {
                    o.event(
                        now,
                        Event::Writable {
                            binding: b,
                            handle: h,
                        },
                    );
                    o.ctx
                        .initiated_completion(h, Completion::Writable, MonotonicMillis(now));
                }
                (Class::Response, Some(h), _) => {
                    o.ctx
                        .response_completion(h, Completion::Writable, MonotonicMillis(now));
                }
                _ => {}
            }
            f.merge(o.transmit(p, env, class, now));
        }
        f.merge(o.pump(p, env, now));
        o.finish(f)
    })
    .unwrap_or_default()
}

/// No writable wait can be arranged for `socket`: every output of the owner
/// still blocked on it is canceled, once, and counted.
pub(super) fn wait_unavailable(peer: &mut Peer, socket: PmtuSocket, now: MonotonicMillis) {
    with_owner(peer, |o, _| {
        let now = now.0.max(o.last_now);
        o.counters.wait_failed += 1;
        if o.pin.map(|pin| pin.socket) == Some(socket) {
            for class in [Class::Initiated, Class::Response, Class::Ordinary] {
                if o.outputs[class.index()]
                    .as_ref()
                    .is_some_and(|out| out.state == OutState::Blocked)
                {
                    o.cancel_output(class, Cause::WaitUnavailable, now);
                }
            }
        }
        o.drain_cancellations();
    });
}

/// Explicit disable: cancel every owned output, release retained input and
/// the qualified connected socket, and return the peer to legacy behavior.
pub(super) fn disable(peer: &mut Peer, now: MonotonicMillis) {
    if let Some(mut o) = peer.pmtu.take() {
        let now = now.0.max(o.last_now);
        o.event(now, Event::Disable);
        o.ctx.disable();
        for class in [Class::Initiated, Class::Response, Class::Ordinary] {
            o.cancel_output(class, Cause::Disabled, now);
        }
        o.drop_retained(Cause::Disabled, now);
        o.drain_cancellations();
        // A qualified connected socket goes; a legacy one replaces it later.
        peer.shutdown_endpoint();
    }
}

impl Drop for PeerPmtu {
    /// Removal, replacement or teardown releases the pool reservation once.
    fn drop(&mut self) {
        if let Some(r) = self.retained.take() {
            self.process.release(r.reserved());
        }
        if self.queued {
            self.process.init_leave(self.id);
        }
    }
}

// ---------------------------------------------------------------- status

fn state_name(s: State) -> &'static str {
    match s {
        State::Disabled => "disabled",
        State::Capability => "capability",
        State::Readiness => "readiness",
        State::Base => "base",
        State::Search => "search",
        State::Complete => "complete",
        State::Recovery => "recovery",
        State::Error => "error",
        State::LocalFallback => "local_fallback",
    }
}

fn tier_name(t: Tier) -> &'static str {
    match t {
        Tier::None => "none",
        Tier::E => "e",
        Tier::R => "r",
        Tier::I => "i",
        Tier::L => "l",
    }
}

fn capability_name(c: CapabilityOutcome) -> &'static str {
    match c {
        CapabilityOutcome::None => "none",
        CapabilityOutcome::Pending => "pending",
        CapabilityOutcome::Confirmed => "confirmed",
        CapabilityOutcome::UnsupportedVersion => "unsupported_version",
        CapabilityOutcome::Unconfirmed => "unconfirmed",
    }
}

pub(super) fn reason_name(r: Reason) -> &'static str {
    match r {
        Reason::None => "none",
        Reason::Config => "config",
        Reason::PathChanged => "path_changed",
        Reason::SessionChanged => "session_changed",
        Reason::EvidenceExpired => "evidence_expired",
        Reason::ConfirmationDeferred => "confirmation_deferred",
        Reason::CapabilityUnconfirmed => "capability_unconfirmed",
        Reason::UnsupportedVersion => "unsupported_version",
        Reason::TransportNotQualified => "transport_not_qualified",
        Reason::BootstrapProfileTooLarge => "bootstrap_profile_too_large",
        Reason::LocalBound => "local_bound",
        Reason::NoReturnEvidence => "no_return_evidence",
        Reason::SendOutcomeUnknown => "send_outcome_unknown",
        Reason::Idle => "idle",
        Reason::ProfileChanged => "profile_changed",
        Reason::Disabled => "disabled",
        Reason::ContradictorySizes => "contradictory_sizes",
        Reason::ActivationExpired => "activation_expired",
        Reason::ReadinessHandoffExpired => "readiness_handoff_expired",
        Reason::SecondaryUnreachable => "secondary_unreachable",
        Reason::TargetChanged => "target_changed",
        Reason::CredentialChanged => "credential_changed",
        Reason::RequestResponseFailure => "request_response_failure",
        Reason::OsHint => "os_hint",
        Reason::TargetNotRouted => "target_not_routed",
        Reason::SecondaryUnsupportedProfile => "secondary_unsupported_profile",
    }
}

pub(super) fn policy_name(p: Policy) -> &'static str {
    match p {
        Policy::Disabled => "disabled",
        Policy::Preferred => "endpoint_preferred",
        Policy::Required => "endpoint_required",
    }
}

fn opt_u(v: Option<u32>) -> String {
    v.map_or_else(|| "none".to_owned(), |v| v.to_string())
}

fn rel_ms(d: Option<MonotonicMillis>, now: u64) -> String {
    d.map_or_else(
        || "none".to_owned(),
        |d| d.0.saturating_sub(now).to_string(),
    )
}

/// The `get=1` status of an enabled peer: deadlines and evidence processed
/// at `now` first, so an expired value is never shown as current. Absent
/// values are spelled `none`, never zero. No key, plaintext or nonce.
#[allow(unused_must_use)]
pub(super) fn write_status(peer: &mut Peer, now: MonotonicMillis, w: &mut impl io::Write) {
    let _ = with_owner(peer, |o, p| {
        let now = o.advance(p, now.0);
        o.drain_cancellations();
        let s = o.controller.status();
        let inner = o.inner_mps(p).map(|i| i.0);
        let set = o.settings.clone();
        writeln!(w, "pmtu_policy={}", policy_name(set.policy));
        writeln!(w, "pmtu_max_outer={}", set.max_outer);
        writeln!(w, "pmtu_fallback_u={}", opt_u(set.fallback_u));
        writeln!(w, "pmtu_bootstrap_u={}", o.bootstrap_u());
        writeln!(w, "pmtu_receive_max_u={}", set.receive_max_u);
        writeln!(w, "pmtu_state={}", state_name(s.state));
        writeln!(w, "pmtu_tier={}", tier_name(s.tier));
        writeln!(
            w,
            "pmtu_scope={}",
            match s.scope {
                crate::pmtu::Scope::None => "none",
                crate::pmtu::Scope::EndpointForward => "endpoint_forward",
                crate::pmtu::Scope::EchoTunnelHost => "echo_tunnel_host",
                crate::pmtu::Scope::EchoTunnelPlusPath => "echo_tunnel_plus_path",
                crate::pmtu::Scope::ResponderTunnelHost => "responder_tunnel_host",
                crate::pmtu::Scope::ResponderTunnelPlusPath => "responder_tunnel_plus_path",
            }
        );
        // A stopped owner claims no capability, whatever its disabled
        // controller last recorded.
        let capability = match o.stopped {
            Some(_) => CapabilityOutcome::None,
            None => s.capability,
        };
        writeln!(w, "pmtu_capability={}", capability_name(capability));
        writeln!(w, "pmtu_reason={}", reason_name(s.reason));
        writeln!(
            w,
            "pmtu_operational_u={}",
            opt_u(s.operational.map(|u| u.get()))
        );
        writeln!(w, "pmtu_configured_u={}", s.configured.get());
        writeln!(
            w,
            "pmtu_confirmed_u={}",
            opt_u(s.confirmed.map(|u| u.get()))
        );
        writeln!(w, "pmtu_observed_u={}", opt_u(s.observed.map(|u| u.get())));
        writeln!(w, "pmtu_hard_max_u={}", s.hard_max.get());
        writeln!(
            w,
            "pmtu_operational_provenance={}",
            s.operational_provenance.0
        );
        writeln!(w, "pmtu_inner_mps={}", opt_u(inner));
        writeln!(
            w,
            "pmtu_inner_ipv6_unsupported={}",
            u8::from(inner.is_some_and(|i| i < 1280))
        );
        writeln!(w, "pmtu_path_generation={}", o.path_gen);
        writeln!(w, "pmtu_profile_generation={}", o.profile_gen);
        writeln!(w, "pmtu_session_generation={}", s.binding.session);
        writeln!(w, "pmtu_evidence_generation={}", s.binding.evidence);
        writeln!(
            w,
            "pmtu_confirmation_age_ms={}",
            s.evidence_age_ms
                .map_or_else(|| "none".to_owned(), |v| v.to_string())
        );
        writeln!(
            w,
            "pmtu_next_deadline_in_ms={}",
            rel_ms(s.next_deadline, now)
        );
        writeln!(
            w,
            "pmtu_confirmation_due_in_ms={}",
            rel_ms(s.confirmation_due, now)
        );
        writeln!(
            w,
            "pmtu_evidence_expiry_in_ms={}",
            rel_ms(s.evidence_expiry, now)
        );
        writeln!(
            w,
            "pmtu_activation_deadline_in_ms={}",
            rel_ms(s.activation_deadline, now)
        );
        writeln!(
            w,
            "pmtu_readiness_deadline_in_ms={}",
            rel_ms(s.readiness_deadline, now)
        );
        writeln!(w, "pmtu_outbound_ready={}", u8::from(o.data_permitted()));
        writeln!(w, "pmtu_inbound_ready={}", u8::from(o.ctx.inbound_ready()));
        writeln!(
            w,
            "pmtu_transport_qualified={}",
            u8::from(o.pin.is_some_and(|pin| pin.qualified))
        );
        writeln!(w, "pmtu_queued_inner_bytes={}", o.retained_bytes());
        writeln!(w, "pmtu_outstanding_outputs={}", o.outstanding());
        writeln!(w, "pmtu_pending_probes={}", s.pending_count);
        writeln!(w, "pmtu_accepted_attempts={}", s.accepted_attempts);
        let c = o.counters;
        writeln!(
            w,
            "pmtu_local_failures=would_block:{},emsgsize:{},queue_pressure:{},refused:{},\
             unknown:{},expired:{},canceled:{},deferred:{},wait_failed:{}",
            c.would_block,
            c.emsgsize,
            c.queue_pressure,
            c.refused,
            c.unknown,
            c.expired,
            c.canceled,
            c.deferred,
            c.wait_failed
        );
        writeln!(
            w,
            "pmtu_inner_drops=gated:{},busy:{},pool:{},oversize:{},partial:{},\
             ipv6_unsupported:{},malformed:{},retained:{},inbound_gated:{}",
            c.gated_drops,
            c.busy_drops,
            c.pool_refusals,
            c.oversize_drops,
            c.partial_drops,
            c.ipv6_unsupported,
            c.malformed_inner,
            c.retained_dropped,
            c.inbound_gated
        );
        writeln!(
            w,
            "pmtu_feedback=generated:{},suppressed:{},injected:{},incomplete:{}",
            c.feedback_generated, c.feedback_suppressed, c.feedback_injected, c.feedback_incomplete
        );
        writeln!(w, "pmtu_local_refusal={}", o.last_reason.unwrap_or("none"));
        writeln!(w, "pmtu_stopped={}", o.stopped.unwrap_or("none"));
        writeln!(
            w,
            "pmtu_errors=encode_refused:{},response_dropped:{},response_refused:{},\
             controller_errors:{}",
            c.encode_refused, c.response_dropped, c.response_refused, c.controller_errors
        );
        write_hint_status(o, p, &s, now, w);
        write_echo_status(o, &s, w);
    });
}

fn scope_name(scope: SecondaryScope) -> &'static str {
    match scope {
        SecondaryScope::TunnelHost => "tunnel_host",
        SecondaryScope::BeyondPeer => "beyond_peer",
    }
}

/// The settings lines of a configured secondary. A responder's key
/// identifier is public (every request carries it); its secret is
/// write-only, and nothing here or elsewhere reports it, not even that it
/// is set.
fn write_echo_settings(e: &SecondarySettings, w: &mut impl io::Write) {
    let tier = match e.responder {
        None => "echo",
        Some(_) => "responder",
    };
    let _ = writeln!(w, "pmtu_secondary={}", tier);
    let _ = writeln!(w, "pmtu_secondary_target={}", e.target);
    let _ = writeln!(w, "pmtu_secondary_scope={}", scope_name(e.scope));
    if let Some(r) = &e.responder {
        let _ = writeln!(w, "pmtu_secondary_port={}", r.port);
        let _ = writeln!(w, "pmtu_secondary_key_id={}", r.credential.key_id());
    }
}

/// A disabled peer's inert stored secondary (D-SEL3): its settings and
/// `pmtu_secondary_state=inert`, nothing else.
pub(super) fn write_inert(e: &SecondarySettings, w: &mut impl io::Write) {
    write_echo_settings(e, w);
    let _ = writeln!(w, "pmtu_secondary_state=inert");
}

/// The secondary lines of an opted-in peer, after the existing ones; the
/// unmatched counts list the reasons that exist for its tier.
/// A peer without a secondary reports `pmtu_secondary=none` only.
#[allow(unused_must_use)]
fn write_echo_status(o: &PeerPmtu, s: &crate::pmtu::Status, w: &mut impl io::Write) {
    let Some(a) = o.echo.as_ref() else {
        writeln!(w, "pmtu_secondary=none");
        return;
    };
    write_echo_settings(&a.settings, w);
    let state = match (a.stopped, s.secondary) {
        (Some(_), _) => "stopped",
        (None, SecondaryOutcome::None) => "configured",
        (None, SecondaryOutcome::Pending) => "pending",
        (None, SecondaryOutcome::Ready) => "ready",
        (None, SecondaryOutcome::Unreachable) => "unreachable",
    };
    writeln!(w, "pmtu_secondary_state={}", state);
    writeln!(w, "pmtu_secondary_stop={}", a.stopped.unwrap_or("none"));
    writeln!(w, "pmtu_rr_upper_u={}", opt_u(s.rr_upper.map(|u| u.get())));
    writeln!(w, "pmtu_reverse_envelope_u={}", opt_u(a.reverse_envelope_u));
    let c = a.counters;
    writeln!(
        w,
        "pmtu_secondary_claims=requests:{},claimed:{},verified:{},unowned:{}",
        c.requests, c.claimed, c.verified, c.unowned
    );
    let mut line = String::from("pmtu_claimed_unmatched=");
    let tier = a.settings.tier();
    let listed = Unmatched::ALL.iter().zip(&c.unmatched);
    for (i, (why, count)) in listed.filter(|(w, _)| w.applies(tier)).enumerate() {
        if i > 0 {
            line.push(',');
        }
        line.push_str(why.name());
        line.push(':');
        line.push_str(&count.to_string());
    }
    writeln!(w, "{}", line);
}

fn hint_reason_name(r: HintRejectionReason) -> &'static str {
    use HintRejectionReason::*;
    match r {
        Inactive => "inactive",
        HintsDisabled => "hints_disabled",
        SharedSocket => "shared_socket",
        UnqualifiedFamily => "unqualified_family",
        OtherErrno => "other_errno",
        LocalOrigin => "local_origin",
        NoMtu => "no_mtu",
        MtuInvalid => "mtu_invalid",
        ImpossibleAge => "impossible_age",
        TooOld => "too_old",
        NonmatchingQuote => "nonmatching_quote",
        Duplicate => "duplicate",
        StaleSocket => "stale_socket",
        WrongFlow => "wrong_flow",
        EndpointUnknown => "endpoint_unknown",
        NotSmaller => "not_smaller",
    }
}

/// Every rejection reason, in the classifier's evaluation order.
pub(super) const HINT_REASONS: [HintRejectionReason; 16] = [
    HintRejectionReason::Inactive,
    HintRejectionReason::HintsDisabled,
    HintRejectionReason::SharedSocket,
    HintRejectionReason::UnqualifiedFamily,
    HintRejectionReason::OtherErrno,
    HintRejectionReason::LocalOrigin,
    HintRejectionReason::NoMtu,
    HintRejectionReason::MtuInvalid,
    HintRejectionReason::ImpossibleAge,
    HintRejectionReason::TooOld,
    HintRejectionReason::NonmatchingQuote,
    HintRejectionReason::Duplicate,
    HintRejectionReason::StaleSocket,
    HintRejectionReason::WrongFlow,
    HintRejectionReason::EndpointUnknown,
    HintRejectionReason::NotSmaller,
];

/// The stage 7.L status lines (contract §12): the hint setting and socket
/// state, the observation (value, grade, identity kind, age), the search
/// bound with its expiry, the L-tier cap, the local bound, and the counters
/// -- each its own line, apart from the confirmed and operational sizes.
#[allow(unused_must_use)]
fn write_hint_status(
    o: &mut PeerPmtu,
    p: &Peer,
    s: &crate::pmtu::Status,
    now: u64,
    w: &mut impl io::Write,
) {
    writeln!(w, "pmtu_os_hints={}", o.os_hints_state(p));
    let (value, grade, identity, age) = match s.os_hint {
        Some(h) => {
            let (grade, identity) = match h.grade {
                HintGrade::Matched(_) => ("matched", "none"),
                HintGrade::FlowOnly(IdentityLimit::Short) => ("flow_only", "short"),
                HintGrade::FlowOnly(IdentityLimit::Insufficient) => ("flow_only", "insufficient"),
                HintGrade::FlowOnly(IdentityLimit::Ambiguous) => ("flow_only", "ambiguous"),
            };
            (
                h.value.get().to_string(),
                grade,
                identity,
                h.age_ms.to_string(),
            )
        }
        None => ("none".to_owned(), "none", "none", "none".to_owned()),
    };
    writeln!(w, "pmtu_os_hint_u={}", value);
    writeln!(w, "pmtu_os_hint_grade={}", grade);
    writeln!(w, "pmtu_os_hint_identity={}", identity);
    writeln!(w, "pmtu_os_hint_age_ms={}", age);
    writeln!(
        w,
        "pmtu_search_bound_u={}",
        opt_u(s.search_bound.map(|u| u.get()))
    );
    writeln!(
        w,
        "pmtu_search_bound_expiry_in_ms={}",
        rel_ms(s.search_bound_expiry, now)
    );
    writeln!(
        w,
        "pmtu_l_hint_cap_u={}",
        opt_u(s.l_hint_cap.map(|u| u.get()))
    );
    writeln!(
        w,
        "pmtu_local_bound_u={}",
        opt_u(s.local_bound.map(|u| u.get()))
    );
    let h = o.controller.hint_counters();
    let c = o.counters;
    writeln!(
        w,
        "pmtu_hints=applied:{},ignored:{},short:{},insufficient:{},ambiguous:{},below_min:{},\
         contradicted:{}",
        h.applied(),
        h.ignored_total(),
        h.identity(IdentityLimit::Short),
        h.identity(IdentityLimit::Insufficient),
        h.identity(IdentityLimit::Ambiguous),
        h.below_min(),
        s.hint_contradicted
    );
    let ignored: Vec<String> = HINT_REASONS
        .iter()
        .map(|&r| format!("{}:{}", hint_reason_name(r), h.ignored(r)))
        .collect();
    writeln!(w, "pmtu_hints_ignored={}", ignored.join(","));
    writeln!(
        w,
        "pmtu_hint_device=drained:{},malformed:{},entry_faults:{},preempted_sends:{}",
        c.hint_drained, c.hint_malformed, c.hint_entry_faults, c.send_preempted
    );
    // Diagnostic only: the kernel's cached path MTU of the connected
    // socket. No cap, bound or evidence is ever derived from it.
    let cached = {
        let endpoint = p.endpoint();
        match (endpoint.conn.as_ref(), endpoint.addr) {
            (Some(conn), Some(to)) => pmtu_socket::cached_path_mtu(conn, to.is_ipv6()).ok(),
            _ => None,
        }
    };
    writeln!(w, "pmtu_kernel_cached_mtu={}", opt_u(cached));
}

#[cfg(test)]
impl PeerPmtu {
    /// Feed a synthetic attempt result through the production completion
    /// path: UDP never returns a short positive count, so this is how the
    /// terminal-unknown branch is exercised.
    pub(super) fn complete_for_test(
        &mut self,
        class: Class,
        outcome: SendOutcome,
        now: u64,
    ) -> Followup {
        let socket = self.pin.map_or(
            PmtuSocket::Connected {
                sem: 0,
                gen: udp_diagnostics::DiagGen::Untracked,
            },
            |p| p.socket,
        );
        self.complete(class, socket, outcome, now, now)
    }

    /// The ordinary byte cap now (what a held non-PROBE output must fit).
    #[cfg(test)]
    pub(super) fn ordinary_cap_now(&self) -> u32 {
        self.ordinary_cap()
    }

    pub(super) fn output_blocked(&self, class: Class) -> bool {
        self.outputs[class.index()]
            .as_ref()
            .is_some_and(|o| o.state == OutState::Blocked)
    }

    pub(super) fn output_accepted(&self, class: Class) -> bool {
        self.outputs[class.index()]
            .as_ref()
            .is_some_and(|o| matches!(o.state, OutState::Accepted { .. }))
    }

    pub(super) fn has_pending_probe(&self) -> bool {
        self.pending_probe.is_some()
    }

    /// The network deadline of a fully Sent initiated output.
    pub(super) fn initiated_network_deadline(&self) -> Option<u64> {
        match self.outputs[Class::Initiated.index()].as_ref()?.state {
            OutState::Accepted { network_deadline } => Some(network_deadline),
            _ => None,
        }
    }

    /// The echo adapter's retained state: (epochs, sink, tracked request,
    /// stop, counters), or `None` without an adapter.
    pub(super) fn echo_state(
        &self,
    ) -> Option<(usize, bool, bool, Option<&'static str>, EchoCounters)> {
        self.echo.as_ref().map(|a| {
            (
                a.epochs.len(),
                a.sink.is_some(),
                a.pending.is_some(),
                a.stopped,
                a.counters,
            )
        })
    }

    /// The adapter's epochs as (evidence generation, echo identifier or
    /// client port), oldest first, whether a prepared epoch waits, and failed
    /// draws.
    pub(super) fn echo_epochs(&self) -> Option<(Vec<(u64, u16)>, bool, u64)> {
        self.echo.as_ref().map(|a| {
            (
                a.epochs
                    .iter()
                    .map(|(g, _, e)| match e.label() {
                        Label::Echo(id) | Label::Port(id) => (*g, id),
                    })
                    .collect(),
                a.spare.is_some(),
                a.epoch_failures,
            )
        })
    }

    /// The owner's entropy, whose draw budget a test can limit.
    pub(super) fn test_entropy(&self) -> &OwnerEntropy {
        &self.entropy
    }

    /// Deliver one controller event as the owner does (tests inject an
    /// event the Device has no producer for, such as `LocalBound`).
    pub(super) fn test_event(&mut self, now: u64, event: Event) {
        self.event(now, event);
    }

    /// The controller's recovery target (CAP-CARRY checks).
    pub(super) fn test_recovery_cap(&self) -> u32 {
        self.controller.test_recovery_cap().get()
    }

    /// The current claim filter installed in the codec.
    pub(super) fn claim_filter(&self) -> Option<ClaimFilter> {
        self.ctx.claim()
    }

    /// Initiated requests serialized so far (CAP_REQ and PROBE).
    pub(super) fn initiations(&self) -> usize {
        self.emitted
            .iter()
            .filter(|(k, _)| {
                matches!(
                    k,
                    Kind::CapReq | Kind::Probe | Kind::EchoReadiness | Kind::EchoProbe
                )
            })
            .count()
    }

    /// The `pmtu_os_hints` status word.
    pub(super) fn hints_word(&mut self, peer: &Peer) -> &'static str {
        self.os_hints_state(peer)
    }

    pub(super) fn hint_counters(&self) -> crate::pmtu::hints::HintCounters {
        self.controller.hint_counters()
    }

    pub(super) fn output_internal(&self, class: Class) -> Option<SendHandle> {
        self.outputs[class.index()]
            .as_ref()
            .and_then(|o| o.internal)
    }

    pub(super) fn codec(&self) -> &PmtuControl {
        &self.ctx
    }

    /// The latched terminal stop cause, if any.
    pub(super) fn stopped(&self) -> Option<&'static str> {
        self.stopped
    }

    /// Make the next profile preparation of this owner fail with `refusal`,
    /// once: a failed live preparation, injected at its real call site.
    pub(super) fn inject_prepare_failure(&self, refusal: ConfigRefusal) {
        *self.inject_failure.lock() = Some(refusal);
    }

    /// Make the next codec reconfiguration refuse its sizes, once: sizes
    /// the E context cannot take, injected at their real call site.
    pub(super) fn refuse_next_codec_sizes(&mut self) {
        self.refuse_codec_sizes = true;
    }
}

#[cfg(test)]
impl ProcessPmtu {
    /// A process whose clock only the test moves, for Devices whose
    /// workers would otherwise see frozen per-thread mock time.
    pub(super) fn with_manual_clock(start: u64) -> Self {
        let p = Self::new();
        p.manual_clock.store(start, Ordering::Relaxed);
        p
    }

    pub(super) fn advance_manual(&self, ms: u64) -> u64 {
        self.manual_clock.fetch_add(ms, Ordering::Relaxed) + ms
    }

    /// Spend every initiation token at `now`, as other peers would.
    pub(super) fn exhaust_initiation(&self, now: MonotonicMillis) {
        self.accounting.admission().exhaust_initiation(now);
    }

    pub(super) fn feedback_tokens(&self) -> u32 {
        self.accounting.feedback().tokens()
    }

    /// The next output identity, without spending it (0: spent).
    pub(super) fn peek_output_id(&self) -> u64 {
        self.next_output.load(Ordering::Relaxed)
    }

    pub(super) fn with_pool_limit(limit: usize) -> Self {
        Self::with_accounting(Arc::new(Accounting::with_pool_limit(limit)))
    }
}
