// Copyright (c) 2026 Vadim Smirnov (doing business as WireSock). All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

//! The portable, host-driven DPLPMTUD owner (plan Task 5, R3 sections 6-11).
//!
//! An [`Owner`] is exclusively attached to one [`Tunn`] and coordinates the
//! accepted pure [`Controller`] (one outbound direction), the authenticated
//! E codec context ([`PmtuControl`]), three output metadata slots and at most
//! one retained inner original. It has no sockets, threads, waits, borrowed
//! host pointers or controller clock of its own: the host supplies monotonic
//! milliseconds with every call, performs every send, retains every returned
//! ciphertext until a terminal completion, and reports what happened with an
//! event. The library keeps metadata only -- never a second copy of the
//! ciphertext -- and is the only place evidence is constructed, inside the
//! authenticated receive.
//!
//! Two front doors share this owner: the safe Rust wrapper [`PmtuTunnel`],
//! which exclusively borrows the tunnel for its lifetime, and the C records
//! of `ffi::pmtu`, which validate every record and memory range before they
//! reach it. Both refuse legacy access while attached: the Rust borrow
//! checker statically, the C entry points and the public `Tunn` mutators
//! through the attachment guard (`Tunn::legacy_refused`).
//!
//! # Outputs
//!
//! Every network datagram this owner emits -- data, IPv4 fragments,
//! keepalives, handshakes, junk, imitation, cookie replies, E control and
//! receive-generated responses -- is produced under the call's finite caps,
//! gets a nonzero handle that is never reused within the context, and
//! occupies one of three classes until a terminal completion: the initiated
//! request (CAP_REQ/PROBE, until its ACK or network timeout after Sent), the
//! receive-generated response (WG or E) and the ordinary output. While a
//! cancellation record awaits the host's poll no new handle is allocated, and
//! each call returns at most one output.
//!
//! # Time
//!
//! Each entry first refuses a regressing host clock, then refreshes Noise's
//! key age through the finite-budget timer path, relays a session change,
//! ticks the controller and expires owned work at `now` -- before any cap or
//! evidence is used -- so a late call can expire evidence but never prolong
//! it. Shared rate accounting is charged on the process accounting clock
//! (`pmtu::shared`); no deadline reads that clock.
#![cfg_attr(not(test), allow(dead_code))]

use std::collections::VecDeque;
use std::convert::TryFrom;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use subtle::ConstantTimeEq;

use super::echo::{
    self, Claim, ClaimFilter, EchoEpoch, EchoFlow, EchoPending, EchoReceive, FragmentSink,
    Reservation, Unmatched,
};
use super::hints::{HintFlow, HintObservation, HintOrigin, HintOutcome, HintReport};
use super::hints::{SentClass, SentDatagram};
use super::inner::{
    classify_inner, make_feedback, FeedbackContext, FeedbackLimiter, FeedbackOutcome, FragmentStep,
    InnerDisposition, InnerError, Ipv4Fragmenter, LinkLayer,
};
use super::responder::{
    self, AckReservation, ResponderCredential, ResponderEpoch, ResponderFlow, ResponderPending,
};
use super::secret::SecretKey;
use super::shared::{Accounting, Initiator, INIT_TURN_RETRY_MS};
use super::{
    Actions, Binding, CapabilityOutcome, Config, Controller, Event, EventError, Family,
    InnerHandling, InnerIpBytes, IpPacketBytes, LocalFailure, MonotonicMillis, Policy,
    ProbeRequest, Qualification, Reason, RequestKind, Scope, SecondaryConfig, SecondaryOutcome,
    SecondaryScope, SendHandle, State, Status, TargetId, Tier, UdpPayloadBytes,
};
use crate::noise::budget::{transport_frame, transport_plaintext_room};
use crate::noise::errors::WireGuardError;
use crate::noise::op_report::PacketKind;
use crate::noise::pmtu_control::{
    AnswerHold, AnswerRefusal, Completion, ControlConfig, ControlEntropy, ControlSizes,
    Disposition as Control, EncodeInput, Ingress, Limits, MandatoryRefusal, MandatorySizes,
    OsEntropy, PathCodec, PmtuControl, Refusal, SecondaryRx, SharedAdmission, MAX_U, SUPPORTED_V1,
};
use crate::noise::timers::PmtuTick;
use crate::noise::{Tunn, TunnResult};

/// Profile 1 refuses a configured outer cap above this (R3 section 8).
pub const PROFILE_MAX_OUTER: u32 = 1500;
/// The UDP header.
const UDP_HEADER: u32 = 8;
/// The initial T, and its floor.
const T_START_MS: u64 = 16000;
/// Pending output-cancellation records an owner may hold.
const MAX_CANCELLATIONS: usize = 3;
/// Tentative candidate tokens an owner remembers with their sources.
const MAX_CANDIDATES: usize = 8;
/// The largest original IPv4 packet one context may retain.
const MAX_ORIGINAL: usize = 65535;
/// The largest generated feedback packet (an IPv6 PTB).
const MAX_FEEDBACK: usize = 1280;
/// The largest quote a host size report may carry.
pub(crate) const MAX_QUOTE: usize = 1280;

// ------------------------------------------------------------------ public vocabulary

/// R3 host_features: every bit the enabled initial scope requires.
pub const HOST_FEEDBACK_INJECTION: u32 = 1;
pub const HOST_ENCRYPTED_FRAGMENTS: u32 = 2;
pub const HOST_IPV6_UNSUPPORTED: u32 = 4;
pub(crate) const HOST_FEATURES_REQUIRED: u32 =
    HOST_FEEDBACK_INJECTION | HOST_ENCRYPTED_FRAGMENTS | HOST_IPV6_UNSUPPORTED;

/// R3 qualification bits; E requires all of them.
pub const QUAL_DIRECT_UDP: u32 = 1;
pub const QUAL_NO_FRAGMENTATION: u32 = 2;
pub const QUAL_CACHE_BYPASS: u32 = 4;
pub const QUAL_ONE_DATAGRAM: u32 = 8;
pub const QUAL_EXACT_RECEIVE: u32 = 16;
pub(crate) const QUAL_ALL: u32 = 31;

/// R3 result event_flags.
pub mod flags {
    pub const INPUT_ACCEPTED: u32 = 1;
    pub const PEER_AUTHENTICATED: u32 = 2;
    pub const PATH_ADOPTED: u32 = 4;
    pub const SESSION_CHANGED: u32 = 8;
    pub const MORE_WORK: u32 = 16;
    pub const HANDLE_VALID: u32 = 32;
    pub const PROBE_OUTPUT: u32 = 64;
    pub const CONTROL_OUTPUT: u32 = 128;
    pub const APPLICATION_OUTPUT: u32 = 256;
    /// A request to the configured secondary target. Never set on a context
    /// attached without the additions of [`super::AttachExtras`].
    pub const SECONDARY_OUTPUT: u32 = 512;
    /// The received datagram was the secondary's reserved reply: consumed,
    /// never delivered; the outcome's `secondary` says what became of it.
    pub const SECONDARY_CONSUMED: u32 = 1024;
}

/// The function results of R3 section 9, as one Rust error type. The
/// discriminant is the positive magnitude the C API returns negated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnerError {
    InvalidRecord = 1,
    Unsupported = 2,
    InvalidBounds = 3,
    Busy = 4,
    TransportUnqualified = 5,
    BootstrapProfileTooLarge = 6,
    StaleHandle = 7,
    DestinationTooSmall = 8,
    Entropy = 9,
    UnsupportedAdapter = 10,
    Unavailable = 11,
    OversizedInner = 12,
    InnerIpv6Unsupported = 13,
    SendOutcomeUnknown = 14,
}

/// What a successful call produced: R3 returns 0, 1 and 2.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallDisposition {
    Output = 0,
    NoOutput = 1,
    Backpressure = 2,
}

/// R3 result kinds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutputKind {
    None = 0,
    Network = 1,
    InnerIpv4 = 2,
    InnerIpv6 = 3,
    Feedback = 4,
    StatusChanged = 5,
    Canceled = 6,
}

/// What became of a claimed secondary reply (contract section 13.3).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SecondaryDisposition {
    /// The datagram was not a claimed secondary reply.
    #[default]
    None = 0,
    /// It verified against the live sized probe.
    Evidence = 1,
    /// It verified against the live readiness request.
    Readiness = 2,
    /// It names no field set the live request carried.
    ConsumedUnmatched = 3,
    /// Late, retired, duplicate, or of another epoch, session or path.
    ConsumedStale = 4,
    /// Its headers, lengths or checksums are not a reply's.
    ConsumedMalformed = 5,
    ConsumedFragment = 6,
    /// The host reported a truncated or inexact receive.
    ConsumedInexact = 7,
}

/// The R3 status reason namespace, 0..=21, including the owner's own
/// reasons the pure controller never produces (17, 18, 19), and the
/// secondary and hint reasons 22..=28.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum OwnerReason {
    None = 0,
    Config = 1,
    PathChanged = 2,
    SessionChanged = 3,
    EvidenceExpired = 4,
    ConfirmationDeferred = 5,
    CapabilityUnconfirmed = 6,
    UnsupportedVersion = 7,
    TransportNotQualified = 8,
    BootstrapProfileTooLarge = 9,
    LocalBound = 10,
    NoReturnEvidence = 11,
    SendOutcomeUnknown = 12,
    Idle = 13,
    ProfileChanged = 14,
    Disabled = 15,
    ContradictorySizes = 16,
    LegacyApiRefused = 17,
    PartialDrop = 18,
    OversizedInner = 19,
    ActivationExpired = 20,
    ReadinessHandoffExpired = 21,
    SecondaryUnreachable = 22,
    TargetChanged = 23,
    CredentialChanged = 24,
    RequestResponseFailure = 25,
    OsHint = 26,
    TargetNotRouted = 27,
    SecondaryUnsupportedProfile = 28,
}

impl From<Reason> for OwnerReason {
    fn from(r: Reason) -> Self {
        match r {
            Reason::None => Self::None,
            Reason::Config => Self::Config,
            Reason::PathChanged => Self::PathChanged,
            Reason::SessionChanged => Self::SessionChanged,
            Reason::EvidenceExpired => Self::EvidenceExpired,
            Reason::ConfirmationDeferred => Self::ConfirmationDeferred,
            Reason::CapabilityUnconfirmed => Self::CapabilityUnconfirmed,
            Reason::UnsupportedVersion => Self::UnsupportedVersion,
            Reason::TransportNotQualified => Self::TransportNotQualified,
            Reason::BootstrapProfileTooLarge => Self::BootstrapProfileTooLarge,
            Reason::LocalBound => Self::LocalBound,
            Reason::NoReturnEvidence => Self::NoReturnEvidence,
            Reason::SendOutcomeUnknown => Self::SendOutcomeUnknown,
            Reason::Idle => Self::Idle,
            Reason::ProfileChanged => Self::ProfileChanged,
            Reason::Disabled => Self::Disabled,
            Reason::ContradictorySizes => Self::ContradictorySizes,
            Reason::ActivationExpired => Self::ActivationExpired,
            Reason::ReadinessHandoffExpired => Self::ReadinessHandoffExpired,
            Reason::SecondaryUnreachable => Self::SecondaryUnreachable,
            Reason::TargetChanged => Self::TargetChanged,
            Reason::CredentialChanged => Self::CredentialChanged,
            Reason::RequestResponseFailure => Self::RequestResponseFailure,
            Reason::OsHint => Self::OsHint,
            Reason::TargetNotRouted => Self::TargetNotRouted,
            Reason::SecondaryUnsupportedProfile => Self::SecondaryUnsupportedProfile,
        }
    }
}

/// `wgp_config_v1` with `Option` for every "0 = profile default" field.
/// Sizes are U. `maximum_u` is converted once, with the creating path's
/// actual IP header bytes, to the outer cap profile 1 bounds by 1500.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OwnerConfig {
    pub policy: Policy,
    pub family: Family,
    pub base_u: Option<u32>,
    pub floor_u: Option<u32>,
    pub maximum_u: Option<u32>,
    pub fallback_u: Option<u32>,
    pub bootstrap_u: Option<u32>,
    pub receive_max_u: Option<u32>,
    /// `HOST_*` bits; the enabled scope requires all three.
    pub host_features: u32,
    pub profile_id: u32,
}

/// The one configured secondary target (contract sections 7.1 and 8.1): the
/// target's own ICMP echo (`Tier::I`) or a BTPR1 responder (`Tier::R`).
/// Never chosen automatically; used only after E's terminal failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecondaryTarget {
    /// `Tier::I` or `Tier::R`.
    pub tier: Tier,
    /// The operator's assertion about where the target resides. It labels
    /// the scope of a confirmation; it is never evidence.
    pub scope: SecondaryScope,
    /// The inner source of every request: this host's address in the tunnel.
    pub source: IpAddr,
    pub target: IpAddr,
    /// The responder's UDP port; 0 for tier I.
    pub port: u16,
}

/// A responder credential: a nonzero key identifier and a 32-byte secret.
///
/// The library's copy of the secret lives in wiped storage from the moment
/// it is made and is wiped with this value, or as soon as the keys derived
/// from it exist. It is never formatted and cannot be read back.
///
/// ```compile_fail,E0616
/// fn read(c: boringtun::pmtu::SecondaryCredential) {
///     let _ = c.secret;
/// }
/// ```
#[derive(Debug)]
pub struct SecondaryCredential {
    key_id: u32,
    secret: SecretKey,
}

impl SecondaryCredential {
    /// `InvalidBounds` for a zero key identifier or an all-zero secret.
    pub fn new(key_id: u32, secret: &[u8; 32]) -> Result<Self, OwnerError> {
        if key_id == 0 || bool::from(secret[..].ct_eq(&[0u8; 32])) {
            return Err(OwnerError::InvalidBounds);
        }
        let secret = SecretKey::draw(|k| {
            k.copy_from_slice(secret);
            Ok::<(), OwnerError>(())
        })?;
        Ok(Self { key_id, secret })
    }

    fn derive(self) -> Result<ResponderCredential, OwnerError> {
        ResponderCredential::new(self.key_id, &self.secret).ok_or(OwnerError::InvalidBounds)
    }
}

/// What `wgp_config_v2` and `wgp_credential_v2` add to [`OwnerConfig`]. The
/// default adds nothing.
#[derive(Debug, Default)]
pub struct AttachExtras {
    pub secondary: Option<SecondaryTarget>,
    /// Present exactly for a `Tier::R` secondary.
    pub credential: Option<SecondaryCredential>,
    /// The host routes a secondary target into this tunnel's peer (contract
    /// section 5.4). Required to configure one, here or later: a host
    /// assertion about routing, never evidence of delivery.
    pub target_routed: bool,
    /// Accept outer size reports with [`PmtuTunnel::hint`].
    pub host_reports: bool,
}

/// `wgp_secondary_v2`: one same-path change of the configured secondary.
#[derive(Debug)]
pub enum SecondaryUpdate {
    /// Set the target and tier. A responder target is bound to one
    /// credential, so `Tier::R` needs one here; `Tier::I` takes none.
    Target {
        target: SecondaryTarget,
        credential: Option<SecondaryCredential>,
    },
    /// Replace the credential of the configured responder.
    Credential(SecondaryCredential),
    /// Remove the configured secondary.
    Disable,
}

/// `wgp_path_v1`: a trusted host route/socket fact. Tokens are the host's
/// never-reused generations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PathFacts {
    pub path_generation: u64,
    pub profile_generation: u64,
    /// The local hard ceiling of the route/socket, in U.
    pub hard_u: u32,
    /// The actual outer IP header bytes this path's datagrams carry.
    pub ip_header_bytes: u32,
    /// `QUAL_*` bits read back from the actual socket.
    pub qualification_bits: u32,
    pub family: Family,
}

/// `wgp_rx_v1`: tentative ingress metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RxFacts {
    pub candidate_path: PathFacts,
    pub source: SocketAddr,
    /// The full UDP payload length the socket reported.
    pub original_u: u32,
    pub truncated: bool,
    pub retired_socket: bool,
}

/// `wgp_limits_v1`: the call's three nonzero ceilings, in U.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CallLimits {
    pub transport_u: u32,
    pub control_u: u32,
    pub candidate_u: u32,
}

/// `wgp_inner_v1`: local feedback sources the host has assigned.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InnerFacts {
    pub local_ipv4: Option<Ipv4Addr>,
    pub local_ipv6: Option<Ipv6Addr>,
}

/// The `wgp_event_v1` Refused codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefusedCode {
    /// A size refusal with no numeric MTU: never evidence.
    SizeWithoutMtu,
    /// A local interface bound; `Some` lowers the path's hard cap only.
    LocalInterfaceBound(Option<u32>),
    QueuePressure,
    Other,
}

/// `wgp_event_v1` without the presence encoding. Host input is never
/// evidence: there is no ACK or capability event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostEvent {
    Sent {
        handle: u64,
        path_generation: u64,
        profile_generation: u64,
        actual_u: u32,
        accepted_at: MonotonicMillis,
    },
    WouldBlock {
        handle: u64,
        path_generation: u64,
        profile_generation: u64,
    },
    Refused {
        handle: u64,
        path_generation: u64,
        profile_generation: u64,
        code: RefusedCode,
    },
    OutcomeUnknown {
        handle: u64,
        path_generation: u64,
        profile_generation: u64,
    },
    Writable {
        handle: u64,
        path_generation: u64,
        profile_generation: u64,
    },
    Activate {
        path_generation: u64,
        profile_generation: u64,
    },
}

/// `wgp_update_v1`: the attached update surface. `None` leaves a value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProfileUpdate {
    pub content_padding_mtu: Option<u32>,
    pub keepalive_range: Option<(u32, u32)>,
    pub new_profile_generation: u64,
}

/// `wgp_result_v1` with `Option` for presence. `code` is `Err` for a
/// negative function result; the other fields are still meaningful then
/// (flags can accompany an error after a state commit).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CallOutcome {
    pub code: Result<CallDisposition, OwnerError>,
    pub kind: OutputKind,
    /// Network outputs: the completion handle; cancellations: the canceled one.
    pub handle: Option<u64>,
    /// The host path token the output must be routed by.
    pub path_generation: u64,
    pub session_generation: Option<u64>,
    pub profile_generation: u64,
    pub evidence_generation: u64,
    /// Bytes of `dst` the output occupies.
    pub output_len: u32,
    pub required_len: Option<u32>,
    pub allowed_len: Option<u32>,
    pub input_consumed: bool,
    /// For a network output, its local deadline (`now >= deadline` expires
    /// it unsent); otherwise the context's next deadline.
    pub next_deadline: Option<MonotonicMillis>,
    pub event_flags: u32,
    pub reason: OwnerReason,
    /// A read's claimed secondary reply, if it was one.
    pub secondary: SecondaryDisposition,
}

/// `wgp_status_v1`, and the additions of `wgp_status_v2`, with `Option` for every presence bit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OwnerStatus {
    pub state: State,
    pub tier: Tier,
    pub capability: CapabilityOutcome,
    pub reason: OwnerReason,
    pub path_generation: u64,
    pub session_generation: Option<u64>,
    pub profile_generation: u64,
    pub evidence_generation: u64,
    pub operational_u: Option<u32>,
    pub configured_u: u32,
    pub hinted_u: Option<u32>,
    pub confirmed_u: Option<u32>,
    pub inner_mps: Option<u32>,
    pub upper_u: Option<u32>,
    pub confirmation_age_ms: Option<u64>,
    pub next_deadline: Option<MonotonicMillis>,
    pub inner_ipv6_unsupported: bool,
    pub provisional: bool,
    pub attempts: u32,
    pub queued_inner_bytes: u32,
    pub pending_count: u32,
    pub confirmation_due: Option<MonotonicMillis>,
    pub evidence_expiry: Option<MonotonicMillis>,
    pub activation_deadline: Option<MonotonicMillis>,
    pub readiness_deadline: Option<MonotonicMillis>,
    pub evidence_scope: Scope,
    pub upper_provenance: u32,
    pub operational_provenance: u32,
    pub observed_u: Option<u32>,
    pub outstanding_outputs: u32,
    pub inbound_base_seen: bool,
    pub secondary: SecondaryOutcome,
    /// The configured secondary's scope assertion.
    pub secondary_scope: Option<SecondaryScope>,
    /// Counts committed changes of the configured secondary.
    pub secondary_generation: u64,
    /// The request/response upper bound of the secondary search.
    pub rr_upper_u: Option<u32>,
    pub local_bound_u: Option<u32>,
    /// The latest validated outer size report: a diagnostic, never evidence.
    pub os_hint: Option<HintObservation>,
    pub search_bound_u: Option<u32>,
    pub l_hint_cap_u: Option<u32>,
    /// The last claimed reply's datagram size: a diagnostic, never evidence.
    pub reverse_envelope_u: Option<u32>,
    pub hints_applied: u32,
    pub hints_ignored: u32,
    /// Claimed replies that were not evidence.
    pub claimed_unmatched: u32,
}

// ------------------------------------------------------------------ capability

/// The owning capability: the never-reused token an owner attached a
/// tunnel with. Constructed only here, never cloned, so no other code can
/// bypass the attachment guard; the tunnel compares it with its own record.
pub(crate) struct Attachment {
    token: u64,
}

impl Attachment {
    pub(crate) fn token(&self) -> u64 {
        self.token
    }
}

impl std::fmt::Debug for Attachment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Attachment")
    }
}

// ------------------------------------------------------------------ owner state

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Class {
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
    const ALL: [Class; 3] = [Class::Initiated, Class::Response, Class::Ordinary];
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OutState {
    /// Returned to the host, not yet reported sent.
    Ready,
    /// WouldBlock: the host keeps the same bytes until Writable.
    Blocked,
    /// Initiated only: fully sent, metadata kept until ACK or timeout.
    Accepted { network_deadline: u64 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    CapReq,
    Probe,
    ControlAck,
    WgResponse,
    Cookie,
    Data,
    Fragment,
    Timer,
    Drain,
    Handshake,
    SecondaryReadiness,
    SecondaryProbe,
}

impl Kind {
    fn flags(self) -> u32 {
        match self {
            Kind::Probe => flags::PROBE_OUTPUT,
            Kind::SecondaryReadiness => flags::CONTROL_OUTPUT | flags::SECONDARY_OUTPUT,
            Kind::SecondaryProbe => flags::PROBE_OUTPUT | flags::SECONDARY_OUTPUT,
            Kind::Data | Kind::Fragment | Kind::Drain => flags::APPLICATION_OUTPUT,
            _ => flags::CONTROL_OUTPUT,
        }
    }
}

/// The send-time correlation window of one transport frame (contract section
/// 10.3): its actual prefix length and the 32 bytes after it. The host holds
/// the datagram, so this is what a later size report is matched against.
#[derive(Clone, Copy, Debug)]
struct Window {
    prefix: u16,
    bytes: [u8; Window::LEN],
}

impl Window {
    const LEN: usize = 32;

    /// The window of `datagram` framed with `prefix` bytes of S4; `None`
    /// unless its producer framed it as transport (`produced`).
    fn of(kind: Kind, produced: PacketKind, prefix: usize, datagram: &[u8]) -> Option<Self> {
        let transport = match kind {
            Kind::CapReq
            | Kind::Probe
            | Kind::SecondaryReadiness
            | Kind::SecondaryProbe
            | Kind::ControlAck
            | Kind::Data
            | Kind::Fragment
            | Kind::Drain => true,
            Kind::WgResponse | Kind::Timer => matches!(
                produced,
                PacketKind::TransportKeepalive | PacketKind::TransportData
            ),
            Kind::Handshake | Kind::Cookie => false,
        };
        let window = datagram.get(prefix..prefix.checked_add(Self::LEN)?)?;
        transport.then_some(())?;
        Some(Self {
            prefix: u16::try_from(prefix).ok()?,
            bytes: <[u8; Self::LEN]>::try_from(window).ok()?,
        })
    }
}

/// One owned output: metadata only; the host holds the bytes.
#[derive(Clone, Copy, Debug)]
struct Output {
    handle: u64,
    kind: Kind,
    /// The controller/codec handle of an initiated or E response output.
    internal: Option<SendHandle>,
    binding: Option<Binding>,
    /// Internal and host generations it was framed under.
    path: u64,
    host_path: u64,
    profile: u64,
    host_profile: u64,
    /// The session whose keys sealed a transport frame.
    session: Option<u64>,
    data: bool,
    len: u32,
    /// Which of a call's host caps bounds it: checked again at every call
    /// that supplies limits, until it is sent.
    cap: CapClass,
    state: OutState,
    /// When it was returned to the host.
    issued_at: u64,
    /// `now >= deadline` expires it unsent.
    deadline: u64,
    /// Kept only while host reports are enabled.
    window: Option<Window>,
}

/// The host cap of `wgp_limits_v1` that bounds an output: transport frames
/// (data, fragments, drains, keepalives), control datagrams (handshakes, WG
/// responses, cookie replies, junk, imitation, CAP_REQ and E responses), and
/// the one-call candidate cap, for a PROBE only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CapClass {
    Transport,
    Control,
    Candidate,
}

impl CapClass {
    fn of(kind: Kind, produced: PacketKind) -> Self {
        match kind {
            Kind::Data | Kind::Fragment | Kind::Drain => CapClass::Transport,
            Kind::Probe | Kind::SecondaryProbe => CapClass::Candidate,
            Kind::SecondaryReadiness
            | Kind::CapReq
            | Kind::ControlAck
            | Kind::Cookie
            | Kind::Handshake => CapClass::Control,
            // A timer output or a WG answer is a transport keepalive or a
            // control datagram, as the producing site recorded it.
            Kind::Timer | Kind::WgResponse => match produced {
                PacketKind::TransportData | PacketKind::TransportKeepalive => CapClass::Transport,
                _ => CapClass::Control,
            },
        }
    }

    fn limit(self, host: Limits) -> u32 {
        let (transport, control, candidate) = host.parts();
        match self {
            CapClass::Transport => transport,
            CapClass::Control => control,
            CapClass::Candidate => candidate,
        }
    }
}

/// The current trusted path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PathState {
    facts: PathFacts,
    /// The internal generation the controller and codec know it by.
    internal: u64,
    /// The remote endpoint authenticated on this path, once known.
    endpoint: Option<SocketAddr>,
}

/// The validated configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Settings {
    policy: Policy,
    config_family: Family,
    base_u: Option<u32>,
    floor_u: Option<u32>,
    max_outer: u32,
    fallback_u: Option<u32>,
    bootstrap_u: Option<u32>,
    receive_max_u: u32,
}

/// A host-visible notice the next poll returns after cancellations.
#[derive(Debug)]
enum Notice {
    /// Eligible feedback for a retained original's terminal loss.
    Feedback { packet: Vec<u8>, reserved: usize },
    /// A status-only terminal loss.
    PartialDrop,
}

struct Retained {
    cursor: Ipv4Fragmenter,
    reserved: usize,
    /// The final piece is out and not yet terminal: the original and its
    /// reservation stay until its Sent (released) or its cancellation or
    /// failure (one partial drop, with eligible feedback).
    final_out: bool,
}

/// Bounded local counters; counts only.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Counters {
    pub(crate) sent: u64,
    pub(crate) would_block: u64,
    pub(crate) refused: u64,
    pub(crate) unknown: u64,
    pub(crate) canceled: u64,
    pub(crate) expired: u64,
    pub(crate) deferred: u64,
    pub(crate) encode_refused: u64,
    pub(crate) response_dropped: u64,
    pub(crate) response_refused: u64,
    pub(crate) cookie_dropped: u64,
    pub(crate) inbound_gated: u64,
    pub(crate) partial_drops: u64,
    pub(crate) feedback_generated: u64,
    pub(crate) feedback_suppressed: u64,
    pub(crate) controller_errors: u64,
    pub(crate) retired_input: u64,
    pub(crate) control_malformed: u64,
    pub(crate) legacy_refused: u64,
    /// Unsent outputs a smaller host cap canceled.
    pub(crate) host_cap_canceled: u64,
    /// Authenticated handshakes not committed because their answer could
    /// not be owned after the receive's own effects (`AnswerHold`).
    pub(crate) answer_held: u64,
    /// Committed mandatory WG answers that found no owner: must stay 0.
    pub(crate) answer_lost: u64,
}

/// A destroyed context never holds a place in the initiation queue.
impl Drop for Owner {
    fn drop(&mut self) {
        self.leave_queue();
    }
}

/// See the module documentation.
pub(crate) struct Owner {
    cap: Attachment,
    accounting: Arc<Accounting>,
    entropy: Box<dyn ControlEntropy + Send>,
    settings: Settings,
    mandatory: MandatorySizes,
    controller: Controller,
    ctx: PmtuControl,
    path: PathState,
    /// The highest host path token ever seen: a trusted path or a candidate.
    max_token: u64,
    /// The tentative candidate tokens observed since the last path change,
    /// each with the one source it was observed with: the most recent
    /// `MAX_CANDIDATES`, oldest first (see `tentative_token_ok`).
    candidates: VecDeque<(u64, SocketAddr)>,
    profile: u64,
    host_profile: u64,
    outputs: [Option<Output>; 3],
    cancellations: VecDeque<(u64, OwnerReason)>,
    /// The last handle allocated; handles start at 1 and never wrap.
    last_handle: u64,
    pending_probe: Option<(ProbeRequest, u64)>,
    retained: Option<Retained>,
    notice: Option<Notice>,
    feedback: FeedbackLimiter,
    /// The feedback sources and inner MPS the retained original was
    /// accepted under, for its partial-drop feedback.
    inner_facts: InnerFacts,
    last_inner: Option<InnerIpBytes>,
    /// An initiation deferral's retry instant (host clock).
    retry_at: Option<u64>,
    /// A response deferral's own: ending the waiting initiation leaves it.
    /// It ends when the answer is serialized or gone.
    response_retry_at: Option<u64>,
    /// Waiting in the process initiation queue (left on serialization,
    /// detach or drop).
    queued: bool,
    /// When Noise's own timers next need service, in the host clock: the
    /// converted [`Tunn::pmtu_timer_wakeup`] as of the last call that
    /// entered. Part of the advertised deadline; see `noise_wake_at`.
    noise_wake: Option<u64>,
    /// A due Noise demand a poll could not produce waits until this instant
    /// (host clock), so a host following the deadline never spins on it.
    noise_retry_at: Option<u64>,
    /// The call in progress passed `enter`, so `now` is the host's time.
    entered: bool,
    /// Epoch nonces drawn before a mandatory-answer commit (at most two).
    prepared_nonces: VecDeque<[u8; 16]>,
    /// The host caps of the latest valid write, read or poll: completion
    /// events and status carry none, so these bound outputs the host holds.
    host_limits: Limits,
    last_now: u64,
    /// An Activate's handshake cycle still owed by the owner: the host time
    /// of that Activate. Held across temporary refusals (caps, `dst`, a busy
    /// ordinary class, pending records) and released only when this owner
    /// produces the handshake, when Noise takes the cycle over (a handshake
    /// or a burst under way), when a session is usable, or after
    /// `ACTIVATE_CYCLE_MS` -- never re-armed by a repeated Activate.
    wants_handshake: Option<u64>,
    stopped: Option<OwnerReason>,
    /// The status fingerprint last reported to the host.
    reported: Option<[u64; 6]>,
    legacy_pending: bool,
    counters: Counters,
    /// `Some` for an owner attached with the additions of [`AttachExtras`].
    extras: Option<Extras>,
    /// The configured secondary's adapter, while one is configured.
    secondary: Option<Secondary>,
    /// Claimed secondary replies that were not evidence; saturates.
    claimed_unmatched: u32,
    /// Every handle allocation with the cancellation records pending then.
    #[cfg(test)]
    pub(crate) draws: Vec<(u64, usize)>,
}

impl std::fmt::Debug for Owner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Owner")
            .field("path", &self.path)
            .field("profile", &self.profile)
            .field(
                "outputs",
                &self.outputs.iter().filter(|o| o.is_some()).count(),
            )
            .field("cancellations", &self.cancellations.len())
            .field("counters", &self.counters)
            .finish()
    }
}

fn u_ok(u: u32) -> bool {
    (1..=MAX_U).contains(&u)
}

/// The profile 1 initial base and floor U of a family on `headers` bytes.
fn family_bases(family: Family, headers: u32) -> Option<(u32, u32)> {
    match family {
        Family::Ipv4 => Some((1200, 548)),
        Family::Ipv6 => {
            let b = IpPacketBytes(1280).udp_payload(headers).ok()?.get();
            Some((b, b))
        }
    }
}

fn qualification(bits: u32) -> Qualification {
    Qualification {
        direct_udp: bits & QUAL_DIRECT_UDP != 0,
        no_fragmentation: bits & QUAL_NO_FRAGMENTATION != 0,
        cache_bypass: bits & QUAL_CACHE_BYPASS != 0,
        one_datagram: bits & QUAL_ONE_DATAGRAM != 0,
        exact_receive: bits & QUAL_EXACT_RECEIVE != 0,
    }
}

/// Bounds of one path record, before anything uses it.
fn check_path(p: &PathFacts) -> Result<(), OwnerError> {
    if p.path_generation == 0 || p.profile_generation == 0 {
        return Err(OwnerError::InvalidBounds);
    }
    if p.qualification_bits & !QUAL_ALL != 0 {
        return Err(OwnerError::Unsupported);
    }
    let headers_ok = match p.family {
        Family::Ipv4 => (20..=60).contains(&p.ip_header_bytes) && p.ip_header_bytes % 4 == 0,
        Family::Ipv6 => {
            (40..=1280).contains(&p.ip_header_bytes) && (p.ip_header_bytes - 40) % 8 == 0
        }
    };
    if !headers_ok || !u_ok(p.hard_u) {
        return Err(OwnerError::InvalidBounds);
    }
    // The outer packet must stay a representable IP datagram.
    match p.hard_u.checked_add(p.ip_header_bytes + UDP_HEADER) {
        Some(outer) if outer <= 65535 => Ok(()),
        _ => Err(OwnerError::InvalidBounds),
    }
}

fn check_limits(l: &CallLimits) -> Result<Limits, OwnerError> {
    Limits::new(l.transport_u, l.control_u, l.candidate_u).ok_or(OwnerError::InvalidBounds)
}

fn fresh_nonce(entropy: &mut dyn ControlEntropy) -> Result<[u8; 16], OwnerError> {
    crate::noise::pmtu_control::fresh_nonce(entropy).map_err(|_| OwnerError::Entropy)
}

impl Settings {
    /// Validate the configuration against the creating path; nothing spent.
    fn new(c: &OwnerConfig, path: &PathFacts) -> Result<Self, OwnerError> {
        let opt = |v: Option<u32>| match v {
            Some(u) if !u_ok(u) => Err(OwnerError::InvalidBounds),
            other => Ok(other),
        };
        let base_u = opt(c.base_u)?;
        let floor_u = opt(c.floor_u)?;
        let fallback_u = opt(c.fallback_u)?;
        let bootstrap_u = opt(c.bootstrap_u)?;
        let receive_max_u = opt(c.receive_max_u)?.unwrap_or(MAX_U);
        let headers = path.ip_header_bytes + UDP_HEADER;
        let max_outer = match opt(c.maximum_u)? {
            Some(u) => u.checked_add(headers).ok_or(OwnerError::InvalidBounds)?,
            None => PROFILE_MAX_OUTER,
        };
        if max_outer > PROFILE_MAX_OUTER || max_outer <= headers {
            return Err(OwnerError::InvalidBounds);
        }
        let (initial, floor) =
            family_bases(c.family, path.ip_header_bytes).ok_or(OwnerError::InvalidBounds)?;
        // A smaller same-path recovery cap may be carried in; nothing may
        // raise the profile's base, and the floor never descends below the
        // profile's or rises above its base.
        if base_u.is_some_and(|b| b > initial) || floor_u.is_some_and(|f| f < floor || f > initial)
        {
            return Err(OwnerError::InvalidBounds);
        }
        if let (Some(b), Some(f)) = (base_u, floor_u) {
            if f > b {
                return Err(OwnerError::InvalidBounds);
            }
        }
        Ok(Self {
            policy: c.policy,
            config_family: c.family,
            base_u,
            floor_u,
            max_outer,
            fallback_u,
            bootstrap_u,
            receive_max_u,
        })
    }

    /// The (initial, floor) a path of `family` uses: the configured values on
    /// the configured family, the profile's own after a family change. The
    /// configured values were checked against the creating path's profile;
    /// an IPv6 profile's base and floor follow the path's header bytes, so on
    /// a later path they are clamped into that path's profile (the floor
    /// within the profile's floor and base, the base no higher than the
    /// profile's and never below the floor), which the controller accepts.
    fn bases(&self, family: Family, headers: u32) -> Option<(u32, u32)> {
        let (base, floor) = family_bases(family, headers)?;
        if family == self.config_family {
            let floor = self.floor_u.map_or(floor, |f| f.clamp(floor, base));
            let initial = self.base_u.map_or(base, |b| b.min(base)).max(floor);
            Some((initial, floor))
        } else {
            Some((base, floor))
        }
    }

    fn bootstrap(&self, family: Family, headers: u32) -> Option<u32> {
        let (_, floor) = self.bases(family, headers)?;
        Some(match family == self.config_family {
            true => self.bootstrap_u.unwrap_or(floor),
            false => floor,
        })
    }

    fn outer_u(&self, headers: u32) -> Option<u32> {
        self.max_outer
            .checked_sub(headers + UDP_HEADER)
            .filter(|&u| u > 0)
    }
}

/// The controller configuration of a path.
fn controller_config(
    s: &Settings,
    mandatory: &MandatorySizes,
    peer: u64,
    p: &PathFacts,
) -> Result<Config, OwnerError> {
    let u = |v: u32| UdpPayloadBytes::new(v).map_err(|_| OwnerError::InvalidBounds);
    let headers = p.ip_header_bytes;
    let (initial, floor) = s
        .bases(p.family, headers)
        .ok_or(OwnerError::InvalidBounds)?;
    let bootstrap = s
        .bootstrap(p.family, headers)
        .ok_or(OwnerError::InvalidBounds)?;
    let outer_u = s.outer_u(headers).ok_or(OwnerError::InvalidBounds)?;
    Ok(Config {
        policy: s.policy,
        tier: Tier::E,
        secondary: None,
        family: p.family,
        peer,
        profile_id: 1,
        actual_ip_headers: headers,
        outer_cap: IpPacketBytes(s.max_outer),
        initial: u(initial)?,
        floor: u(floor)?,
        configured_max: u(outer_u)?,
        fallback: s.fallback_u.map(u).transpose()?,
        bootstrap: u(bootstrap)?,
        receive_max: u(s.receive_max_u)?,
        local_max: u(p.hard_u)?,
        serializer_max: u(MAX_U)?,
        mandatory_control: u(mandatory.max().max(1))?,
        capability_request: u(mandatory.cap_req)?,
        qualification: qualification(p.qualification_bits),
        inner_handling: InnerHandling::SUPPORTED,
    })
}

/// The codec sizes of a path.
fn codec_sizes(
    s: &Settings,
    mandatory: &MandatorySizes,
    p: &PathFacts,
) -> Result<ControlSizes, OwnerError> {
    let headers = p.ip_header_bytes;
    // The inbound gate is the family's own floor: a raised local floor
    // bounds what this side sends, not what the peer may confirm with.
    let (_, family_floor) = family_bases(p.family, headers).ok_or(OwnerError::InvalidBounds)?;
    let bootstrap = s
        .bootstrap(p.family, headers)
        .ok_or(OwnerError::InvalidBounds)?;
    let outer_u = s.outer_u(headers).ok_or(OwnerError::InvalidBounds)?;
    Ok(ControlSizes {
        receive_max_u: s.receive_max_u,
        local_max_u: outer_u.min(p.hard_u).clamp(1, MAX_U),
        response_cap_u: bootstrap.max(mandatory.ack).min(MAX_U),
        family_floor_u: family_floor,
    })
}

/// Every mandatory datagram fits the bootstrap cap of the path's family,
/// and that cap fits the outer cap and the path's hard ceiling.
fn bootstrap_fits(
    s: &Settings,
    mandatory: &MandatorySizes,
    p: &PathFacts,
) -> Result<(), OwnerError> {
    let headers = p.ip_header_bytes;
    let bootstrap = s
        .bootstrap(p.family, headers)
        .ok_or(OwnerError::InvalidBounds)?;
    let outer_u = s.outer_u(headers).ok_or(OwnerError::InvalidBounds)?;
    if mandatory.max() > bootstrap || bootstrap > outer_u.min(p.hard_u) {
        return Err(OwnerError::BootstrapProfileTooLarge);
    }
    if s.fallback_u.is_some_and(|f| f < mandatory.max()) {
        return Err(OwnerError::BootstrapProfileTooLarge);
    }
    Ok(())
}

fn status_reason(s: &Status) -> OwnerReason {
    OwnerReason::from(s.reason)
}

// ------------------------------------------------------------------ secondary and hint additions

/// What an owner attached with [`AttachExtras`] keeps of them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Extras {
    /// The host asserted `AttachExtras::target_routed`.
    routed: bool,
    host_reports: bool,
    /// The last target identity given to the controller: never reused, so
    /// setting a target is a target change even at the same address.
    last_target: u64,
}

struct Added {
    extras: Extras,
    secondary: Option<Secondary>,
}

/// Contract section 7.1 without the Device's interface facts, which a C host
/// covers with `AttachExtras::target_routed`.
fn unicast(a: IpAddr) -> bool {
    match a {
        IpAddr::V4(a) => {
            !(a.is_unspecified()
                || a.is_loopback()
                || a.is_multicast()
                || a.octets()[0] >= 240
                || a.is_link_local())
        }
        IpAddr::V6(a) => {
            !(a.is_unspecified()
                || a.is_loopback()
                || a.is_multicast()
                || (a.segments()[0] & 0xffc0) == 0xfe80
                || a.to_ipv4_mapped().is_some())
        }
    }
}

impl SecondaryTarget {
    fn inner_family(&self) -> Family {
        match self.target {
            IpAddr::V4(_) => Family::Ipv4,
            IpAddr::V6(_) => Family::Ipv6,
        }
    }

    /// The field values alone (create C2, update U4).
    fn check(&self) -> Result<(), OwnerError> {
        let port_ok = match self.tier {
            Tier::I => self.port == 0,
            Tier::R => self.port != 0,
            _ => false,
        };
        if !port_ok
            || self.source.is_ipv4() != self.target.is_ipv4()
            || !unicast(self.source)
            || !unicast(self.target)
            || self.source == self.target
        {
            return Err(OwnerError::InvalidBounds);
        }
        Ok(())
    }
}

/// Whether this build runs `tier` over `inner`: a responder over inner IPv6
/// has no approved runtime, as on the Device.
fn tier_supported(tier: Tier, inner: Family) -> bool {
    !(tier == Tier::R && inner == Family::Ipv6)
}

/// The admission of `attach_extended`, first failing check first: C1
/// credential presence, C2 values, C3 features, C4 readiness size, C5
/// required policy (contract section 13.4). Reads the tunnel's profile only.
fn admit(
    tunnel: &Tunn,
    config: &OwnerConfig,
    extras: &AttachExtras,
    path: &PathFacts,
) -> Result<Settings, OwnerError> {
    if config.profile_id != 1
        || config.host_features & !HOST_FEATURES_REQUIRED != 0
        || path.qualification_bits & !QUAL_ALL != 0
    {
        return Err(OwnerError::Unsupported);
    }
    let responder = extras.secondary.is_some_and(|s| s.tier == Tier::R);
    if responder != extras.credential.is_some() {
        return Err(OwnerError::InvalidRecord);
    }
    check_path(path)?;
    if path.family != config.family {
        return Err(OwnerError::InvalidBounds);
    }
    let settings = Settings::new(config, path)?;
    if let Some(s) = &extras.secondary {
        s.check()?;
    }
    let host = config.host_features & HOST_FEATURES_REQUIRED == HOST_FEATURES_REQUIRED;
    if extras.host_reports && !host {
        return Err(OwnerError::UnsupportedAdapter);
    }
    if let Some(s) = &extras.secondary {
        if !host || !extras.target_routed || !tier_supported(s.tier, s.inner_family()) {
            return Err(OwnerError::UnsupportedAdapter);
        }
        let (_, floor) = settings
            .bases(path.family, path.ip_header_bytes)
            .ok_or(OwnerError::InvalidBounds)?;
        let bootstrap = settings
            .bootstrap(path.family, path.ip_header_bytes)
            .ok_or(OwnerError::InvalidBounds)?;
        let s4 = tunnel.pmtu_transport_overhead().saturating_sub(32);
        let sizes = SecondaryConfig {
            tier: s.tier,
            inner_family: s.inner_family(),
            scope: s.scope,
            target: 1,
            credential: None,
        }
        .sizes(s4);
        if !sizes.is_some_and(|(_, ready)| ready.get() <= floor.min(bootstrap)) {
            return Err(OwnerError::UnsupportedAdapter);
        }
        if settings.policy == Policy::Required {
            return Err(OwnerError::UnsupportedAdapter);
        }
    }
    Ok(settings)
}

/// The inner endpoints of a secondary's requests, by tier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Flow {
    Echo(EchoFlow),
    Responder(ResponderFlow),
}

impl Flow {
    fn new(t: &SecondaryTarget) -> Option<Self> {
        match t.tier {
            Tier::R => ResponderFlow::new(t.source, t.target, t.port).map(Flow::Responder),
            _ => EchoFlow::new(t.source, t.target).map(Flow::Echo),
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

/// One adapter epoch, by tier (contract section 6.2). A responder's holds
/// no credential: replies are verified with the current one only.
enum Epoch {
    Echo(EchoEpoch),
    Responder(ResponderEpoch),
}

impl Epoch {
    /// Draw an epoch of `tier`; `None` when the entropy source fails. A
    /// draw the tier cannot use (a zero identifier) is drawn again.
    fn draw(tier: Tier, entropy: &mut dyn ControlEntropy) -> Option<Self> {
        for _ in 0..8 {
            let mut failed = false;
            let fill = |d: &mut [u8]| entropy.fill(d).map_err(|_| failed = true);
            let epoch = match tier {
                Tier::R => ResponderEpoch::draw(fill).map(Epoch::Responder),
                _ => EchoEpoch::draw(fill).map(Epoch::Echo),
            };
            if epoch.is_some() || failed {
                return epoch;
            }
        }
        None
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

    /// The library matcher of the request's tier (contract sections 7.3 and
    /// 8.6), with the epoch and credential in force now: the only source of
    /// secondary evidence.
    fn verify(
        &self,
        epoch: &Epoch,
        credential: Option<&ResponderCredential>,
        x: &[u8],
        receive: EchoReceive,
    ) -> Result<Event, Unmatched> {
        match (self, epoch, credential) {
            (Request::Echo(p), Epoch::Echo(e), _) => {
                echo::match_echo_reply(p, e, x, receive).map(Event::EchoReply)
            }
            (Request::Responder(p), Epoch::Responder(_), Some(c)) => {
                responder::match_responder_reply(p, c, x, receive).map(Event::ResponderReply)
            }
            _ => Err(Unmatched::Late),
        }
    }
}

/// The one request a reply can still be verified against.
struct Track {
    pending: Request,
    /// When the controller emitted it: its local deadline minus this is T.
    emitted: u64,
    /// The full local Sent's time: the network deadline is this plus T.
    accepted_at: Option<u64>,
    /// The controller retired it: replies are late.
    retired: bool,
    /// Its evidence was produced: a second reply is a duplicate.
    consumed: bool,
}

impl Track {
    fn network_deadline(&self) -> Option<u64> {
        let t = self
            .pending
            .probe()
            .local_deadline
            .0
            .saturating_sub(self.emitted);
        self.accepted_at.map(|at| at.saturating_add(t))
    }
}

/// The secondary adapter: the configured target and credential, its adapter
/// epochs, the one tracked request and the fragment sink. The claim filter
/// installed in the codec is derived from these.
struct Secondary {
    target: SecondaryTarget,
    /// The controller's identity of the target.
    token: u64,
    credential: Option<ResponderCredential>,
    /// (evidence generation, flow, epoch): the current one and at most one
    /// retained previous one, claim-only until the controller's expiry.
    epochs: Vec<(u64, Flow, Epoch)>,
    /// An epoch drawn before the change that needs it.
    spare: Option<Epoch>,
    pending: Option<Track>,
    sink: Option<FragmentSink>,
    reverse_envelope_u: Option<u32>,
}

impl Secondary {
    fn new(target: SecondaryTarget, token: u64, credential: Option<ResponderCredential>) -> Self {
        Self {
            target,
            token,
            credential,
            epochs: Vec::new(),
            spare: None,
            pending: None,
            sink: None,
            reverse_envelope_u: None,
        }
    }

    fn config(&self) -> SecondaryConfig {
        SecondaryConfig {
            tier: self.target.tier,
            inner_family: self.target.inner_family(),
            scope: self.target.scope,
            target: self.token,
            credential: self.credential.as_ref().map(ResponderCredential::token),
        }
    }

    /// The claim filter now (contract sections 6.1, 6.2 and 6.4). Forgotten
    /// epochs are dropped.
    fn filter(&mut self, controller: &Controller, now: u64) -> Option<ClaimFilter> {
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

/// The epoch label of a claimed unfragmented reply `x`: the ICMP identifier
/// of an echo reply, the destination port of a responder ACK.
fn reply_label(x: &[u8]) -> Option<Label> {
    let (protocol, at) = match x.first().map(|b| b >> 4) {
        Some(4) if x.len() >= 20 => (x[9], usize::from(x[0] & 0x0f) * 4),
        Some(6) if x.len() >= 40 => (x[6], 40),
        _ => return None,
    };
    let word = |at: usize| x.get(at..at + 2).map(|b| u16::from_be_bytes([b[0], b[1]]));
    match protocol {
        17 => word(at + 2).map(Label::Port),
        _ => word(at + 4).map(Label::Echo),
    }
}

fn disposition(why: Unmatched) -> SecondaryDisposition {
    match why {
        Unmatched::Fragment => SecondaryDisposition::ConsumedFragment,
        Unmatched::Inexact => SecondaryDisposition::ConsumedInexact,
        Unmatched::Late
        | Unmatched::StalePath
        | Unmatched::StaleSession
        | Unmatched::PreviousEpoch
        | Unmatched::Duplicate => SecondaryDisposition::ConsumedStale,
        Unmatched::Header
        | Unmatched::IpChecksum
        | Unmatched::Length
        | Unmatched::Type
        | Unmatched::IcmpChecksum
        | Unmatched::Udp => SecondaryDisposition::ConsumedMalformed,
        Unmatched::Source
        | Unmatched::Identifier
        | Unmatched::Sequence
        | Unmatched::Payload
        | Unmatched::Nonce
        | Unmatched::Filler
        | Unmatched::KeyId
        | Unmatched::Epoch
        | Unmatched::Mapping
        | Unmatched::ReceivedLength
        | Unmatched::RequestTag
        | Unmatched::AckTag => SecondaryDisposition::ConsumedUnmatched,
    }
}

impl Owner {
    /// `config` with the configured secondary where that path can carry it
    /// (SZ-ACCEPT, checked again at every path change), else without: E is
    /// never refused because of a secondary.
    fn with_secondary(&self, config: Config) -> Config {
        let with = Config {
            secondary: self.secondary.as_ref().map(Secondary::config),
            ..config
        };
        match with.secondary_accepted() {
            true => with,
            false => config,
        }
    }

    /// Bind an adapter epoch to the controller's evidence generation and
    /// install the claim filter that shows it (contract sections 6.1 and
    /// 6.2). A failed draw leaves the generation without one -- nothing is
    /// reserved and a request is refused locally -- until the next entry.
    /// A context without a secondary is not touched.
    fn sync_secondary(&mut self, now: u64) {
        let running = self.stopped.is_none() && self.controller.config().secondary.is_some();
        let generation = self.controller.status().binding.evidence;
        let Some(a) = self.secondary.as_mut() else {
            return;
        };
        if !running {
            a.epochs.clear();
            a.pending = None;
            a.sink = None;
            self.ctx.set_claim(None);
            return;
        }
        if let Some(flow) = Flow::new(&a.target) {
            let bound = |(g, f, _): &(u64, Flow, Epoch)| *g == generation && *f == flow;
            if !a.epochs.iter().any(bound) {
                let tier = a.target.tier;
                let epoch = match a.spare.take().filter(|e| e.tier() == tier) {
                    Some(e) => Some(e),
                    None => Epoch::draw(tier, self.entropy.as_mut()),
                };
                if let Some(epoch) = epoch {
                    a.epochs.retain(|(g, _, _)| *g != generation);
                    a.epochs.push((generation, flow, epoch));
                    if a.epochs.len() > 2 {
                        a.epochs.remove(0);
                    }
                }
            }
        }
        let filter = a.filter(&self.controller, now);
        self.ctx.set_claim(filter);
    }

    /// Serialize a secondary request (contract sections 4, 7.2 and 8.3): the
    /// epoch of the request's evidence generation, a fresh nonce drawn only
    /// after every codec refusal, and the exact inner packet sealed by the
    /// codec. Every refusal spends nothing.
    #[allow(clippy::type_complexity)]
    fn seal_secondary(
        &mut self,
        tunnel: &mut Tunn,
        admission: &mut SharedAdmission,
        input: EncodeInput<'_>,
        dst: &mut [u8],
    ) -> Result<(usize, usize, Event, SendHandle, Binding, RequestKind), Refusal> {
        let request = *input.request;
        let emitted = input.emitted_at.0;
        let generation = self.controller.status().secondary_generation;
        let Owner {
            secondary,
            entropy,
            ctx,
            ..
        } = self;
        let a = secondary.as_mut().ok_or(Refusal::Disabled)?;
        let flow = Flow::new(&a.target).ok_or(Refusal::Disabled)?;
        let target = TargetId {
            id: a.token,
            generation,
        };
        let epoch = &a
            .epochs
            .iter()
            .find(|(g, f, _)| *g == request.binding.evidence && *f == flow)
            .ok_or(Refusal::EntropyFailure)?
            .2;
        let credential = a.credential.as_ref();
        let mut built = None;
        let mut build = |inner: &mut [u8]| {
            if inner.len() < flow.min_inner() {
                return Err(Refusal::SizeMismatch);
            }
            let nonce = fresh_nonce(entropy.as_mut()).map_err(|_| Refusal::EntropyFailure)?;
            let sequence = request.id.sequence;
            built = Some(match (epoch, flow, credential) {
                (Epoch::Echo(e), Flow::Echo(f), _) => Request::Echo(EchoPending {
                    request: echo::write_request(e, f, sequence, nonce, inner)
                        .map_err(|_| Refusal::SizeMismatch)?,
                    probe: request,
                    target,
                }),
                (Epoch::Responder(e), Flow::Responder(f), Some(c)) => {
                    let u = request.target.get();
                    Request::Responder(ResponderPending {
                        request: responder::write_request(c, e, f, sequence, nonce, u, inner)
                            .map_err(|_| Refusal::SizeMismatch)?,
                        probe: request,
                        target,
                    })
                }
                _ => return Err(Refusal::Disabled),
            });
            Ok(())
        };
        let base = dst.as_ptr();
        let encoded = tunnel
            .pmtu_seal_inner(ctx, admission, input, &mut build, dst)
            .map(|e| {
                (
                    offset_of(base, e.bytes.as_ptr()),
                    e.bytes.len(),
                    e.serialized(),
                    e.handle,
                    e.binding,
                    e.kind,
                )
            })?;
        a.pending = built.map(|pending| Track {
            pending,
            emitted,
            accepted_at: None,
            retired: false,
            consumed: false,
        });
        Ok(encoded)
    }

    /// One claimed packet (contract sections 5.4, 6 and 7.3), already
    /// authenticated and replay-checked by the tunnel: the fragment rules,
    /// then the library matcher against the one tracked request. Only a
    /// verified reply reaches the controller. The host's routing assertion
    /// stands in for the Device's AllowedIPs step.
    fn secondary_received(&mut self, rx: SecondaryRx, x: &[u8], now: u64) -> SecondaryDisposition {
        match self.match_secondary(rx, x) {
            Ok((event, handle)) => {
                let kind = self
                    .secondary
                    .as_ref()
                    .and_then(|a| a.pending.as_ref())
                    .map(|t| t.pending.probe().kind);
                self.event(now, event);
                // The reply ends the request's codec lifecycle as a matched
                // ACK does; an accepted output leaves its slot with it.
                if self.ctx.secondary_receipt(handle, rx.facts.arrived_at) {
                    self.drop_accepted(handle);
                }
                match kind {
                    Some(RequestKind::SecondaryReadiness) => SecondaryDisposition::Readiness,
                    _ => SecondaryDisposition::Evidence,
                }
            }
            Err(why) => {
                self.claimed_unmatched = self.claimed_unmatched.saturating_add(1);
                disposition(why)
            }
        }
    }

    fn match_secondary(
        &mut self,
        rx: SecondaryRx,
        x: &[u8],
    ) -> Result<(Event, SendHandle), Unmatched> {
        let generation = self.controller.status().binding.evidence;
        let arrival = rx.facts.arrived_at.0;
        let a = self.secondary.as_mut().ok_or(Unmatched::Late)?;
        a.reverse_envelope_u = Some(rx.facts.original_u);
        match rx.claim {
            Claim::FirstFragment {
                source,
                destination,
                protocol,
                id,
            } => {
                // Section 6.4: the live request's network deadline, else
                // arrival + T_start.
                let deadline = a
                    .pending
                    .as_ref()
                    .filter(|t| !t.retired && !t.consumed)
                    .and_then(Track::network_deadline)
                    .filter(|&d| arrival < d);
                a.sink = Some(FragmentSink {
                    source,
                    destination,
                    protocol,
                    id,
                    expires: deadline.unwrap_or(arrival.saturating_add(T_START_MS)),
                });
                return Err(Unmatched::Fragment);
            }
            Claim::Fragment => return Err(Unmatched::Fragment),
            Claim::Reply => {}
        }
        if rx.facts.path_adopted {
            // The adoption retired the request before this dispatch.
            return Err(Unmatched::StalePath);
        }
        let label = reply_label(x);
        let none_pending = a.pending.is_none();
        let Some(track) = a
            .pending
            .as_mut()
            .filter(|t| label == Some(t.pending.label()))
        else {
            // The current epoch's label with nothing pending (section 6.3),
            // or a retained previous epoch's, claim-only (section 6.2).
            let named = |(_, _, e): &&(u64, Flow, Epoch)| Some(e.label()) == label;
            let current = a.epochs.iter().filter(named).any(|e| e.0 == generation);
            let previous = a.epochs.iter().any(|e| named(&e));
            return Err(match (current, previous) {
                (true, _) => Unmatched::Late,
                (false, true) => Unmatched::PreviousEpoch,
                (false, false) if none_pending => Unmatched::Late,
                (false, false) => Unmatched::Identifier,
            });
        };
        let (_, _, epoch) = a
            .epochs
            .iter()
            .find(|(g, f, e)| {
                *g == track.pending.probe().binding.evidence
                    && *f == track.pending.flow()
                    && e.label() == track.pending.label()
            })
            .ok_or(Unmatched::Late)?;
        let receive = EchoReceive {
            decrypt_session: rx.facts.decrypt_session,
            exact: rx.facts.exact,
            arrived_at: rx.facts.arrived_at,
        };
        let credential = a.credential.as_ref();
        if track.consumed {
            track.pending.verify(epoch, credential, x, receive)?;
            return Err(Unmatched::Duplicate);
        }
        // Deadlines first (`now >= deadline`); an earlier attempt's reply is
        // late too (section 6.3).
        if track.retired
            || track.network_deadline().is_some_and(|d| arrival >= d)
            || track.pending.other_attempt(x)
        {
            return Err(Unmatched::Late);
        }
        let event = track.pending.verify(epoch, credential, x, receive)?;
        track.consumed = true;
        Ok((event, track.pending.probe().handle))
    }

    /// Drop the accepted initiated output of `handle`. One the host still
    /// holds is kept: its own Sent or cancellation completes it.
    fn drop_accepted(&mut self, handle: SendHandle) {
        let slot = &mut self.outputs[Class::Initiated.index()];
        if self.ctx.initiated_handle() != Some(handle)
            && slot.is_some_and(|o| {
                o.internal == Some(handle) && matches!(o.state, OutState::Accepted { .. })
            })
        {
            *slot = None;
        }
    }

    /// End a fully Sent request that a secondary update or a size report
    /// canceled (contract section 13.4, ABI-RETIRE): its owner metadata and
    /// codec identity go before another candidate can be offered, with no
    /// kind 6 -- the host gave the datagram up at its Sent.
    fn retire(&mut self, handle: SendHandle, now: u64) {
        self.ctx
            .initiated_completion(handle, Completion::Canceled, MonotonicMillis(now));
        self.drop_accepted(handle);
    }

    // -------------------------------------------------------- updates

    /// U2 and U3 of `secondary_v2`: the context has the additions, the
    /// selected tier's features are there, and the policy allows a
    /// secondary. `enables`: the target tier and inner family a target
    /// update selects.
    pub(crate) fn secondary_gate(
        &self,
        selects: Option<(Tier, Family)>,
        enabling: bool,
    ) -> Result<(), OwnerError> {
        let Some(extras) = self.extras else {
            return Err(OwnerError::UnsupportedAdapter);
        };
        if let Some((tier, inner)) = selects {
            if !extras.routed || !tier_supported(tier, inner) {
                return Err(OwnerError::UnsupportedAdapter);
            }
        }
        if enabling && self.settings.policy == Policy::Required {
            return Err(OwnerError::UnsupportedAdapter);
        }
        Ok(())
    }

    fn secondary_call(
        &mut self,
        tunnel: &mut Tunn,
        update: SecondaryUpdate,
        now: MonotonicMillis,
    ) -> Result<(), OwnerError> {
        // U2, U3
        let selects = match &update {
            SecondaryUpdate::Target { target, .. } => Some((target.tier, target.inner_family())),
            _ => None,
        };
        let enabling = !matches!(update, SecondaryUpdate::Disable);
        self.secondary_gate(selects, enabling)?;
        // U4
        let current = self.secondary.as_ref().map(|a| a.target.tier);
        match &update {
            SecondaryUpdate::Target { target, credential } => {
                target.check()?;
                if (target.tier == Tier::R) != credential.is_some() {
                    return Err(OwnerError::InvalidBounds);
                }
            }
            SecondaryUpdate::Credential(_) if current != Some(Tier::R) => {
                return Err(OwnerError::InvalidBounds);
            }
            SecondaryUpdate::Disable if current.is_none() => {
                return Err(OwnerError::InvalidBounds);
            }
            _ => {}
        }
        // U5: the resulting secondary against the configured floor and
        // bootstrap of the current path.
        let result = match &update {
            SecondaryUpdate::Target { target, .. } => Some(*target),
            SecondaryUpdate::Credential(_) => self.secondary.as_ref().map(|a| a.target),
            SecondaryUpdate::Disable => None,
        };
        if let Some(t) = result {
            let config = Config {
                secondary: Some(SecondaryConfig {
                    tier: t.tier,
                    inner_family: t.inner_family(),
                    scope: t.scope,
                    target: 1,
                    credential: (t.tier == Tier::R).then_some(1),
                }),
                ..self.controller.config()
            };
            if !config.secondary_accepted() {
                return Err(OwnerError::UnsupportedAdapter);
            }
        }
        // U6
        self.check_entry(tunnel, now)?;
        // U7: nothing below may fail once the call is admitted. The entry is
        // previewed and then made at one reading of Noise's clock, so it
        // relays exactly the session change and makes exactly the selection
        // counted here (contract section 13.4).
        if self.stopped.is_some() {
            return Err(OwnerError::Unavailable);
        }
        let tick = tunnel.pmtu_tick();
        let change = tunnel.pmtu_sync_preview(&self.ctx, tick);
        let entered = self
            .controller
            .evidence_after_entry(now, change.map(|c| c.session));
        let token = self
            .extras
            .and_then(|e| e.last_target.checked_add(1))
            .ok_or(OwnerError::Busy)?;
        if self.controller.status().secondary_generation == u64::MAX || entered == u64::MAX {
            return Err(OwnerError::Busy);
        }
        let entry_nonce = match change {
            Some(_) => Some(self.nonce().ok_or(OwnerError::Entropy)?),
            None => None,
        };
        let nonce = self.nonce().ok_or(OwnerError::Entropy)?;
        if !self.controller.epochs_fresh(entry_nonce, nonce) {
            return Err(OwnerError::Entropy);
        }
        let epoch = match result {
            Some(t) => {
                let e = Epoch::draw(t.tier, self.entropy.as_mut());
                Some(e.ok_or(OwnerError::Entropy)?)
            }
            None => None,
        };
        let (target, credential) = match update {
            SecondaryUpdate::Target { target, credential } => (
                Some((target, token)),
                credential.map(SecondaryCredential::derive).transpose()?,
            ),
            SecondaryUpdate::Credential(c) => (
                self.secondary.as_ref().map(|a| (a.target, a.token)),
                Some(c.derive()?),
            ),
            SecondaryUpdate::Disable => (None, None),
        };
        // Admitted.
        self.prepared_nonces.extend(entry_nonce);
        let entered = self.enter_at(tunnel, now, Some(tick));
        self.prepared_nonces.clear();
        let now = entered?;
        if self.stopped.is_some() {
            return Err(OwnerError::Unavailable);
        }
        self.commit_secondary(target, credential, epoch, nonce, now)
    }

    /// One same-path configuration change (contract section 9.4b): E
    /// restarts, every unsent output is canceled, nothing is raised. Never a
    /// selection or readiness event.
    fn commit_secondary(
        &mut self,
        target: Option<(SecondaryTarget, u64)>,
        credential: Option<ResponderCredential>,
        epoch: Option<Epoch>,
        nonce: [u8; 16],
        now: u64,
    ) -> Result<(), OwnerError> {
        let reason = match (&target, &self.secondary) {
            (None, _) => OwnerReason::Config,
            (Some((_, token)), Some(a)) if a.token == *token => OwnerReason::CredentialChanged,
            _ => OwnerReason::TargetChanged,
        };
        let next = target.map(|(target, token)| Secondary::new(target, token, credential));
        let config = Config {
            secondary: next.as_ref().map(Secondary::config),
            ..self.controller.config()
        };
        let event = Event::SecondaryChanged {
            config,
            epoch_nonce: nonce,
        };
        // A secondary the current path could not carry left the controller's
        // configuration at that path change; removing it is still an update.
        let removes_stopped = next.is_none() && self.controller.config().secondary.is_none();
        let at = MonotonicMillis(now);
        let a = match removes_stopped {
            true => self.controller.stopped_secondary_removed(at, event),
            false => self.controller.on_event(at, event),
        };
        let error = a.error;
        if error.is_some_and(|e| e != EventError::TimeOverflow) {
            // Unreachable after U7; nothing was committed.
            self.absorb(now, a);
            return Err(OwnerError::Unavailable);
        }
        self.withdraw_pending();
        let canceled = a.cancellation.map(|c| c.handle);
        self.absorb(now, a);
        if let Some(h) = canceled {
            self.retire(h, now);
        }
        for class in Class::ALL {
            if self.unsent(class) {
                self.cancel(class, reason, now);
            }
        }
        match next {
            Some(mut next) => {
                next.spare = epoch;
                if let (Some(e), Some(old)) = (self.extras.as_mut(), self.secondary.take()) {
                    // Retained for claiming only (section 6.2); the replaced
                    // credential goes with `old`.
                    e.last_target = e.last_target.max(old.token);
                    next.epochs = old.epochs;
                    next.pending = old.pending;
                    next.sink = old.sink;
                    next.reverse_envelope_u = old.reverse_envelope_u;
                }
                if let Some(e) = self.extras.as_mut() {
                    e.last_target = e.last_target.max(next.token);
                }
                self.secondary = Some(next);
                self.sync_secondary(now);
            }
            None => {
                // The claim filter, the retained epoch and the fragment sink
                // go at once (SU-D, SU-E).
                self.secondary = None;
                self.ctx.set_claim(None);
            }
        }
        match error {
            Some(_) => Err(OwnerError::Unavailable),
            None => Ok(()),
        }
    }

    // -------------------------------------------------------- size reports

    /// Whether this owner takes host size reports at all.
    pub(crate) fn hint_gate(&self) -> Result<(), OwnerError> {
        match self.extras {
            Some(e) if e.host_reports => Ok(()),
            _ => Err(OwnerError::UnsupportedAdapter),
        }
    }

    /// The owner's facts of the classifier's flow. The controller supplies
    /// path, family, headers, operational and floor. The host's path token
    /// names the socket: a report names the token of the socket it came from.
    fn hint_flow(&self) -> HintFlow {
        let facts = &self.path.facts;
        let (_, floor) = family_bases(facts.family, facts.ip_header_bytes).unwrap_or((1200, 548));
        HintFlow {
            active: self.stopped.is_none(),
            hints_enabled: self.extras.is_some_and(|e| e.host_reports),
            shared_socket: facts.qualification_bits & QUAL_DIRECT_UDP == 0,
            family: facts.family,
            ip_headers: facts.ip_header_bytes,
            path: self.path.internal,
            socket: facts.path_generation,
            endpoint: self.path.endpoint,
            operational: None,
            floor: UdpPayloadBytes::new(floor).expect("a family floor is a valid U"),
            window_ms: T_START_MS,
        }
    }

    /// Record a fully Sent transport frame in the correlation ring from the
    /// window kept when it was returned. The classifier reads only that
    /// window, so the rest of the datagram, which the host held, is zero.
    fn record_sent(&mut self, class: Class, out: &Output, accepted_at: u64) {
        let (Some(window), Some(endpoint)) = (out.window, self.path.endpoint) else {
            return;
        };
        if out.path != self.path.internal {
            return;
        }
        let (handle, class) = match (class, out.internal) {
            (Class::Initiated, Some(h)) => (h, SentClass::Initiated),
            (Class::Initiated, None) => return,
            (Class::Response, _) => (SendHandle(out.handle), SentClass::Response),
            (Class::Ordinary, _) => (SendHandle(out.handle), SentClass::Ordinary),
        };
        let mut payload = vec![0u8; out.len as usize];
        let at = usize::from(window.prefix);
        match payload.get_mut(at..at + Window::LEN) {
            Some(to) => to.copy_from_slice(&window.bytes),
            None => return,
        }
        let binding = out
            .binding
            .unwrap_or_else(|| self.controller.status().binding);
        let flow = self.hint_flow();
        self.controller.record_hint_sent(
            SentDatagram {
                handle,
                class,
                transport_data: true,
                accepted_bytes: out.len,
                payload: &payload,
                prefix_len: window.prefix,
                binding,
                socket: out.host_path,
                endpoint,
                sent_at: MonotonicMillis(accepted_at),
            },
            flow,
        );
    }

    fn hint_call(
        &mut self,
        tunnel: &mut Tunn,
        report: &HintReport<'_>,
        now: MonotonicMillis,
    ) -> Result<CallDisposition, OwnerError> {
        self.hint_gate()?;
        let local_code =
            report.origin == HintOrigin::Local && (report.icmp_type != 0 || report.icmp_code != 0);
        if local_code
            || report.quote.len() > MAX_QUOTE
            || report.socket == 0
            || report.destination.port() == 0
            || report.received_at.0 > now.0
        {
            return Err(OwnerError::InvalidBounds);
        }
        let errors = self.counters.controller_errors;
        let now = self.enter(tunnel, now)?;
        if self.stopped.is_some() || self.counters.controller_errors != errors {
            // The entry itself ended the owner's discovery: not classified.
            return Err(OwnerError::Unavailable);
        }
        let flow = self.hint_flow();
        let (outcome, actions) = self
            .controller
            .ingest_hint(MonotonicMillis(now), flow, *report);
        let failed = actions.error.is_some();
        let canceled = actions.cancellation.map(|c| c.handle);
        self.absorb(now, actions);
        if let Some(h) = canceled {
            self.retire(h, now);
        }
        match outcome {
            _ if failed => Err(OwnerError::Unavailable),
            Some(HintOutcome::Validated(_)) => Ok(CallDisposition::Output),
            Some(HintOutcome::Rejected(_)) => Ok(CallDisposition::NoOutput),
            None => Err(OwnerError::Unavailable),
        }
    }
}

// ------------------------------------------------------------------ outcomes

impl Owner {
    fn outcome(&self, code: Result<CallDisposition, OwnerError>) -> CallOutcome {
        let s = self.controller.status();
        CallOutcome {
            code,
            kind: OutputKind::None,
            handle: None,
            path_generation: self.path.facts.path_generation,
            session_generation: self.ctx_session(),
            profile_generation: self.host_profile,
            evidence_generation: s.binding.evidence,
            output_len: 0,
            required_len: None,
            allowed_len: None,
            input_consumed: false,
            next_deadline: self.next_deadline(),
            event_flags: if self.has_poll_work() {
                flags::MORE_WORK
            } else {
                0
            },
            reason: self.stopped.unwrap_or_else(|| status_reason(&s)),
            secondary: SecondaryDisposition::None,
        }
    }

    fn ctx_session(&self) -> Option<u64> {
        let s = self.controller.status().binding.session;
        (s != 0).then_some(s)
    }

    fn network(&self, out: &Output, consumed: bool) -> CallOutcome {
        let mut o = self.outcome(Ok(CallDisposition::Output));
        o.kind = OutputKind::Network;
        o.handle = Some(out.handle);
        o.path_generation = out.host_path;
        o.profile_generation = out.host_profile;
        o.output_len = out.len;
        o.input_consumed = consumed;
        o.next_deadline = Some(MonotonicMillis(out.deadline));
        o.event_flags |= flags::HANDLE_VALID | out.kind.flags();
        o
    }
}

// ------------------------------------------------------------------ construction

impl Owner {
    /// Attach a new owner to `tunnel`, transactionally: every refusal
    /// precedes the attachment, and nothing of the tunnel changes on one.
    pub(crate) fn attach(
        tunnel: &mut Tunn,
        accounting: &Arc<Accounting>,
        config: &OwnerConfig,
        path: &PathFacts,
        now: MonotonicMillis,
        entropy: Box<dyn ControlEntropy + Send>,
    ) -> Result<Owner, OwnerError> {
        Self::attach_inner(tunnel, accounting, config, path, now, entropy, None)
    }

    /// [`Self::attach`] with the additions of `extras` (contract section
    /// 13.4, C1..C5): everything is validated under every policy, disabled
    /// included. `Ok(None)`: the policy is disabled; nothing was attached
    /// and the credential copy is already wiped.
    pub(crate) fn attach_extended(
        tunnel: &mut Tunn,
        accounting: &Arc<Accounting>,
        config: &OwnerConfig,
        extras: AttachExtras,
        path: &PathFacts,
        now: MonotonicMillis,
        entropy: Box<dyn ControlEntropy + Send>,
    ) -> Result<Option<Owner>, OwnerError> {
        let settings = admit(tunnel, config, &extras, path)?;
        if settings.policy == Policy::Disabled {
            return Ok(None);
        }
        let secondary = match extras.secondary {
            Some(target) => {
                let credential = extras.credential.map(SecondaryCredential::derive);
                Some(Secondary::new(target, 1, credential.transpose()?))
            }
            None => None,
        };
        let added = Added {
            extras: Extras {
                routed: extras.target_routed,
                host_reports: extras.host_reports,
                last_target: u64::from(secondary.is_some()),
            },
            secondary,
        };
        Self::attach_inner(tunnel, accounting, config, path, now, entropy, Some(added)).map(Some)
    }

    fn attach_inner(
        tunnel: &mut Tunn,
        accounting: &Arc<Accounting>,
        config: &OwnerConfig,
        path: &PathFacts,
        now: MonotonicMillis,
        mut entropy: Box<dyn ControlEntropy + Send>,
        added: Option<Added>,
    ) -> Result<Owner, OwnerError> {
        if config.profile_id != 1 {
            return Err(OwnerError::Unsupported);
        }
        if config.host_features & !HOST_FEATURES_REQUIRED != 0 {
            return Err(OwnerError::Unsupported);
        }
        check_path(path)?;
        if config.policy == Policy::Disabled {
            return Err(OwnerError::InvalidBounds);
        }
        if config.host_features != HOST_FEATURES_REQUIRED {
            return Err(OwnerError::UnsupportedAdapter);
        }
        if path.family != config.family {
            return Err(OwnerError::InvalidBounds);
        }
        if path.qualification_bits & QUAL_DIRECT_UDP == 0 {
            return Err(OwnerError::UnsupportedAdapter);
        }
        if path.qualification_bits != QUAL_ALL {
            return Err(OwnerError::TransportUnqualified);
        }
        let settings = Settings::new(config, path)?;
        let mandatory = tunnel.pmtu_mandatory_sizes().map_err(|e| match e {
            MandatoryRefusal::Unrepresentable | MandatoryRefusal::ImitationUnbounded => {
                OwnerError::BootstrapProfileTooLarge
            }
        })?;
        bootstrap_fits(&settings, &mandatory, path)?;
        if tunnel.pmtu_attached() {
            return Err(OwnerError::Busy);
        }
        // Identity and entropy last among the refusals: a refused
        // configuration spends neither.
        let nonce = fresh_nonce(entropy.as_mut())?;
        let token = accounting.next_attachment().ok_or(OwnerError::Busy)?;
        let (extras, mut secondary) = match added {
            Some(a) => (Some(a.extras), a.secondary),
            None => (None, None),
        };
        let mut config_c = controller_config(&settings, &mandatory, token, path)?;
        if let Some(s) = secondary.as_mut() {
            // Admitted (SZ-ACCEPT), so the controller accepts it.
            config_c.secondary = Some(s.config());
            let epoch = Epoch::draw(s.target.tier, entropy.as_mut());
            s.spare = Some(epoch.ok_or(OwnerError::Entropy)?);
        }
        let controller = Controller::new(config_c, nonce).map_err(|_| OwnerError::InvalidBounds)?;
        let sizes = codec_sizes(&settings, &mandatory, path)?;
        let ctx = PmtuControl::new(ControlConfig {
            enabled: true,
            peer: token,
            path: 1,
            profile: 1,
            supported_versions: SUPPORTED_V1,
            receive_max_u: sizes.receive_max_u,
            local_max_u: sizes.local_max_u,
            response_cap_u: sizes.response_cap_u,
            family_floor_u: sizes.family_floor_u,
        })
        .ok_or(OwnerError::InvalidBounds)?;
        let cap = Attachment { token };
        if !tunnel.pmtu_attach(&cap) {
            return Err(OwnerError::Busy);
        }
        let mut owner = Owner {
            cap,
            accounting: Arc::clone(accounting),
            entropy,
            settings,
            mandatory,
            controller,
            ctx,
            path: PathState {
                facts: *path,
                internal: 1,
                endpoint: None,
            },
            max_token: path.path_generation,
            candidates: VecDeque::new(),
            profile: 1,
            host_profile: path.profile_generation,
            outputs: [None, None, None],
            cancellations: VecDeque::new(),
            last_handle: 0,
            pending_probe: None,
            retained: None,
            notice: None,
            feedback: FeedbackLimiter::new(),
            inner_facts: InnerFacts::default(),
            last_inner: None,
            retry_at: None,
            response_retry_at: None,
            queued: false,
            noise_wake: None,
            noise_retry_at: None,
            prepared_nonces: VecDeque::new(),
            host_limits: Limits::new(MAX_U, MAX_U, MAX_U).expect("finite limits"),
            entered: false,
            last_now: now.0,
            wants_handshake: None,
            stopped: None,
            reported: None,
            legacy_pending: false,
            counters: Counters::default(),
            extras,
            secondary,
            claimed_unmatched: 0,
            #[cfg(test)]
            draws: Vec::new(),
        };
        // The first epoch's discriminator is reserved before any traffic.
        owner.sync_secondary(now.0);
        Ok(owner)
    }

    /// Detach: cancel every owned output, release retained storage once and
    /// restore legacy operation. Host buffers are the host's to discard.
    pub(crate) fn detach(&mut self, tunnel: &mut Tunn) {
        self.ctx.disable();
        self.outputs = [None, None, None];
        self.cancellations.clear();
        self.pending_probe = None;
        // Drops the adapter, which wipes its credential and epoch keys.
        self.secondary = None;
        self.leave_queue();
        self.release_retained();
        self.release_notice();
        tunnel.pmtu_detach(&self.cap);
    }

    pub(crate) fn token(&self) -> u64 {
        self.cap.token
    }

    /// Controller events refused so far, for the entry-point tests.
    #[cfg(test)]
    pub(crate) fn controller_errors(&self) -> u64 {
        self.counters.controller_errors
    }

    /// The controller's (initial, floor, bootstrap) U on the current path.
    #[cfg(test)]
    pub(crate) fn controller_sizes(&self) -> (u32, u32, u32) {
        self.controller.test_sizes()
    }

    /// The inbound family floor the codec gates a peer's base with.
    #[cfg(test)]
    pub(crate) fn codec_family_floor(&self) -> u32 {
        self.ctx.sizes().family_floor_u
    }

    /// Give up this context's place in the process initiation queue.
    fn leave_queue(&mut self) {
        if std::mem::take(&mut self.queued) {
            self.accounting
                .init_leave(Initiator::Context(self.cap.token));
        }
    }

    /// End the request that was not serialized yet, with its claim on the
    /// process queue and its retry: a canceled waiter holds nobody back, and
    /// what the controller asks for next waits its own turn. (One that
    /// waited to its own deadline is replaced in its place, if the controller
    /// will ask again; see [`InitQueue`].)
    ///
    /// [`InitQueue`]: super::shared::InitQueue
    fn withdraw_pending(&mut self) {
        self.pending_probe = None;
        self.retry_at = None;
        self.leave_queue();
    }

    #[cfg(test)]
    pub(crate) fn last_handle(&self) -> u64 {
        self.last_handle
    }

    #[cfg(test)]
    pub(crate) fn pending_cancellations(&self) -> usize {
        self.cancellations.len()
    }

    /// Everything a rejected call must leave as it was: the clock, profile
    /// tokens, outputs (state, size, deadline), records, notices, retained
    /// storage, handles, the controller's status, demands and the Noise
    /// wakeup. For the tests that check a refusal moved nothing.
    #[cfg(test)]
    pub(crate) fn fingerprint(&self) -> String {
        format!(
            "{} {} {} {:?} {:?} {} {} {} {:?} {:?} {:?} {:?} {:?} {:?} {:?} {:?} {:?} {:?} {:?}",
            self.last_now,
            self.profile,
            self.host_profile,
            self.outputs
                .iter()
                .map(|o| o.map(|o| (o.handle, o.state, o.len, o.deadline, o.host_profile)))
                .collect::<Vec<_>>(),
            self.cancellations,
            self.legacy_pending,
            self.last_handle,
            self.notice.is_some(),
            self.retained.as_ref().map(|r| r.reserved),
            self.controller.status(),
            self.wants_handshake,
            self.pending_probe.map(|(_, at)| at),
            self.noise_wake,
            self.noise_retry_at,
            self.host_limits,
            self.extras,
            self.claimed_unmatched,
            self.controller.hint_counters(),
            self.secondary.as_ref().map(|a| {
                let epochs: Vec<_> = a
                    .epochs
                    .iter()
                    .map(|(g, f, e)| (*g, *f, e.label()))
                    .collect();
                (
                    a.config(),
                    epochs,
                    a.spare.is_some(),
                    a.pending.as_ref().map(|t| (t.retired, t.consumed)),
                    a.sink,
                    a.reverse_envelope_u,
                )
            }),
        )
    }

    /// The local deadline of the request that is not serialized yet.
    #[cfg(test)]
    pub(crate) fn pending_local_deadline(&self) -> Option<u64> {
        self.pending_probe.map(|(p, _)| p.local_deadline.0)
    }

    /// When the confirmation held now runs out.
    #[cfg(test)]
    pub(crate) fn lease_expiry(&self) -> Option<u64> {
        self.controller.status().evidence_expiry.map(|e| e.0)
    }

    /// The controller's binding, read without an entry.
    #[cfg(test)]
    pub(crate) fn test_binding(&self) -> Binding {
        self.controller.status().binding
    }

    /// The binding the controller is on, and the session the codec knows.
    #[cfg(all(test, feature = "mock-instant"))]
    pub(crate) fn coherence(&self) -> (Binding, Option<u64>) {
        (self.controller.status().binding, self.ctx.known_session())
    }

    /// What [`Controller::epochs_fresh`] says of `entry` and `update`, and
    /// whether a copy of this controller really takes both.
    #[cfg(test)]
    pub(crate) fn epochs_fresh(&self, entry: Option<[u8; 16]>, update: [u8; 16]) -> (bool, bool) {
        let session = Some(self.controller.status().binding.session + 1);
        (
            self.controller.epochs_fresh(entry, update),
            self.controller
                .takes_epochs_for_test(entry.map(|n| (session, n)), update),
        )
    }

    /// The key identifier of the credential held now.
    #[cfg(test)]
    pub(crate) fn held_key(&self) -> Option<u32> {
        let a = self.secondary.as_ref()?;
        a.credential.as_ref().map(ResponderCredential::key_id)
    }

    /// The controller or codec handle of each class's output, by class.
    #[cfg(test)]
    pub(crate) fn internal_ids(&self) -> [Option<u64>; 3] {
        self.outputs
            .map(|o| o.and_then(|o| o.internal).map(|h| h.0))
    }

    /// Put one controller counter near its end.
    #[cfg(test)]
    pub(crate) fn set_controller_counter(&mut self, field: &str, value: u64) {
        super::controller::set_test_counter(&mut self.controller, field, value);
    }

    /// The terminal stop itself, whatever its cause would be.
    #[cfg(test)]
    pub(crate) fn stop_for_test(&mut self) {
        self.fail_closed(self.last_now, OwnerReason::Disabled);
    }

    #[cfg(test)]
    pub(crate) fn set_claimed_unmatched(&mut self, value: u32) {
        self.claimed_unmatched = value;
    }

    #[cfg(test)]
    pub(crate) fn recovery_cap(&self) -> u32 {
        self.controller.test_recovery_cap().get()
    }

    /// The active path's host token and hard ceiling.
    #[cfg(test)]
    pub(crate) fn active_path(&self) -> (u64, u32) {
        (self.path.facts.path_generation, self.path.facts.hard_u)
    }

    /// The retained original: (fragments emitted, fragment count, final
    /// piece out, bytes reserved).
    #[cfg(test)]
    pub(crate) fn retained_state(&self) -> Option<(u32, u32, bool, usize)> {
        self.retained.as_ref().map(|r| {
            (
                r.cursor.emitted(),
                r.cursor.fragment_count(),
                r.final_out,
                r.reserved,
            )
        })
    }

    /// The codec's discovery state: (path qualified, inbound negotiation,
    /// inbound ready, response queued, unqualified control consumed, the
    /// codec's local send bound).
    #[cfg(test)]
    pub(crate) fn codec_state(&self) -> (bool, bool, bool, bool, u64, u32) {
        (
            self.ctx.qualified(),
            self.ctx.has_inbound_negotiation(),
            self.ctx.inbound_ready(),
            self.ctx.response_pending(),
            self.ctx.diagnostics().unqualified,
            self.ctx.sizes().local_max_u,
        )
    }

    /// The host time of the Activate whose handshake cycle is still owed.
    #[cfg(all(test, feature = "mock-instant"))]
    pub(crate) fn activation_pending(&self) -> Option<u64> {
        self.wants_handshake
    }

    /// The owner's committed-answer loss counter: must stay 0.
    #[cfg(all(test, feature = "mock-instant"))]
    pub(crate) fn answers_lost(&self) -> u64 {
        self.counters.answer_lost
    }

    #[cfg(test)]
    pub(crate) fn set_last_handle(&mut self, last: u64) {
        self.last_handle = last;
    }

    #[cfg(test)]
    pub(crate) fn set_entropy(&mut self, entropy: Box<dyn ControlEntropy + Send>) {
        self.entropy = entropy;
    }

    #[cfg(test)]
    pub(crate) fn codec_enabled(&self) -> bool {
        self.ctx.is_enabled()
    }

    #[cfg(test)]
    pub(crate) fn stopped(&self) -> bool {
        self.stopped.is_some()
    }

    #[cfg(test)]
    pub(crate) fn accounting(&self) -> &Arc<Accounting> {
        &self.accounting
    }
}

// ------------------------------------------------------------------ caps and gates

impl Owner {
    fn s4(&self, tunnel: &Tunn) -> usize {
        tunnel.pmtu_transport_overhead().saturating_sub(32) as usize
    }

    fn bootstrap_u(&self) -> u32 {
        let p = &self.path.facts;
        self.settings
            .bootstrap(p.family, p.ip_header_bytes)
            .unwrap_or(548)
    }

    /// The controller's cap for every non-PROBE output: operational, else
    /// the bootstrap cap; never above the path's hard ceiling.
    fn base_cap(&self) -> u32 {
        self.controller
            .status()
            .operational
            .map_or(self.bootstrap_u(), UdpPayloadBytes::get)
            .min(self.path.facts.hard_u)
    }

    /// The finite limits of one call: the host's per-call caps intersected
    /// with the controller's and the path's. `busy_response` lowers the caps
    /// that admit a mandatory WG answer to 1, so the tunnel refuses such a
    /// reading before any handshake state moves. `extra_hard` is a tentative
    /// candidate path's ceiling, which only ever lowers the caps.
    fn limits(&self, host: Limits, busy_response: bool, candidate: Option<&PathFacts>) -> Limits {
        let hard = candidate.map_or(self.path.facts.hard_u, |c| {
            c.hard_u.min(self.path.facts.hard_u)
        });
        // A read that may move to `candidate` is answered on it: its answer
        // also fits the cap that path starts at once adopted.
        let start = candidate.map_or(MAX_U, |c| self.starting_cap(c).unwrap_or(1));
        let base = self.base_cap().min(hard).min(start);
        let (t, c, k) = host.parts();
        let transport = base.min(t).max(1);
        let control = base.min(c).max(1);
        let candidate = self
            .controller
            .status()
            .hard_max
            .get()
            .min(hard)
            .min(k)
            .max(1);
        let (transport, control) = match busy_response {
            true => (1, 1),
            false => (transport, control),
        };
        Limits::new(transport, control, candidate)
            .unwrap_or_else(|| Limits::new(1, 1, 1).expect("1 is a valid finite limit"))
    }

    /// The effective inner MPS under the current operational cap and the
    /// call's transport cap.
    fn inner_mps(&self, tunnel: &Tunn, host: Limits) -> Option<InnerIpBytes> {
        let s = self.controller.status();
        let cap = s
            .operational?
            .get()
            .min(self.path.facts.hard_u)
            .min(host.parts().0);
        transport_plaintext_room(cap, self.s4(tunnel))
            .filter(|&n| n > 0)
            .map(|n| InnerIpBytes(n.min(65535)))
    }

    /// Outbound application data: preferred needs an operational cap;
    /// required needs this direction's confirmed base.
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

    /// Inbound application data: required needs the inbound negotiation and
    /// a validated base PROBE (inbound observation only).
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
}

// ------------------------------------------------------------------ controller glue

impl Owner {
    fn absorb(&mut self, now: u64, a: Actions) {
        if a.error.is_some() {
            self.counters.controller_errors += 1;
        }
        if let Some(c) = a.cancellation {
            if let Some((p, _)) = self.pending_probe.filter(|(p, _)| p.handle == c.handle) {
                // Only a request that waited to its own deadline is replaced
                // in its place. The controller gives the same reason when a
                // due confirmation or the end of the lease comes before it.
                if c.reason == Reason::ConfirmationDeferred && now >= p.local_deadline.0 {
                    self.pending_probe = None;
                } else {
                    self.withdraw_pending();
                }
            }
            if let Some(t) = self
                .secondary
                .as_mut()
                .and_then(|a| a.pending.as_mut())
                .filter(|t| t.pending.probe().handle == c.handle)
            {
                t.retired = true;
            }
            // The controller canceled its initiated request: an unsent or
            // blocked output for that handle is canceled before any send.
            if self.outputs[Class::Initiated.index()]
                .as_ref()
                .is_some_and(|o| {
                    o.internal == Some(c.handle)
                        && matches!(o.state, OutState::Ready | OutState::Blocked)
                })
            {
                self.cancel(Class::Initiated, OwnerReason::from(c.reason), now);
            }
        }
        if let Some(p) = a.probe {
            self.pending_probe = Some((p, now));
        }
        // A place kept for a replacement goes when none will come.
        if self.queued && self.pending_probe.is_none() && !self.will_ask_again(now) {
            self.withdraw_pending();
        }
    }

    /// Whether the controller, with no request pending, makes one as soon as
    /// its pace allows: what `Controller::schedule` and `choose` ask for, in
    /// their order. Maintenance that is due later (the confirmation, the
    /// next raise) is no reason to keep a place now: it waits its own turn.
    fn will_ask_again(&self, now: u64) -> bool {
        let s = self.controller.status();
        let ahead = |d: Option<MonotonicMillis>| d.is_some_and(|d| now < d.0);
        let ended = matches!(
            s.state,
            State::Error | State::Disabled | State::LocalFallback
        );
        let active = s.activation_deadline.is_some() || ahead(s.idle_deadline);
        let on_hold = s.readiness_deadline.is_some() || ahead(s.retry_deadline);
        if s.binding.session == 0 || ended || !active || on_hold {
            return false;
        }
        // Discovery up to the base; then a due confirmation or one after a
        // lost size; then a search that is neither finished nor suspended.
        s.confirmed.is_none()
            || s.confirmation_due.is_some_and(|d| d.0 <= now)
            || s.candidate_failures == 3
            || !(s.raise_deadline.is_some() || ahead(s.upward_suspended_until))
    }

    fn event(&mut self, now: u64, event: Event) {
        if self.stopped.is_some() {
            return;
        }
        let a = self.controller.on_event(MonotonicMillis(now), event);
        self.absorb(now, a);
    }

    /// A fresh epoch nonce: one drawn before this receive's commit first
    /// (`prepared_nonces`, in the order the effects use them), else a new
    /// draw.
    fn nonce(&mut self) -> Option<[u8; 16]> {
        if let Some(n) = self.prepared_nonces.pop_front() {
            return Some(n);
        }
        fresh_nonce(self.entropy.as_mut()).ok()
    }

    /// Whether `facts` could become this owner's path: what `adopt` and
    /// `path_change` need, checked without changing anything.
    /// The ordinary cap U a path has once adopted: the very controller
    /// configuration adoption installs, put through the controller's own
    /// fresh-path policy on a scratch controller (nothing of this owner
    /// changes) -- its operational size (the initial size under the
    /// configuration's ceilings, or a configured fallback the policy selects
    /// on an unqualified path), else, with no operational size (Error), that
    /// path's bootstrap cap; never above the path's hard ceiling, as
    /// [`Self::base_cap`] will compute it. `None` when adoption would refuse.
    fn starting_cap(&self, facts: &PathFacts) -> Option<u32> {
        let c = controller_config(&self.settings, &self.mandatory, self.cap.token, facts).ok()?;
        // Any nonzero epoch: the scratch controller is dropped unused.
        let scratch = Controller::new(c, [1; 16]).ok()?;
        let bootstrap = self
            .settings
            .bootstrap(facts.family, facts.ip_header_bytes)
            .unwrap_or(548);
        Some(
            scratch
                .status()
                .operational
                .map_or(bootstrap, UdpPayloadBytes::get)
                .min(facts.hard_u)
                .min(MAX_U),
        )
    }

    fn adoption_plan(&self, facts: &PathFacts) -> Result<(), OwnerError> {
        bootstrap_fits(&self.settings, &self.mandatory, facts)?;
        controller_config(&self.settings, &self.mandatory, self.cap.token, facts)?;
        codec_sizes(&self.settings, &self.mandatory, facts)?;
        Ok(())
    }

    /// Relay a session change the codec observed to the controller, once.
    fn sync_session(&mut self, tunnel: &Tunn, now: u64) -> bool {
        match tunnel.pmtu_sync(&mut self.ctx) {
            Some(change) => {
                self.relay_session_change(change.session, now);
                true
            }
            None => false,
        }
    }

    /// The controller needs a fresh epoch nonce for a new session; without
    /// one it cannot stay coherent with the codec, so both stop together.
    pub(crate) fn relay_session_change(&mut self, session: Option<u64>, now: u64) {
        match self.nonce() {
            Some(n) => self.event(
                now,
                Event::SessionChanged {
                    session,
                    epoch_nonce: n,
                },
            ),
            None => self.fail_closed(now, OwnerReason::Disabled),
        }
    }

    /// The terminal stop of an owner that can no longer keep its controller
    /// and codec coherent (a spent identity, unavailable entropy, sizes the
    /// codec refuses): both disabled together, unsent outputs canceled, the
    /// retained original released. Latched until destroy.
    fn fail_closed(&mut self, now: u64, reason: OwnerReason) {
        if self.stopped.is_some() {
            return;
        }
        self.counters.controller_errors += 1;
        self.ctx.disable();
        for class in Class::ALL {
            if self.outputs[class.index()]
                .as_ref()
                .is_some_and(|o| !matches!(o.state, OutState::Accepted { .. }))
            {
                self.cancel(class, OwnerReason::Disabled, now);
            } else {
                self.outputs[class.index()] = None;
            }
        }
        self.pending_probe = None;
        self.drop_retained(now, false);
        let a = self
            .controller
            .on_event(MonotonicMillis(now), Event::Disable);
        self.absorb(now, a);
        self.stopped = Some(reason);
    }

    /// A path's codec sizes and whether it carries every qualification E
    /// needs (`None`: its sizes are invalid; reconfiguration fails closed).
    fn path_codec(&self, facts: &PathFacts) -> Option<PathCodec> {
        codec_sizes(&self.settings, &self.mandatory, facts)
            .ok()
            .map(|sizes| PathCodec {
                sizes,
                qualified: facts.qualification_bits == QUAL_ALL,
            })
    }

    fn reconfigure_codec(&mut self, now: u64) {
        match codec_sizes(&self.settings, &self.mandatory, &self.path.facts) {
            Ok(sizes) if self.ctx.reconfigure(sizes) => {}
            _ => self.fail_closed(now, OwnerReason::Disabled),
        }
    }
}

// ------------------------------------------------------------------ outputs

impl Owner {
    /// Cancel an owned, unsent output: its codec completion is reported at
    /// once, and a host-visible record (at most three) is queued.
    fn cancel(&mut self, class: Class, reason: OwnerReason, now: u64) {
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
        self.counters.canceled += 1;
        if out.kind == Kind::Fragment {
            self.drop_retained(now, true);
        }
        if matches!(out.state, OutState::Ready | OutState::Blocked) {
            // At most three outputs exist, so at most three records do.
            debug_assert!(self.cancellations.len() < MAX_CANCELLATIONS);
            if self.cancellations.len() < MAX_CANCELLATIONS {
                self.cancellations.push_back((out.handle, reason));
            }
        }
    }

    /// Reserve a free class and a never-reused handle, or refuse. No handle
    /// is drawn while a cancellation record awaits the host's poll.
    fn allocate(&mut self, class: Class) -> Option<u64> {
        if self.outputs[class.index()].is_some() || !self.cancellations.is_empty() {
            return None;
        }
        let next = self.last_handle.checked_add(1)?;
        #[cfg(test)]
        self.draws.push((next, self.cancellations.len()));
        self.last_handle = next;
        Some(next)
    }

    /// Whether `allocate` would succeed now, changing nothing.
    fn can_allocate(&self, class: Class) -> bool {
        self.outputs[class.index()].is_none()
            && self.cancellations.is_empty()
            && self.last_handle.checked_add(1).is_some()
    }

    #[allow(clippy::too_many_arguments)]
    fn store(
        &mut self,
        tunnel: &Tunn,
        handle: u64,
        class: Class,
        kind: Kind,
        internal: Option<SendHandle>,
        binding: Option<Binding>,
        datagram: &[u8],
        deadline: Option<u64>,
        host_path: Option<u64>,
        now: u64,
    ) -> Output {
        let deadline = deadline.unwrap_or_else(|| now.saturating_add(self.capture_t()));
        let data = matches!(kind, Kind::Data | Kind::Fragment | Kind::Drain);
        let session = match kind {
            Kind::Data | Kind::Fragment | Kind::Drain | Kind::Timer => {
                tunnel.pmtu_current_session()
            }
            _ => None,
        };
        let out = Output {
            handle,
            kind,
            internal,
            binding,
            path: self.path.internal,
            host_path: host_path.unwrap_or(self.path.facts.path_generation),
            profile: self.profile,
            host_profile: self.host_profile,
            session,
            data,
            len: datagram.len() as u32,
            cap: CapClass::of(kind, tunnel.last_output_kind()),
            state: OutState::Ready,
            issued_at: now,
            deadline,
            window: match self.extras.is_some_and(|e| e.host_reports) {
                true => Window::of(kind, tunnel.last_output_kind(), self.s4(tunnel), datagram),
                false => None,
            },
        };
        self.outputs[class.index()] = Some(out);
        out
    }

    /// Why an unsent output may no longer be sent, if it may not.
    fn output_invalid(&self, tunnel: &Tunn, out: &Output) -> Option<OwnerReason> {
        if matches!(out.state, OutState::Accepted { .. }) {
            return None;
        }
        // A cookie reply is routed by its candidate path, not the current.
        if out.kind != Kind::Cookie && out.path != self.path.internal {
            return Some(OwnerReason::PathChanged);
        }
        if out.profile != self.profile {
            return Some(OwnerReason::ProfileChanged);
        }
        if let Some(serial) = out.session {
            if !tunnel.pmtu_serial_usable(serial) {
                return Some(OwnerReason::SessionChanged);
            }
        }
        if out.data && !self.data_permitted() {
            return Some(status_reason(&self.controller.status()));
        }
        // Every kind, not only data: a completing keepalive or a handshake
        // padded under an older, larger bound is not sent under a newer one.
        if out.len > self.effective_cap(out) {
            return Some(OwnerReason::LocalBound);
        }
        None
    }

    /// The bound an unsent output must still fit: its class's cap from the
    /// latest valid call, and -- for every output but a PROBE -- the
    /// operational (or bootstrap) cap and the path's hard ceiling; a PROBE
    /// is bounded by the hard ceiling and the local maximum instead.
    fn effective_cap(&self, out: &Output) -> u32 {
        let host = out.cap.limit(self.host_limits);
        match out.cap {
            CapClass::Candidate => host
                .min(self.path.facts.hard_u)
                .min(self.controller.status().hard_max.get()),
            CapClass::Transport | CapClass::Control => host.min(self.base_cap()),
        }
    }

    /// Expire outputs whose local deadline passed and cancel those whose
    /// bindings no longer hold; release initiated metadata whose network
    /// deadline passed or whose codec request ended.
    fn expire_outputs(&mut self, tunnel: &Tunn, now: u64) {
        for class in Class::ALL {
            let Some(out) = self.outputs[class.index()] else {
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
                    // Expired unsent: the host was told the deadline with the
                    // output and must not send it from now on.
                    self.counters.expired += 1;
                    self.outputs[class.index()] = None;
                    match (class, out.internal) {
                        (Class::Initiated, Some(h)) => {
                            if let Some(b) = out.binding {
                                self.event(
                                    now,
                                    Event::LocalFailure {
                                        binding: b,
                                        handle: h,
                                        failure: LocalFailure::Refused,
                                    },
                                );
                            }
                            self.ctx.initiated_completion(
                                h,
                                Completion::Canceled,
                                MonotonicMillis(now),
                            );
                        }
                        (Class::Response, Some(h)) => {
                            self.ctx.response_completion(
                                h,
                                Completion::Canceled,
                                MonotonicMillis(now),
                            );
                        }
                        _ => {}
                    }
                    if out.kind == Kind::Fragment {
                        self.drop_retained(now, true);
                    }
                }
                _ => {
                    if let Some(reason) = self.output_invalid(tunnel, &out) {
                        self.cancel(class, reason, now);
                        if reason == OwnerReason::LocalBound {
                            self.counters.host_cap_canceled += 1;
                            // A local restriction is local pressure for the
                            // controller, never a network loss.
                            if let (Class::Initiated, Some(h), Some(b)) =
                                (class, out.internal, out.binding)
                            {
                                self.event(
                                    now,
                                    Event::LocalFailure {
                                        binding: b,
                                        handle: h,
                                        failure: LocalFailure::Refused,
                                    },
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    /// Apply a validated call's host caps to every unsent output, before
    /// anything in that call allocates or produces: one larger than the cap
    /// of its class is canceled (a host-visible record), so a later Writable
    /// or Sent for it is stale. Host caps only constrain output: nothing here
    /// is path evidence, and an accepted send cannot be recalled. A larger
    /// cap later never revives a canceled output.
    fn apply_host_caps(&mut self, tunnel: &Tunn, host: Limits, now: u64) {
        self.host_limits = host;
        self.expire_outputs(tunnel, now);
    }

    /// The output a host event names, if live and bound as the event says.
    fn find(&self, handle: u64, path: u64, profile: u64) -> Option<Class> {
        Class::ALL.iter().copied().find(|c| {
            self.outputs[c.index()].is_some_and(|o| {
                o.handle == handle && o.host_path == path && o.host_profile == profile
            })
        })
    }

    /// Whether `class` holds an output not yet accepted by the host.
    fn unsent(&self, class: Class) -> bool {
        self.outputs[class.index()]
            .is_some_and(|o| matches!(o.state, OutState::Ready | OutState::Blocked))
    }

    fn has_poll_work(&self) -> bool {
        !self.cancellations.is_empty() || self.notice.is_some() || self.legacy_pending
    }
}

// ------------------------------------------------------------------ retained storage

impl Owner {
    fn release_retained(&mut self) {
        if let Some(r) = self.retained.take() {
            self.accounting.release(r.reserved);
        }
    }

    fn release_notice(&mut self) {
        if let Some(Notice::Feedback { reserved, .. }) = self.notice.take() {
            self.accounting.release(reserved);
        }
    }

    /// Terminate the retained original, once. `partial`: its drain stopped
    /// early (R3 `partial_drop`).
    fn drop_retained(&mut self, _now: u64, partial: bool) {
        let Some(mut r) = self.retained.take() else {
            return;
        };
        let original = r
            .cursor
            .cancel()
            .map(|c| c.into_original())
            .or_else(|| r.cursor.take_completed());
        self.accounting.release(r.reserved);
        if partial {
            self.partial_drop(original);
        }
    }

    /// Record a retained original's terminal loss for the next poll: its
    /// eligible feedback (kind 4, reason 18), else a status-only notice.
    /// Nothing emitted is ever replayed.
    fn partial_drop(&mut self, original: Option<Vec<u8>>) {
        self.counters.partial_drops += 1;
        self.release_notice();
        let mut notice = Notice::PartialDrop;
        if let (Some(original), Some(inner)) = (original, self.last_inner) {
            let mut buf = vec![0u8; MAX_FEEDBACK];
            if let Ok(FeedbackOutcome::Generated { len, .. }) =
                self.generate_feedback(&original, inner, &mut buf)
            {
                // The bounded quote is retained in the same process pool.
                if self.accounting.reserve(len) {
                    buf.truncate(len);
                    notice = Notice::Feedback {
                        packet: buf,
                        reserved: len,
                    };
                }
            }
        }
        self.notice = Some(notice);
    }
}

// ------------------------------------------------------------------ entry

/// Move a result that sits at `offset` in `dst` to its start.
fn place(dst: &mut [u8], offset: usize, len: usize) -> usize {
    if offset != 0 {
        dst.copy_within(offset..offset + len, 0);
    }
    len
}

fn offset_of(base: *const u8, packet: *const u8) -> usize {
    (packet as usize).saturating_sub(base as usize)
}

impl Owner {
    /// Capability and clock first; then Noise key age, the session, the
    /// controller's time and owned deadlines, all at `now`, before any cap,
    /// evidence or output is used.
    fn enter(&mut self, tunnel: &mut Tunn, now: MonotonicMillis) -> Result<u64, OwnerError> {
        self.enter_at(tunnel, now, None)
    }

    /// [`Self::enter`], with Noise refreshed at `tick` if the call previewed
    /// that refresh, else at its own reading of the clock.
    fn enter_at(
        &mut self,
        tunnel: &mut Tunn,
        now: MonotonicMillis,
        tick: Option<PmtuTick>,
    ) -> Result<u64, OwnerError> {
        self.check_entry(tunnel, now)?;
        self.last_now = now.0;
        self.entered = true;
        let now = now.0;
        if tunnel.pmtu_take_legacy_refused() > 0 {
            self.counters.legacy_refused += 1;
            self.legacy_pending = true;
        }
        self.refresh_noise(tunnel, tick);
        self.sync_session(tunnel, now);
        self.event(now, Event::Tick);
        self.expire_outputs(tunnel, now);
        self.sync_secondary(now);
        if !self.ctx.response_pending() {
            // Dropped, canceled or expired since: nothing for the next one.
            self.response_retry_at = None;
        }
        // An Activate demand that ended -- lapsed, satisfied by a session or
        // taken over by Noise -- is released here, at this call's time and
        // before its action, whichever call comes first: a new Activate is
        // then judged against live state, never against a stale request.
        self.settle_activation(tunnel, now);
        Ok(now)
    }

    /// `enter`'s checks alone: the capability and a non-regressing clock.
    /// Changes nothing.
    fn check_entry(&self, tunnel: &Tunn, now: MonotonicMillis) -> Result<(), OwnerError> {
        if !tunnel.pmtu_owned_by(&self.cap) {
            return Err(OwnerError::InvalidRecord);
        }
        if now.0 < self.last_now {
            return Err(OwnerError::InvalidBounds);
        }
        Ok(())
    }

    /// Refresh Noise's cached clock -- key age, session retirement, cookie
    /// and handshake expiry -- through the finite-budget timer path with no
    /// output storage: a demand it selects is given back on that capacity
    /// refusal, so nothing is produced that nobody owns.
    fn refresh_noise(&mut self, tunnel: &mut Tunn, tick: Option<PmtuTick>) {
        let full = Limits::new(MAX_U, MAX_U, MAX_U).expect("finite limits");
        let budget = self.limits(full, false, None).ordinary_budget();
        match tick {
            Some(tick) => tunnel.pmtu_refresh_at(tick, budget),
            None => {
                let _ = tunnel.update_timers_with_budget(&mut [], budget);
            }
        }
    }

    /// The earliest future instant this owner moves without input.
    fn next_deadline(&self) -> Option<MonotonicMillis> {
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
        let response = self
            .response_retry_at
            .filter(|_| self.ctx.response_pending());
        let owned = IntoIterator::into_iter([controller, codec, outputs, self.retry_at, response])
            .flatten()
            .filter(|&d| d > last);
        // A Noise demand due at `last` is advertised as `last` itself: the
        // next poll produces it (see `noise_wake_at`).
        let noise = self.noise_wake.filter(|&d| d >= last);
        owned.chain(noise).min().map(MonotonicMillis)
    }

    /// Noise's next service instant in the host clock, as `now` (the time of
    /// the call that just entered) plus the wait Noise reports at the same
    /// instant, rounded up. A demand due now is advertised only while the
    /// ordinary class and the handle barrier let a poll produce it -- else
    /// the occupying output's completion or deadline, or the cancellation
    /// record, already wakes the host -- and, once a poll could not produce
    /// it, not before `noise_retry_at`. Never earlier than `now`.
    fn noise_wake_at(&self, tunnel: &Tunn, now: u64) -> Option<u64> {
        if self.stopped.is_some() {
            return None;
        }
        let mut wait = tunnel.pmtu_timer_wakeup();
        if self.activation_owed(tunnel, now) {
            // An Activate demand's handshake cycle: produced by the next poll.
            wait = Some(Duration::ZERO);
        }
        let ms = u64::try_from(wait?.as_nanos().div_ceil(1_000_000)).unwrap_or(u64::MAX);
        if ms > 0 {
            return Some(now.saturating_add(ms));
        }
        if !self.can_allocate(Class::Ordinary) {
            return None;
        }
        Some(self.noise_retry_at.map_or(now, |r| r.max(now)))
    }

    /// The end of every public call: refresh the Noise wakeup if the call
    /// entered (an invalid call changes nothing), and give a result that is
    /// not a network output the context's next deadline.
    fn finish(&mut self, tunnel: &Tunn, mut o: CallOutcome) -> CallOutcome {
        self.refresh_wake(tunnel);
        if o.kind != OutputKind::Network {
            o.next_deadline = self.next_deadline();
        }
        o
    }

    fn refresh_wake(&mut self, tunnel: &Tunn) {
        if std::mem::take(&mut self.entered) {
            let now = self.last_now;
            if self.noise_retry_at.is_some_and(|r| r <= now) {
                self.noise_retry_at = None;
            }
            self.sync_secondary(now);
            self.noise_wake = self.noise_wake_at(tunnel, now);
        }
    }

    fn status_fingerprint(&self) -> [u64; 6] {
        let s = self.controller.status();
        [
            s.state as u64,
            s.tier as u64,
            s.capability as u64,
            self.stopped.unwrap_or_else(|| status_reason(&s)) as u64,
            u64::from(s.operational.map_or(0, UdpPayloadBytes::get)),
            u64::from(s.confirmed.map_or(0, UdpPayloadBytes::get)),
        ]
    }
}

// ------------------------------------------------------------------ write

impl Owner {
    fn write_call(
        &mut self,
        tunnel: &mut Tunn,
        src: &[u8],
        inner: &InnerFacts,
        host: &CallLimits,
        now: MonotonicMillis,
        dst: &mut [u8],
    ) -> CallOutcome {
        let host = match check_limits(host) {
            Ok(l) => l,
            Err(e) => return self.outcome(Err(e)),
        };
        if src.is_empty() || src.len() > MAX_ORIGINAL {
            return self.outcome(Err(OwnerError::InvalidBounds));
        }
        let now = match self.enter(tunnel, now) {
            Ok(n) => n,
            Err(e) => return self.outcome(Err(e)),
        };
        self.apply_host_caps(tunnel, host, now);
        if self.stopped.is_some() {
            return self.outcome(Err(OwnerError::Unavailable));
        }
        if !self.cancellations.is_empty() {
            // No handle while a cancellation awaits the host: poll first.
            return self.outcome(Ok(CallDisposition::Backpressure));
        }
        if !tunnel.pmtu_has_usable_session() {
            // A valid write without a session: one bounded demand, never a
            // refresh, and at most one separately owned handshake output.
            // The host keeps the packet (`input_consumed=0`).
            self.event(now, Event::RealTraffic { accepted: false });
            return match self.handshake(tunnel, host, now, dst) {
                Some(o) => o,
                None => self.outcome(Ok(CallDisposition::Backpressure)),
            };
        }
        if !self.data_permitted() {
            self.event(now, Event::RealTraffic { accepted: false });
            return self.outcome(Ok(CallDisposition::Backpressure));
        }
        let Some(mps) = self.inner_mps(tunnel, host) else {
            return self.outcome(Ok(CallDisposition::Backpressure));
        };
        let s4 = self.s4(tunnel);
        match classify_inner(src, mps) {
            Ok(InnerDisposition::Fits { .. }) => {
                if !self.can_allocate(Class::Ordinary) {
                    return self.outcome(Ok(CallDisposition::Backpressure));
                }
                let required = transport_frame(src.len(), s4).unwrap_or(usize::MAX);
                if dst.len() < required {
                    return self.short(required, dst.len());
                }
                let limits = self.limits(host, false, None);
                let base = dst.as_ptr();
                let (off, len) =
                    match tunnel.encapsulate_with_budget(src, dst, limits.ordinary_budget()) {
                        TunnResult::WriteToNetwork(w) => (offset_of(base, w.as_ptr()), w.len()),
                        _ => return self.outcome(Err(OwnerError::InvalidBounds)),
                    };
                let len = place(dst, off, len);
                let handle = self.allocate(Class::Ordinary).expect("checked free");
                self.event(now, Event::RealTraffic { accepted: true });
                let out = self.store(
                    tunnel,
                    handle,
                    Class::Ordinary,
                    Kind::Data,
                    None,
                    None,
                    &dst[..len],
                    None,
                    None,
                    now,
                );
                self.network(&out, true)
            }
            Ok(InnerDisposition::Ipv4FragmentationRequired { .. }) => {
                if self.retained.is_some() || !self.can_allocate(Class::Ordinary) {
                    return self.outcome(Ok(CallDisposition::Backpressure));
                }
                let required = transport_frame(mps.0 as usize, s4).unwrap_or(usize::MAX);
                if dst.len() < required {
                    return self.short(required, dst.len());
                }
                // Reserve before accepting: pool exhaustion is backpressure.
                if !self.accounting.reserve(src.len()) {
                    return self.outcome(Ok(CallDisposition::Backpressure));
                }
                match Ipv4Fragmenter::new(src.to_vec(), mps, self.path.internal)
                    .map(Ipv4Fragmenter::hold_until_taken)
                {
                    Ok(cursor) => {
                        self.retained = Some(Retained {
                            cursor,
                            reserved: src.len(),
                            final_out: false,
                        });
                        self.inner_facts = *inner;
                        self.last_inner = Some(mps);
                        self.event(now, Event::RealTraffic { accepted: true });
                        let mut need = 0;
                        match self.next_fragment(tunnel, host, now, dst, &mut need) {
                            Some(mut o) => {
                                o.input_consumed = true;
                                o
                            }
                            None => {
                                // Lost before its first fragment: accepted,
                                // never replayed (R3 partial_drop).
                                let mut o = self.outcome(Ok(CallDisposition::NoOutput));
                                o.input_consumed = true;
                                o.reason = OwnerReason::PartialDrop;
                                o
                            }
                        }
                    }
                    Err(_) => {
                        self.accounting.release(src.len());
                        self.outcome(Err(OwnerError::InvalidBounds))
                    }
                }
            }
            Ok(InnerDisposition::Ipv4DfDenied { .. }) | Ok(InnerDisposition::Ipv6TooBig { .. }) => {
                self.inner_facts = *inner;
                let cap = dst.len().min(MAX_FEEDBACK);
                match self.generate_feedback(src, mps, &mut dst[..cap]) {
                    Ok(FeedbackOutcome::Generated { len, .. }) => {
                        self.counters.feedback_generated += 1;
                        let mut o = self.outcome(Ok(CallDisposition::Output));
                        o.kind = OutputKind::Feedback;
                        o.output_len = len as u32;
                        o.input_consumed = true;
                        o.reason = OwnerReason::OversizedInner;
                        o
                    }
                    Err(InnerError::DestinationTooSmall { required }) => {
                        self.short(required, dst.len())
                    }
                    _ => {
                        self.counters.feedback_suppressed += 1;
                        let mut o = self.outcome(Err(OwnerError::OversizedInner));
                        o.input_consumed = true;
                        o.reason = OwnerReason::OversizedInner;
                        o
                    }
                }
            }
            Ok(InnerDisposition::Ipv6PathUnsupported { .. }) => {
                let mut o = self.outcome(Err(OwnerError::InnerIpv6Unsupported));
                o.input_consumed = true;
                o
            }
            Err(_) => self.outcome(Err(OwnerError::InvalidBounds)),
        }
    }

    fn short(&self, required: usize, allowed: usize) -> CallOutcome {
        let mut o = self.outcome(Err(OwnerError::DestinationTooSmall));
        o.required_len = Some(u32::try_from(required).unwrap_or(u32::MAX));
        o.allowed_len = Some(u32::try_from(allowed).unwrap_or(u32::MAX));
        o
    }

    /// Generate source feedback into `dst` for `original`, charged on the
    /// accounting clock. Generation is not injection: the host injects it.
    fn generate_feedback(
        &mut self,
        original: &[u8],
        inner: InnerIpBytes,
        dst: &mut [u8],
    ) -> Result<FeedbackOutcome, InnerError> {
        // The host's tunnel interface is a point-to-point layer-3 link: no
        // link-layer broadcast, and (host contract) no directed broadcast of
        // its own prefixes or anycast source is routed into the tunnel.
        let context = FeedbackContext {
            local_ipv4: self.inner_facts.local_ipv4,
            local_ipv6: self.inner_facts.local_ipv6,
            link_layer: Some(LinkLayer::Unicast),
            ipv4_directed_broadcast_destination: Some(false),
            source_not_unique: Some(false),
        };
        let now = self.accounting.now();
        let mut shared = self.accounting.feedback();
        make_feedback(
            original,
            inner,
            &context,
            now,
            &mut self.feedback,
            &mut shared,
            dst,
        )
    }

    /// At most one encrypted IPv4 fragment of the retained original, under
    /// the current cap and permission; a change mid-drain is a partial drop.
    fn next_fragment(
        &mut self,
        tunnel: &mut Tunn,
        host: Limits,
        now: u64,
        dst: &mut [u8],
        need: &mut usize,
    ) -> Option<CallOutcome> {
        if self.retained.as_ref().map_or(true, |r| r.final_out)
            || !self.can_allocate(Class::Ordinary)
        {
            return None;
        }
        let inner = match (self.data_permitted(), self.inner_mps(tunnel, host)) {
            (true, Some(i)) => i,
            _ => {
                self.drop_retained(now, true);
                return None;
            }
        };
        let required = transport_frame(inner.0 as usize, self.s4(tunnel)).unwrap_or(usize::MAX);
        if dst.len() < required {
            *need = (*need).max(required);
            return None;
        }
        let mut r = self.retained.take()?;
        let mut fragment = vec![0u8; inner.0 as usize];
        match r
            .cursor
            .next_fragment(inner, self.path.internal, &mut fragment)
        {
            Ok(FragmentStep::Fragment(info)) => {
                fragment.truncate(info.len);
                let limits = self.limits(host, false, None);
                let base = dst.as_ptr();
                let produced = match tunnel.encapsulate_with_budget(
                    &fragment,
                    dst,
                    limits.ordinary_budget(),
                ) {
                    TunnResult::WriteToNetwork(w) => Some((offset_of(base, w.as_ptr()), w.len())),
                    _ => None,
                };
                // The final piece keeps the original until its own terminal
                // completion (`final_out`); an earlier one keeps draining.
                r.final_out = info.final_piece;
                self.retained = Some(r);
                match produced {
                    Some((off, len)) => {
                        let len = place(dst, off, len);
                        let handle = self.allocate(Class::Ordinary).expect("checked free");
                        let out = self.store(
                            tunnel,
                            handle,
                            Class::Ordinary,
                            Kind::Fragment,
                            None,
                            None,
                            &dst[..len],
                            None,
                            None,
                            now,
                        );
                        Some(self.network(&out, false))
                    }
                    None => {
                        self.drop_retained(now, true);
                        None
                    }
                }
            }
            Ok(FragmentStep::Complete) => {
                self.accounting.release(r.reserved);
                None
            }
            Ok(FragmentStep::Canceled(c)) => {
                self.accounting.release(r.reserved);
                self.partial_drop(Some(c.into_original()));
                None
            }
            Err(_) => {
                self.retained = Some(r);
                self.drop_retained(now, true);
                None
            }
        }
    }

    /// One bounded handshake initiation into the ordinary class, if free.
    fn handshake(
        &mut self,
        tunnel: &mut Tunn,
        host: Limits,
        now: u64,
        dst: &mut [u8],
    ) -> Option<CallOutcome> {
        if !self.can_allocate(Class::Ordinary) {
            return None;
        }
        let limits = self.limits(host, false, None);
        let base = dst.as_ptr();
        let (off, len) = match tunnel.format_handshake_initiation_with_budget(
            dst,
            false,
            limits.ordinary_budget(),
        ) {
            TunnResult::WriteToNetwork(w) => (offset_of(base, w.as_ptr()), w.len()),
            _ => return None,
        };
        let len = place(dst, off, len);
        let handle = self.allocate(Class::Ordinary).expect("checked free");
        let out = self.store(
            tunnel,
            handle,
            Class::Ordinary,
            Kind::Handshake,
            None,
            None,
            &dst[..len],
            None,
            None,
            now,
        );
        Some(self.network(&out, false))
    }
}

// ------------------------------------------------------------------ read

/// What a receive produced, as owned facts once the borrow of `dst` ends.
enum Got {
    Inner { v6: bool, off: usize, len: usize },
    Network { off: usize, len: usize },
    Refused,
    Nothing,
}

impl Owner {
    fn read_call(
        &mut self,
        tunnel: &mut Tunn,
        src: &[u8],
        rx: &RxFacts,
        host: &CallLimits,
        now: MonotonicMillis,
        dst: &mut [u8],
    ) -> CallOutcome {
        let host = match check_limits(host) {
            Ok(l) => l,
            Err(e) => return self.outcome(Err(e)),
        };
        let cand = rx.candidate_path;
        if let Err(e) = check_path(&cand) {
            return self.outcome(Err(e));
        }
        let family_ok = matches!(
            (cand.family, rx.source),
            (Family::Ipv4, SocketAddr::V4(_)) | (Family::Ipv6, SocketAddr::V6(_))
        );
        let length_ok = match rx.truncated {
            true => rx.original_u as usize >= src.len(),
            false => rx.original_u as usize == src.len(),
        };
        if src.is_empty() || rx.source.port() == 0 || !family_ok || !length_ok {
            return self.outcome(Err(OwnerError::InvalidBounds));
        }
        let now = match self.enter(tunnel, now) {
            Ok(n) => n,
            Err(e) => return self.outcome(Err(e)),
        };
        self.apply_host_caps(tunnel, host, now);
        // Storage first: plaintext, a mandatory answer or a cookie reply all
        // fit this before anything authenticates or consumes replay state.
        let required = src
            .len()
            .max(self.mandatory.max() as usize)
            .max(self.base_cap() as usize);
        if dst.len() < required {
            return self.short(required, dst.len());
        }
        let current = self.path.facts.path_generation;
        let token = cand.path_generation;
        if rx.retired_socket || token < current {
            // Retired-socket input and stale tokens die before authentication.
            self.counters.retired_input += 1;
            let mut o = self.outcome(Ok(CallDisposition::NoOutput));
            o.input_consumed = true;
            return o;
        }
        let tentative = token > current;
        if tentative {
            if !self.tentative_token_ok(token, rx.source)
                || cand.profile_generation != self.host_profile
            {
                return self.outcome(Err(OwnerError::StaleHandle));
            }
        } else if cand != self.path.facts || self.path.endpoint.is_some_and(|e| e != rx.source) {
            // The current token reused for a different observed path.
            return self.outcome(Err(OwnerError::StaleHandle));
        }
        let internal = match tentative {
            true => self.path.internal.checked_add(1),
            false => Some(self.path.internal),
        };
        let Some(internal) = internal else {
            return self.outcome(Err(OwnerError::Busy));
        };
        // A mandatory WG answer must be ownable before its state commits:
        // now, by its class and a handle (else the caps refuse it before
        // authentication), and after this receive's own effects (else the
        // tunnel refuses the commit after authentication, `AnswerHold`).
        // Adopting the candidate cancels every unsent output, and a new
        // current session the unsent initiated request; either queues a
        // record that bars the answer's handle until the host polls it.
        let busy = !self.can_allocate(Class::Response);
        let limits = self.limits(host, busy, tentative.then_some(&cand));
        // Whether the candidate could be adopted at all, decided now: the
        // adoption that follows a mandatory-answer commit must not fail.
        let adoptable = match tentative {
            true => self.adoption_plan(&cand),
            false => Ok(()),
        };
        let hold = AnswerHold {
            on_adoption: tentative && Class::ALL.iter().any(|&c| self.unsent(c)),
            on_session_change: self.unsent(Class::Initiated),
            adoption_unusable: adoptable.is_err(),
            prepare: true,
        };
        let session_before = self.ctx_session();
        let ingress = Ingress {
            original_u: rx.original_u,
            truncated: rx.truncated,
            retired: false,
            candidate_path: internal,
            source: Some(rx.source),
            limits,
            now: MonotonicMillis(now),
            // Adopting the candidate binds its sizes and qualification
            // before this very packet is dispatched.
            candidate: tentative.then(|| self.path_codec(&cand)).flatten(),
        };
        let window = tentative.then(|| tunnel.begin_new_path());
        let base = dst.as_ptr();
        let (result, report) = tunnel.pmtu_read_holding(
            &mut self.ctx,
            self.entropy.as_mut(),
            ingress,
            hold,
            src,
            dst,
        );
        // The epoch nonces drawn before a mandatory-answer commit, for the
        // adoption and session change below; `read` discards any left over.
        self.prepared_nonces = report.nonces.iter().flatten().copied().collect();
        let mut event_flags = 0;
        if report.accepted.is_some() {
            event_flags |= flags::INPUT_ACCEPTED;
        }
        if report.peer_authenticated {
            event_flags |= flags::PEER_AUTHENTICATED;
        }
        if report.path_adopted {
            event_flags |= flags::PATH_ADOPTED;
        }
        let got = match result {
            TunnResult::WriteToTunnelV4(p, _) => Got::Inner {
                v6: false,
                off: offset_of(base, p.as_ptr()),
                len: p.len(),
            },
            TunnResult::WriteToTunnelV6(p, _) => Got::Inner {
                v6: true,
                off: offset_of(base, p.as_ptr()),
                len: p.len(),
            },
            TunnResult::WriteToNetwork(p) => Got::Network {
                off: offset_of(base, p.as_ptr()),
                len: p.len(),
            },
            TunnResult::Err(WireGuardError::OutputBudgetExceeded)
            | TunnResult::Err(WireGuardError::DestinationBufferTooSmall)
                if report.accepted.is_none() =>
            {
                Got::Refused
            }
            _ => Got::Nothing,
        };
        if !report.path_adopted {
            if let Some(w) = window {
                tunnel.restore_udp_window(w);
            }
        }
        // Adoption before anything else: the old path's identities die
        // before any evidence from this read reaches the controller.
        if report.path_adopted {
            tunnel.discard_imitation_hint();
            if let Err(e) = self.adopt(cand, rx.source, internal, now) {
                let mut o = self.outcome(Err(e));
                o.input_consumed = true;
                o.event_flags |= event_flags;
                return o;
            }
        } else if tentative {
            self.remember_candidate(token, rx.source);
        } else if report.peer_authenticated && self.path.endpoint.is_none() {
            self.path.endpoint = Some(rx.source);
        }
        if matches!(
            report.control,
            Some(Control::Malformed(_)) | Some(Control::UnknownEnvelope)
        ) {
            self.counters.control_malformed += 1;
        }
        if let Some(evidence) = report.evidence {
            self.event(now, evidence.event());
        }
        let mut secondary = SecondaryDisposition::None;
        if let Some(rx) = report.secondary {
            secondary = self.secondary_received(rx, &dst[..rx.ip_len], now);
            event_flags |= flags::SECONDARY_CONSUMED;
            // Consumed by the library: its plaintext is not the host's.
            dst[..rx.len].fill(0);
        }
        self.sync_session(tunnel, now);
        if self.ctx_session() != session_before {
            event_flags |= flags::SESSION_CHANGED;
        }
        let mut o = match got {
            Got::Inner { v6, off, len } => {
                if self.inbound_permitted() {
                    let len = place(dst, off, len);
                    let mut o = self.outcome(Ok(CallDisposition::Output));
                    o.kind = match v6 {
                        true => OutputKind::InnerIpv6,
                        false => OutputKind::InnerIpv4,
                    };
                    o.output_len = len as u32;
                    o
                } else {
                    self.counters.inbound_gated += 1;
                    self.outcome(Ok(CallDisposition::NoOutput))
                }
            }
            Got::Network { off, len } => {
                // A cookie reply (accepted nothing) goes only to its observed
                // candidate source, under the candidate's conservative
                // control cap, adopts nothing and carries no E evidence.
                let cookie = report.accepted.is_none();
                let fits = !cookie || len as u32 <= limits.parts().1;
                match (fits, self.allocate(Class::Response)) {
                    (true, Some(handle)) => {
                        let len = place(dst, off, len);
                        let (kind, host_path) = match cookie {
                            true => (Kind::Cookie, Some(token)),
                            false => (Kind::WgResponse, None),
                        };
                        let out = self.store(
                            tunnel,
                            handle,
                            Class::Response,
                            kind,
                            None,
                            None,
                            &dst[..len],
                            None,
                            host_path,
                            now,
                        );
                        self.network(&out, true)
                    }
                    _ => {
                        // Never sent. A WG answer was admitted before its
                        // commit against this receive's own effects, and
                        // those effects were made infallible first
                        // (`AnswerHold`), so only an optional cookie reply
                        // reaches this; `answer_lost` stays zero. Counted,
                        // never asserted: this runs under extern "C".
                        match cookie {
                            true => self.counters.cookie_dropped += 1,
                            false => self.counters.answer_lost += 1,
                        }
                        self.outcome(Ok(CallDisposition::NoOutput))
                    }
                }
            }
            Got::Refused => {
                // A mandatory answer that could not be owned: refused before
                // its commit, so the same datagram can be retried -- after
                // the host polls the records an adoption here just queued,
                // or once entropy is available again. Nothing was consumed.
                self.counters.response_refused += 1;
                let refusal = match report.answer_refused {
                    Some(AnswerRefusal::Entropy) => Some(OwnerError::Entropy),
                    Some(AnswerRefusal::Unadoptable) => {
                        Some(adoptable.err().unwrap_or(OwnerError::Busy))
                    }
                    Some(AnswerRefusal::Held) => {
                        self.counters.answer_held += 1;
                        None
                    }
                    None => None,
                };
                if let Some(e) = refusal {
                    let mut o = self.outcome(Err(e));
                    o.event_flags |= event_flags;
                    return o;
                }
                let mut o = self.outcome(Ok(CallDisposition::Backpressure));
                o.required_len = Some(self.mandatory.response.max(self.mandatory.keepalive));
                o.allowed_len = Some(limits.parts().1);
                o.event_flags |= event_flags;
                return o;
            }
            Got::Nothing => self.outcome(Ok(CallDisposition::NoOutput)),
        };
        o.input_consumed = true;
        o.secondary = secondary;
        o.event_flags |= event_flags;
        if self.ctx.response_pending()
            || self.pending_probe.is_some()
            || self.retained.as_ref().is_some_and(|r| !r.final_out)
        {
            o.event_flags |= flags::MORE_WORK;
        }
        o
    }

    /// Adopt an authenticated candidate path: invalidate the old one first.
    fn adopt(
        &mut self,
        facts: PathFacts,
        source: SocketAddr,
        internal: u64,
        now: u64,
    ) -> Result<(), OwnerError> {
        let config = controller_config(&self.settings, &self.mandatory, self.cap.token, &facts);
        let nonce = self.nonce();
        match (config, nonce) {
            (Ok(config), Some(n)) => {
                let config = self.with_secondary(config);
                self.new_path(facts, internal, Some(source), config, n, now);
                Ok(())
            }
            _ => {
                // The codec already moved to the candidate; a controller left
                // on the old path would be incoherent with it.
                self.path = PathState {
                    facts,
                    internal,
                    endpoint: Some(source),
                };
                self.fail_closed(now, OwnerReason::Disabled);
                Err(OwnerError::Unavailable)
            }
        }
    }

    /// Whether a tentative `token` may come with `source` (v1 guide, "Ingress
    /// and paths"): a token is bound to the one source it was first observed
    /// with. A remembered token is valid only with that source. A token not
    /// remembered is valid only while fresh -- above every token seen, as
    /// `path_v1` requires -- because a lower one was either not issued in
    /// order or was superseded and forgotten, so its binding can no longer be
    /// checked. Either refusal is -7 before authentication with nothing
    /// consumed, and the host tags the source afresh.
    fn tentative_token_ok(&self, token: u64, source: SocketAddr) -> bool {
        match self.candidates.iter().find(|&&(t, _)| t == token) {
            Some(&(_, bound)) => bound == source,
            None => token > self.max_token,
        }
    }

    /// Remember the source a tentative token was observed with; the oldest
    /// binding goes when `MAX_CANDIDATES` are held.
    fn remember_candidate(&mut self, token: u64, source: SocketAddr) {
        if !self.candidates.iter().any(|&(t, _)| t == token) {
            if self.candidates.len() == MAX_CANDIDATES {
                self.candidates.pop_front();
            }
            self.candidates.push_back((token, source));
        }
        self.max_token = self.max_token.max(token);
    }

    /// Move to a new path: identities, unsent outputs and retained drains
    /// bound to the old one are invalidated before anything else.
    fn new_path(
        &mut self,
        facts: PathFacts,
        internal: u64,
        endpoint: Option<SocketAddr>,
        config: Config,
        nonce: [u8; 16],
        now: u64,
    ) {
        self.path = PathState {
            facts,
            internal,
            endpoint,
        };
        self.max_token = self.max_token.max(facts.path_generation);
        if let Some(a) = self.secondary.as_mut() {
            a.reverse_envelope_u = None;
        }
        // Tokens at or below the new current one are stale from now on; a
        // newer candidate keeps its binding.
        self.candidates.retain(|&(t, _)| t > facts.path_generation);
        // The codec moves with the new path's sizes and qualification (an
        // adoption already moved it, with the same ones).
        self.ctx.path_changed_to(internal, self.path_codec(&facts));
        for class in Class::ALL {
            if self.outputs[class.index()]
                .as_ref()
                .is_some_and(|o| !matches!(o.state, OutState::Accepted { .. }))
            {
                self.cancel(class, OwnerReason::PathChanged, now);
            }
        }
        self.withdraw_pending();
        self.drop_retained(now, true);
        self.reconfigure_codec(now);
        self.event(
            now,
            Event::PathChanged {
                path: internal,
                config,
                epoch_nonce: nonce,
            },
        );
    }
}

// ------------------------------------------------------------------ poll

impl Owner {
    fn poll_call(
        &mut self,
        tunnel: &mut Tunn,
        host: &CallLimits,
        now: MonotonicMillis,
        dst: &mut [u8],
    ) -> CallOutcome {
        let host = match check_limits(host) {
            Ok(l) => l,
            Err(e) => return self.outcome(Err(e)),
        };
        let now = match self.enter(tunnel, now) {
            Ok(n) => n,
            Err(e) => return self.outcome(Err(e)),
        };
        self.apply_host_caps(tunnel, host, now);
        let mut need = 0usize;
        for _ in 0..2 {
            if let Some(o) = self.take_notice(dst, &mut need) {
                return o;
            }
            if self.stopped.is_some() {
                break;
            }
            if let Some(o) = self.produce(tunnel, host, now, dst, &mut need) {
                return o;
            }
            if self.cancellations.is_empty() && self.notice.is_none() {
                break;
            }
        }
        if self.stopped.is_none()
            && self.can_allocate(Class::Ordinary)
            && (tunnel.pmtu_timer_wakeup() == Some(Duration::ZERO)
                || self.activation_owed(tunnel, now))
            && self.noise_retry_at.map_or(true, |r| r <= now)
        {
            // Noise service or an Activate's handshake was due and this poll
            // could not produce it (a cap or `dst` refusal gives the demand
            // back): advertise it again one service interval from now. An
            // earlier poll inside that interval does not postpone it.
            self.noise_retry_at = Some(now.saturating_add(NOISE_RETRY_MS));
        }
        let print = self.status_fingerprint();
        if self.reported != Some(print) {
            self.reported = Some(print);
            let mut o = self.outcome(Ok(CallDisposition::Output));
            o.kind = OutputKind::StatusChanged;
            return o;
        }
        let mut o = self.outcome(Ok(CallDisposition::NoOutput));
        if need > 0 {
            o.required_len = Some(u32::try_from(need).unwrap_or(u32::MAX));
            o.allowed_len = Some(u32::try_from(dst.len()).unwrap_or(u32::MAX));
            o.event_flags |= flags::MORE_WORK;
        }
        o
    }

    /// Cancellations first, then a retained drain's terminal notice, then a
    /// legacy refusal: host-visible, needing no new output handle.
    fn take_notice(&mut self, dst: &mut [u8], need: &mut usize) -> Option<CallOutcome> {
        if let Some((handle, reason)) = self.cancellations.pop_front() {
            let mut o = self.outcome(Ok(CallDisposition::Output));
            o.kind = OutputKind::Canceled;
            o.handle = Some(handle);
            o.reason = reason;
            return Some(o);
        }
        match self.notice.take() {
            Some(Notice::Feedback { packet, reserved }) => {
                if dst.len() < packet.len() {
                    *need = (*need).max(packet.len());
                    self.notice = Some(Notice::Feedback { packet, reserved });
                } else {
                    dst[..packet.len()].copy_from_slice(&packet);
                    self.accounting.release(reserved);
                    self.counters.feedback_generated += 1;
                    let mut o = self.outcome(Ok(CallDisposition::Output));
                    o.kind = OutputKind::Feedback;
                    o.output_len = packet.len() as u32;
                    o.reason = OwnerReason::PartialDrop;
                    return Some(o);
                }
            }
            Some(Notice::PartialDrop) => {
                let mut o = self.outcome(Ok(CallDisposition::Output));
                o.kind = OutputKind::StatusChanged;
                o.reason = OwnerReason::PartialDrop;
                return Some(o);
            }
            None => {}
        }
        if std::mem::take(&mut self.legacy_pending) {
            let mut o = self.outcome(Ok(CallDisposition::Output));
            o.kind = OutputKind::StatusChanged;
            o.reason = OwnerReason::LegacyApiRefused;
            return Some(o);
        }
        None
    }

    /// At most one new network output, in priority order.
    fn produce(
        &mut self,
        tunnel: &mut Tunn,
        host: Limits,
        now: u64,
        dst: &mut [u8],
        need: &mut usize,
    ) -> Option<CallOutcome> {
        if let Some(o) = self.encode_pending(tunnel, host, now, dst, need) {
            return Some(o);
        }
        if let Some(o) = self.poll_response(tunnel, host, now, dst, need) {
            return Some(o);
        }
        if let Some(o) = self.next_fragment(tunnel, host, now, dst, need) {
            return Some(o);
        }
        if let Some(o) = self.timers(tunnel, host, now, dst, need) {
            return Some(o);
        }
        if let Some(o) = self.drain(tunnel, host, now, dst, need) {
            return Some(o);
        }
        self.settle_activation(tunnel, now);
        if self.activation_owed(tunnel, now) {
            if dst.len() < self.mandatory.initiation as usize {
                *need = (*need).max(self.mandatory.initiation as usize);
                return None;
            }
            // Released only once the cycle exists: produced here, or taken
            // over by Noise (a burst prepared before its first datagram was
            // refused). A cap or class refusal keeps it owed.
            let o = self.handshake(tunnel, host, now, dst);
            if o.is_some() || tunnel.pmtu_handshake_underway() {
                self.wants_handshake = None;
            }
            return o;
        }
        None
    }

    /// Whether an Activate's handshake cycle is still the owner's to start:
    /// owed, no usable session, Noise not already running a cycle, and not
    /// lapsed. Read-only.
    fn activation_owed(&self, tunnel: &Tunn, now: u64) -> bool {
        self.wants_handshake.is_some_and(|at| {
            now < at.saturating_add(ACTIVATE_CYCLE_MS)
                && !tunnel.pmtu_has_usable_session()
                && !tunnel.pmtu_handshake_underway()
        })
    }

    /// Release an Activate demand that is no longer the owner's: satisfied
    /// by a session, transferred to a cycle Noise is running, or lapsed.
    /// Every entry runs it (`enter`), and `produce` again after its own
    /// work.
    fn settle_activation(&mut self, tunnel: &Tunn, now: u64) {
        if self.wants_handshake.is_some() && !self.activation_owed(tunnel, now) {
            self.wants_handshake = None;
        }
    }

    fn encode_pending(
        &mut self,
        tunnel: &mut Tunn,
        host: Limits,
        now: u64,
        dst: &mut [u8],
        need: &mut usize,
    ) -> Option<CallOutcome> {
        let (request, emitted) = self.pending_probe?;
        if !self.can_allocate(Class::Initiated) {
            return None;
        }
        let target = request.target.get() as usize;
        if dst.len() < target {
            *need = (*need).max(target);
            return None;
        }
        let accounting = Arc::clone(&self.accounting);
        let acct = accounting.now();
        // Process-wide arbitration before any admission check: the context
        // waits its turn among every initiator of the process, so the
        // shared budget goes first come first served, not to whichever
        // context the host happens to call first after a refill.
        let who = Initiator::Context(self.cap.token);
        let urgent = self
            .controller
            .status()
            .confirmation_due
            .is_some_and(|d| d.0 <= now);
        self.queued = true;
        if !accounting.init_turn(who, urgent, acct.0) {
            self.retry_at = Some(now.saturating_add(INIT_TURN_RETRY_MS));
            return None;
        }
        let limits = self.limits(host, false, None);
        let srtt_ms = self.controller.status().srtt_ms;
        let base = dst.as_ptr();
        let encoded = {
            let mut shared = accounting.admission();
            let mut local = shared.rebased(acct, MonotonicMillis(now));
            let input = EncodeInput {
                request: &request,
                emitted_at: MonotonicMillis(emitted),
                srtt_ms,
                limits,
                now: MonotonicMillis(now),
            };
            let r = match request.kind {
                RequestKind::SecondaryReadiness | RequestKind::SecondaryProbe => {
                    self.seal_secondary(tunnel, &mut local, input, dst)
                }
                _ => tunnel
                    .pmtu_encode(&mut self.ctx, &mut local, input, dst)
                    .map(|e| {
                        (
                            offset_of(base, e.bytes.as_ptr()),
                            e.bytes.len(),
                            e.serialized(),
                            e.handle,
                            e.binding,
                            e.kind,
                        )
                    }),
            };
            *shared = local.rebased(MonotonicMillis(now), acct);
            r
        };
        match encoded {
            Ok((off, len, serialized, internal, binding, kind)) => {
                let len = place(dst, off, len);
                self.pending_probe = None;
                self.retry_at = None;
                self.queued = false;
                accounting.init_leave(who);
                self.event(now, serialized);
                let handle = self.allocate(Class::Initiated).expect("checked free");
                let kind = match kind {
                    RequestKind::Capability => Kind::CapReq,
                    RequestKind::Probe => Kind::Probe,
                    RequestKind::SecondaryReadiness => Kind::SecondaryReadiness,
                    RequestKind::SecondaryProbe => Kind::SecondaryProbe,
                };
                let out = self.store(
                    tunnel,
                    handle,
                    Class::Initiated,
                    kind,
                    Some(internal),
                    Some(binding),
                    &dst[..len],
                    Some(request.local_deadline.0),
                    None,
                    now,
                );
                Some(self.network(&out, false))
            }
            Err(Refusal::Deferred { retry_at }) => {
                // Global or per-peer pacing: wait, spend nothing, never spin.
                self.counters.deferred += 1;
                self.retry_at = Some(retry_at.0);
                let wait = retry_at.0.saturating_sub(now);
                accounting.init_deferred(who, Some(acct.0.saturating_add(wait)));
                None
            }
            Err(Refusal::InitiationBusy) => None,
            Err(Refusal::DestinationTooSmall { required, .. }) => {
                *need = (*need).max(required as usize);
                None
            }
            Err(_) => {
                accounting.init_deferred(who, None);
                // A local refusal before serialization (the call's candidate
                // cap below the target, a stale binding): no nonce or token
                // was spent; the controller records it as local pressure.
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
                None
            }
        }
    }

    fn poll_response(
        &mut self,
        tunnel: &mut Tunn,
        host: Limits,
        now: u64,
        dst: &mut [u8],
        need: &mut usize,
    ) -> Option<CallOutcome> {
        if !self.ctx.response_pending() || !self.can_allocate(Class::Response) {
            return None;
        }
        let ack = self.mandatory.ack as usize;
        if dst.len() < ack {
            *need = (*need).max(ack);
            return None;
        }
        let limits = self.limits(host, false, None);
        let accounting = Arc::clone(&self.accounting);
        let acct = accounting.now();
        let base = dst.as_ptr();
        let polled = {
            let mut shared = accounting.admission();
            let mut local = shared.rebased(acct, MonotonicMillis(now));
            let r = tunnel
                .pmtu_poll(&mut self.ctx, &mut local, limits, MonotonicMillis(now), dst)
                .map(|o| (offset_of(base, o.bytes.as_ptr()), o.bytes.len(), o.handle));
            *shared = local.rebased(MonotonicMillis(now), acct);
            r
        };
        match polled {
            Ok((off, len, internal)) => {
                self.response_retry_at = None;
                let len = place(dst, off, len);
                let handle = self.allocate(Class::Response).expect("checked free");
                let out = self.store(
                    tunnel,
                    handle,
                    Class::Response,
                    Kind::ControlAck,
                    Some(internal),
                    None,
                    &dst[..len],
                    None,
                    None,
                    now,
                );
                Some(self.network(&out, false))
            }
            Err(Refusal::Deferred { retry_at }) => {
                self.counters.deferred += 1;
                self.response_retry_at = Some(retry_at.0);
                None
            }
            Err(Refusal::NothingQueued) => None,
            Err(Refusal::DestinationTooSmall { required, .. }) => {
                *need = (*need).max(required as usize);
                None
            }
            Err(_) => {
                // An optional E response that cannot be serialized under
                // this call's caps is dropped with a diagnostic.
                self.counters.response_dropped += 1;
                None
            }
        }
    }

    /// Noise's own timers under the finite budget: keepalive, rekey and
    /// handshake retries, junk and imitation bursts.
    fn timers(
        &mut self,
        tunnel: &mut Tunn,
        host: Limits,
        now: u64,
        dst: &mut [u8],
        need: &mut usize,
    ) -> Option<CallOutcome> {
        if !self.can_allocate(Class::Ordinary) {
            return None;
        }
        let limits = self.limits(host, false, None);
        let base = dst.as_ptr();
        let (off, len) = match tunnel.update_timers_with_budget(dst, limits.ordinary_budget()) {
            TunnResult::WriteToNetwork(w) => (offset_of(base, w.as_ptr()), w.len()),
            TunnResult::Err(WireGuardError::DestinationBufferTooSmall) => {
                *need = (*need).max(self.base_cap() as usize);
                return None;
            }
            _ => return None,
        };
        let len = place(dst, off, len);
        let handle = self.allocate(Class::Ordinary).expect("checked free");
        let out = self.store(
            tunnel,
            handle,
            Class::Ordinary,
            Kind::Timer,
            None,
            None,
            &dst[..len],
            None,
            None,
            now,
        );
        Some(self.network(&out, false))
    }

    /// A packet the legacy queue already owned when the owner attached,
    /// under the current finite cap and only while data is permitted.
    fn drain(
        &mut self,
        tunnel: &mut Tunn,
        host: Limits,
        now: u64,
        dst: &mut [u8],
        need: &mut usize,
    ) -> Option<CallOutcome> {
        if tunnel.pmtu_queued_packets() == 0
            || !tunnel.pmtu_has_usable_session()
            || !self.data_permitted()
            || !self.can_allocate(Class::Ordinary)
        {
            return None;
        }
        let cap = self.base_cap() as usize;
        if dst.len() < cap {
            *need = (*need).max(cap);
            return None;
        }
        let limits = self.limits(host, false, None);
        let base = dst.as_ptr();
        let (result, _dropped) = tunnel.pmtu_drain_queued(dst, limits);
        let (off, len) = match result {
            TunnResult::WriteToNetwork(w) => (offset_of(base, w.as_ptr()), w.len()),
            _ => return None,
        };
        let len = place(dst, off, len);
        let handle = self.allocate(Class::Ordinary).expect("checked free");
        let out = self.store(
            tunnel,
            handle,
            Class::Ordinary,
            Kind::Drain,
            None,
            None,
            &dst[..len],
            None,
            None,
            now,
        );
        Some(self.network(&out, false))
    }
}

// ------------------------------------------------------------------ events

impl Owner {
    fn host_event_call(
        &mut self,
        tunnel: &mut Tunn,
        event: &HostEvent,
        now: MonotonicMillis,
    ) -> Result<(), OwnerError> {
        let now = self.enter(tunnel, now)?;
        let (handle, path, profile) = match *event {
            HostEvent::Activate {
                path_generation,
                profile_generation,
            } => {
                if path_generation != self.path.facts.path_generation
                    || profile_generation != self.host_profile
                {
                    return Err(OwnerError::StaleHandle);
                }
                if self.stopped.is_some() {
                    return Err(OwnerError::Unavailable);
                }
                let n = self.nonce().ok_or(OwnerError::Entropy)?;
                self.event(now, Event::Activate { epoch_nonce: n });
                // With no session the demand may request one ordinary,
                // bounded WG handshake cycle; WireGuard's rules bound it. A
                // repeated Activate keeps the first one's lapse time.
                if self.wants_handshake.is_none() {
                    self.wants_handshake = Some(now);
                }
                return Ok(());
            }
            HostEvent::Sent {
                handle,
                path_generation,
                profile_generation,
                ..
            }
            | HostEvent::WouldBlock {
                handle,
                path_generation,
                profile_generation,
            }
            | HostEvent::Refused {
                handle,
                path_generation,
                profile_generation,
                ..
            }
            | HostEvent::OutcomeUnknown {
                handle,
                path_generation,
                profile_generation,
            }
            | HostEvent::Writable {
                handle,
                path_generation,
                profile_generation,
            } => (handle, path_generation, profile_generation),
        };
        let class = self
            .find(handle, path, profile)
            .ok_or(OwnerError::StaleHandle)?;
        let out = self.outputs[class.index()].expect("found");
        match *event {
            HostEvent::Sent {
                actual_u,
                accepted_at,
                ..
            } => {
                if out.state != OutState::Ready {
                    return Err(OwnerError::StaleHandle);
                }
                if accepted_at.0 < out.issued_at || accepted_at.0 > now {
                    return Err(OwnerError::InvalidBounds);
                }
                if actual_u != out.len {
                    // A short (or impossible) send is a terminal unknown.
                    self.counters.unknown += 1;
                    self.terminal(class, &out, LocalFailure::OutcomeUnknown, now);
                    return Err(OwnerError::SendOutcomeUnknown);
                }
                self.sent(class, &out, accepted_at.0, now);
                Ok(())
            }
            HostEvent::WouldBlock { .. } => {
                if out.state != OutState::Ready {
                    return Err(OwnerError::StaleHandle);
                }
                self.counters.would_block += 1;
                match (class, out.internal, out.binding) {
                    (Class::Initiated, Some(h), Some(b)) => {
                        self.event(
                            now,
                            Event::LocalFailure {
                                binding: b,
                                handle: h,
                                failure: LocalFailure::WouldBlock,
                            },
                        );
                        self.ctx.initiated_completion(
                            h,
                            Completion::WouldBlock,
                            MonotonicMillis(now),
                        );
                    }
                    (Class::Response, Some(h), _) => {
                        self.ctx.response_completion(
                            h,
                            Completion::WouldBlock,
                            MonotonicMillis(now),
                        );
                    }
                    _ => {}
                }
                if let Some(o) = self.outputs[class.index()].as_mut() {
                    o.state = OutState::Blocked;
                }
                Ok(())
            }
            HostEvent::Writable { .. } => {
                if out.state != OutState::Blocked {
                    return Err(OwnerError::StaleHandle);
                }
                match (class, out.internal, out.binding) {
                    (Class::Initiated, Some(h), Some(b)) => {
                        self.event(
                            now,
                            Event::Writable {
                                binding: b,
                                handle: h,
                            },
                        );
                        self.ctx.initiated_completion(
                            h,
                            Completion::Writable,
                            MonotonicMillis(now),
                        );
                    }
                    (Class::Response, Some(h), _) => {
                        self.ctx
                            .response_completion(h, Completion::Writable, MonotonicMillis(now));
                    }
                    _ => {}
                }
                if let Some(o) = self.outputs[class.index()].as_mut() {
                    o.state = OutState::Ready;
                }
                Ok(())
            }
            HostEvent::Refused { code, .. } => {
                if matches!(out.state, OutState::Accepted { .. }) {
                    return Err(OwnerError::StaleHandle);
                }
                self.counters.refused += 1;
                self.terminal(class, &out, LocalFailure::Refused, now);
                // A numeric bound belongs to the route the output was sent
                // on: only the active path's own output lowers that path. A
                // cookie reply bound to a tentative candidate just completes;
                // its bound is not a fact about the active path.
                let active = out.host_path == self.path.facts.path_generation;
                if let (true, RefusedCode::LocalInterfaceBound(Some(limit))) = (active, code) {
                    self.lower_hard(limit, now);
                    // Every unsent output above the new bound is invalid
                    // from now on: its record is queued before any further
                    // allocation, and its next Writable or Sent is stale.
                    self.expire_outputs(tunnel, now);
                }
                Ok(())
            }
            HostEvent::OutcomeUnknown { .. } => {
                if matches!(out.state, OutState::Accepted { .. }) {
                    return Err(OwnerError::StaleHandle);
                }
                self.counters.unknown += 1;
                self.terminal(class, &out, LocalFailure::OutcomeUnknown, now);
                Ok(())
            }
            HostEvent::Activate { .. } => Err(OwnerError::InvalidRecord),
        }
    }

    /// A full, timely send: never delivery evidence.
    fn sent(&mut self, class: Class, out: &Output, accepted_at: u64, now: u64) {
        self.counters.sent += 1;
        let at = MonotonicMillis(accepted_at);
        self.record_sent(class, out, accepted_at);
        // Only an initiated output is the tracked request: the codec numbers
        // its answers on their own, so one can have the same internal handle.
        if let Some(t) = self
            .secondary
            .as_mut()
            .and_then(|a| a.pending.as_mut())
            .filter(|t| class == Class::Initiated && Some(t.pending.probe().handle) == out.internal)
        {
            t.accepted_at = Some(accepted_at);
        }
        match (class, out.internal, out.binding) {
            (Class::Initiated, Some(h), Some(b)) => {
                self.event(
                    now,
                    Event::Sent {
                        binding: b,
                        handle: h,
                        bytes: out.len,
                        accepted_at: at,
                    },
                );
                self.ctx.initiated_completion(
                    h,
                    Completion::Sent {
                        bytes: out.len,
                        accepted_at: at,
                    },
                    MonotonicMillis(now),
                );
                let t = self.capture_t();
                let live = self.ctx.initiated_handle() == Some(h);
                match (self.outputs[class.index()].as_mut(), live) {
                    (Some(o), true) => {
                        o.state = OutState::Accepted {
                            network_deadline: accepted_at.saturating_add(t),
                        }
                    }
                    // Early evidence already completed the request.
                    _ => self.outputs[class.index()] = None,
                }
            }
            (Class::Response, Some(h), _) => {
                self.ctx.response_completion(
                    h,
                    Completion::Sent {
                        bytes: out.len,
                        accepted_at: at,
                    },
                    MonotonicMillis(now),
                );
                self.outputs[class.index()] = None;
            }
            _ => self.outputs[class.index()] = None,
        }
        if out.kind == Kind::Fragment && self.retained.as_ref().is_some_and(|r| r.final_out) {
            // The whole original is on the wire: released, nothing dropped.
            self.drop_retained(now, false);
        }
    }

    /// A terminal local outcome: no rollback, no evidence, never retried.
    fn terminal(&mut self, class: Class, out: &Output, failure: LocalFailure, now: u64) {
        let completion = match failure {
            LocalFailure::OutcomeUnknown => Completion::OutcomeUnknown,
            _ => Completion::Refused,
        };
        match (class, out.internal, out.binding) {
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
        self.outputs[class.index()] = None;
        if out.kind == Kind::Fragment {
            self.drop_retained(now, true);
        }
    }

    /// A numeric local interface refusal: lowers this path's hard ceiling,
    /// never confirms anything.
    fn lower_hard(&mut self, limit: u32, now: u64) {
        if !u_ok(limit) || limit >= self.path.facts.hard_u {
            return;
        }
        self.path.facts.hard_u = limit;
        self.reconfigure_codec(now);
        let binding = self.controller.status().binding;
        if let Ok(maximum) = UdpPayloadBytes::new(limit) {
            self.event(now, Event::LocalBound { binding, maximum });
        }
    }
}

// ------------------------------------------------------------------ status, path, update

impl Owner {
    fn status_call(
        &mut self,
        tunnel: &mut Tunn,
        now: MonotonicMillis,
    ) -> Result<OwnerStatus, OwnerError> {
        self.enter(tunnel, now)?;
        self.refresh_wake(tunnel);
        let s = self.controller.status();
        let get = |u: Option<UdpPayloadBytes>| u.map(UdpPayloadBytes::get);
        let s4 = self.s4(tunnel);
        let inner = s
            .operational
            .and_then(|op| transport_plaintext_room(op.get().min(self.path.facts.hard_u), s4))
            .filter(|&n| n > 0);
        let queued = self.retained.as_ref().map_or(0, |r| r.reserved)
            + match &self.notice {
                Some(Notice::Feedback { reserved, .. }) => *reserved,
                _ => 0,
            };
        let hints = self.controller.hint_counters();
        Ok(OwnerStatus {
            state: s.state,
            tier: s.tier,
            capability: s.capability,
            reason: self.stopped.unwrap_or_else(|| status_reason(&s)),
            path_generation: self.path.facts.path_generation,
            session_generation: (s.binding.session != 0).then_some(s.binding.session),
            profile_generation: self.host_profile,
            evidence_generation: s.binding.evidence,
            operational_u: get(s.operational),
            configured_u: s.configured.get(),
            hinted_u: get(s.hinted),
            confirmed_u: get(s.confirmed),
            inner_mps: inner,
            upper_u: get(s.upper),
            confirmation_age_ms: s.evidence_age_ms,
            next_deadline: self.next_deadline(),
            inner_ipv6_unsupported: inner.map_or(true, |n| n < 1280),
            provisional: s.provisional,
            attempts: u32::from(s.accepted_attempts),
            queued_inner_bytes: u32::try_from(queued).unwrap_or(u32::MAX),
            pending_count: u32::from(s.pending_count),
            confirmation_due: s.confirmation_due,
            evidence_expiry: s.evidence_expiry,
            activation_deadline: s.activation_deadline,
            readiness_deadline: s.readiness_deadline,
            evidence_scope: s.scope,
            upper_provenance: u32::from(s.upper_provenance.0),
            operational_provenance: u32::from(s.operational_provenance.0),
            observed_u: get(s.observed),
            outstanding_outputs: self.outputs.iter().flatten().count() as u32,
            inbound_base_seen: self.ctx.inbound_ready(),
            secondary: s.secondary,
            secondary_scope: self.secondary.as_ref().map(|a| a.target.scope),
            secondary_generation: s.secondary_generation,
            rr_upper_u: get(s.rr_upper),
            local_bound_u: get(s.local_bound),
            os_hint: s.os_hint,
            search_bound_u: get(s.search_bound),
            l_hint_cap_u: get(s.l_hint_cap),
            reverse_envelope_u: self.secondary.as_ref().and_then(|a| a.reverse_envelope_u),
            hints_applied: hints.applied_u32(),
            hints_ignored: hints.ignored_total_u32(),
            claimed_unmatched: self.claimed_unmatched,
        })
    }

    /// A trusted host route/socket change, even at unchanged endpoint bytes.
    fn path_change_call(
        &mut self,
        tunnel: &mut Tunn,
        facts: &PathFacts,
        now: MonotonicMillis,
    ) -> Result<(), OwnerError> {
        check_path(facts)?;
        let now = self.enter(tunnel, now)?;
        if facts.path_generation <= self.max_token {
            return Err(OwnerError::StaleHandle);
        }
        if facts.profile_generation != self.host_profile {
            return Err(OwnerError::InvalidBounds);
        }
        if self.stopped.is_some() {
            return Err(OwnerError::Unavailable);
        }
        // Everything fallible first; the change itself cannot fail.
        bootstrap_fits(&self.settings, &self.mandatory, facts)?;
        let config = controller_config(&self.settings, &self.mandatory, self.cap.token, facts)?;
        codec_sizes(&self.settings, &self.mandatory, facts)?;
        let internal = self.path.internal.checked_add(1).ok_or(OwnerError::Busy)?;
        let nonce = self.nonce().ok_or(OwnerError::Entropy)?;
        let config = self.with_secondary(config);
        self.new_path(*facts, internal, None, config, nonce, now);
        Ok(())
    }

    /// The attached update surface: content-padding MTU and keepalive range,
    /// atomically after validation, as a same-path profile change.
    ///
    /// The whole transaction is validated before `enter`: an invalid update
    /// changes nothing -- not the owner's clock, not a deadline, notice,
    /// output or Noise timer (R3 section 9). Only a valid one is processed at
    /// `now`, deadlines first, and then applied.
    fn update_call(
        &mut self,
        tunnel: &mut Tunn,
        update: &ProfileUpdate,
        now: MonotonicMillis,
    ) -> Result<(), OwnerError> {
        self.check_entry(tunnel, now)?;
        if update.new_profile_generation <= self.host_profile {
            return Err(OwnerError::InvalidBounds);
        }
        if update.content_padding_mtu.is_none() && update.keepalive_range.is_none() {
            return Err(OwnerError::InvalidBounds);
        }
        let mtu = match update.content_padding_mtu {
            Some(m) => Some(
                u16::try_from(m)
                    .ok()
                    .filter(|&m| m != 0)
                    .ok_or(OwnerError::InvalidBounds)?,
            ),
            None => None,
        };
        let range = match update.keepalive_range {
            Some((lo, hi)) => Some(
                crate::noise::normalize_persistent_keepalive_range(lo, hi)
                    .ok_or(OwnerError::InvalidBounds)?,
            ),
            None => None,
        };
        if self.stopped.is_some() {
            return Err(OwnerError::Unavailable);
        }
        let config = controller_config(
            &self.settings,
            &self.mandatory,
            self.cap.token,
            &self.path.facts,
        )?;
        let config = self.with_secondary(config);
        let profile = self.profile.checked_add(1).ok_or(OwnerError::Busy)?;
        // Drawn before `enter`, so a failed draw moves nothing either.
        let nonce = self.nonce().ok_or(OwnerError::Entropy)?;
        let now = self.enter(tunnel, now)?;
        if self.stopped.is_some() {
            // Valid, but the deadlines it processed stopped the owner.
            return Err(OwnerError::Unavailable);
        }
        if let Some(m) = mtu {
            tunnel.pmtu_owned_padding_mtu(&self.cap, m);
        }
        if let Some(r) = range {
            tunnel.pmtu_owned_keepalive_range(&self.cap, r);
        }
        self.profile = profile;
        self.host_profile = update.new_profile_generation;
        self.path.facts.profile_generation = update.new_profile_generation;
        self.ctx.profile_changed(profile);
        for class in Class::ALL {
            if self.outputs[class.index()]
                .as_ref()
                .is_some_and(|o| !matches!(o.state, OutState::Accepted { .. }))
            {
                self.cancel(class, OwnerReason::ProfileChanged, now);
            }
        }
        self.withdraw_pending();
        self.reconfigure_codec(now);
        self.event(
            now,
            Event::ProfileChanged {
                profile,
                config,
                epoch_nonce: nonce,
            },
        );
        Ok(())
    }
}

// ------------------------------------------------------------------ public calls

/// How long a due Noise or Activate demand that a poll could not produce
/// waits before it is advertised again: the Device's own Noise service
/// interval.
const NOISE_RETRY_MS: u64 = 250;

/// How long an Activate's handshake cycle stays owed while the owner cannot
/// start it: WireGuard's own bound on one handshake cycle
/// (`REKEY_ATTEMPT_TIME`). A cycle that starts is bounded by Noise instead.
const ACTIVATE_CYCLE_MS: u64 = crate::noise::timers::REKEY_ATTEMPT_TIME.as_millis() as u64;

/// Every call ends in `finish`/`refresh_wake`, so its result and the next
/// status carry the deadline of everything the owner -- Noise included --
/// does without input.
impl Owner {
    pub(crate) fn write(
        &mut self,
        tunnel: &mut Tunn,
        src: &[u8],
        inner: &InnerFacts,
        host: &CallLimits,
        now: MonotonicMillis,
        dst: &mut [u8],
    ) -> CallOutcome {
        let o = self.write_call(tunnel, src, inner, host, now, dst);
        self.finish(tunnel, o)
    }

    pub(crate) fn read(
        &mut self,
        tunnel: &mut Tunn,
        src: &[u8],
        rx: &RxFacts,
        host: &CallLimits,
        now: MonotonicMillis,
        dst: &mut [u8],
    ) -> CallOutcome {
        let o = self.read_call(tunnel, src, rx, host, now, dst);
        // Unused prepared nonces are discarded, never reused.
        self.prepared_nonces.clear();
        self.finish(tunnel, o)
    }

    pub(crate) fn poll(
        &mut self,
        tunnel: &mut Tunn,
        host: &CallLimits,
        now: MonotonicMillis,
        dst: &mut [u8],
    ) -> CallOutcome {
        let o = self.poll_call(tunnel, host, now, dst);
        self.finish(tunnel, o)
    }

    pub(crate) fn host_event(
        &mut self,
        tunnel: &mut Tunn,
        event: &HostEvent,
        now: MonotonicMillis,
    ) -> Result<(), OwnerError> {
        let r = self.host_event_call(tunnel, event, now);
        self.refresh_wake(tunnel);
        r
    }

    pub(crate) fn status(
        &mut self,
        tunnel: &mut Tunn,
        now: MonotonicMillis,
    ) -> Result<OwnerStatus, OwnerError> {
        let r = self.status_call(tunnel, now);
        self.refresh_wake(tunnel);
        r
    }

    pub(crate) fn path_change(
        &mut self,
        tunnel: &mut Tunn,
        facts: &PathFacts,
        now: MonotonicMillis,
    ) -> Result<(), OwnerError> {
        let r = self.path_change_call(tunnel, facts, now);
        self.refresh_wake(tunnel);
        r
    }

    pub(crate) fn update(
        &mut self,
        tunnel: &mut Tunn,
        update: &ProfileUpdate,
        now: MonotonicMillis,
    ) -> Result<(), OwnerError> {
        let r = self.update_call(tunnel, update, now);
        self.refresh_wake(tunnel);
        r
    }

    pub(crate) fn secondary(
        &mut self,
        tunnel: &mut Tunn,
        update: SecondaryUpdate,
        now: MonotonicMillis,
    ) -> Result<(), OwnerError> {
        let r = self.secondary_call(tunnel, update, now);
        self.refresh_wake(tunnel);
        r
    }

    pub(crate) fn hint(
        &mut self,
        tunnel: &mut Tunn,
        report: &HintReport<'_>,
        now: MonotonicMillis,
    ) -> Result<CallDisposition, OwnerError> {
        let r = self.hint_call(tunnel, report, now);
        self.refresh_wake(tunnel);
        r
    }
}

// ------------------------------------------------------------------ safe Rust wrapper

/// The safe owning Rust API: a DPLPMTUD context exclusively attached to a
/// [`Tunn`] for the wrapper's lifetime.
///
/// `PmtuTunnel` holds the tunnel's only mutable borrow, so no legacy
/// `encapsulate`/`decapsulate`/timer/handshake call or setter can run while
/// it is alive, and it never hands that borrow out. Every field of its
/// inputs and outputs has the meaning of the C record of the same name in
/// `wireguard_ffi.h` (R3 section 9), with `Option` in place of the
/// zero-plus-presence encoding. Dropping it, or [`PmtuTunnel::detach`],
/// cancels owned outputs, releases retained storage and restores legacy
/// operation.
///
/// Attached, the owner is the only way to drive the tunnel:
///
/// ```no_run
/// use boringtun::noise::Tunn;
/// use boringtun::pmtu::{MonotonicMillis, OwnerConfig, PathFacts, PmtuTunnel};
/// fn drive(tunn: &mut Tunn, config: &OwnerConfig, path: &PathFacts) {
///     let mut pmtu = PmtuTunnel::attach(tunn, config, path, MonotonicMillis(0))
///         .unwrap()
///         .unwrap();
///     let _ = pmtu.status(MonotonicMillis(1));
/// }
/// ```
///
/// and the same function with a legacy call while the owner is alive does
/// not compile -- the tunnel is mutably borrowed by the owner (E0499):
///
/// ```compile_fail,E0499
/// use boringtun::noise::Tunn;
/// use boringtun::pmtu::{MonotonicMillis, OwnerConfig, PathFacts, PmtuTunnel};
/// fn drive(tunn: &mut Tunn, config: &OwnerConfig, path: &PathFacts) {
///     let mut pmtu = PmtuTunnel::attach(tunn, config, path, MonotonicMillis(0))
///         .unwrap()
///         .unwrap();
///     let _ = tunn.encapsulate(&[], &mut [0u8; 148]);
///     let _ = pmtu.status(MonotonicMillis(1));
/// }
/// ```
///
/// The owning capability the wrapper holds cannot be named, constructed or
/// toggled outside the library:
///
/// ```compile_fail,E0603
/// let _ = boringtun::pmtu::owner::Attachment { token: 1 };
/// ```
pub struct PmtuTunnel<'t> {
    tunnel: &'t mut Tunn,
    owner: Option<Owner>,
}

impl std::fmt::Debug for PmtuTunnel<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PmtuTunnel")
            .field("owner", &self.owner)
            .finish()
    }
}

impl<'t> PmtuTunnel<'t> {
    /// Attach exclusively and transactionally. `Ok(None)`: the policy is
    /// disabled, nothing was attached and the tunnel stays legacy.
    pub fn attach(
        tunnel: &'t mut Tunn,
        config: &OwnerConfig,
        path: &PathFacts,
        now: MonotonicMillis,
    ) -> Result<Option<Self>, OwnerError> {
        if config.policy == Policy::Disabled {
            return Ok(None);
        }
        let owner = Owner::attach(
            tunnel,
            Accounting::global(),
            config,
            path,
            now,
            Box::new(OsEntropy),
        )?;
        Ok(Some(Self {
            tunnel,
            owner: Some(owner),
        }))
    }

    /// [`Self::attach`] with a configured secondary target, host size
    /// reports, or both (contract section 13.5). The whole configuration is
    /// validated under every policy; `Ok(None)` is the disabled policy, with
    /// nothing attached and the credential copy wiped.
    ///
    /// ```no_run
    /// use boringtun::noise::Tunn;
    /// use boringtun::pmtu::hints::{HintOrigin, HintReport};
    /// use boringtun::pmtu::{
    ///     AttachExtras, CallDisposition, MonotonicMillis, OwnerConfig, OwnerError, PathFacts,
    ///     PmtuTunnel, SecondaryCredential, SecondaryScope, SecondaryTarget, SecondaryUpdate,
    ///     Tier,
    /// };
    /// fn drive(
    ///     tunn: &mut Tunn,
    ///     config: &OwnerConfig,
    ///     path: &PathFacts,
    ///     secret: &[u8; 32],
    /// ) -> Result<(), OwnerError> {
    ///     let target = SecondaryTarget {
    ///         tier: Tier::R,
    ///         scope: SecondaryScope::TunnelHost,
    ///         source: "10.77.0.2".parse().unwrap(),
    ///         target: "10.77.0.1".parse().unwrap(),
    ///         port: 4797,
    ///     };
    ///     let extras = AttachExtras {
    ///         secondary: Some(target),
    ///         credential: Some(SecondaryCredential::new(1, secret)?),
    ///         target_routed: true,
    ///         host_reports: true,
    ///     };
    ///     let now = MonotonicMillis(0);
    ///     let Some(mut pmtu) = PmtuTunnel::attach_with_secondary(tunn, config, extras, path, now)?
    ///     else {
    ///         return Ok(());
    ///     };
    ///     pmtu.secondary(SecondaryUpdate::Credential(SecondaryCredential::new(2, secret)?), now)?;
    ///     let report = HintReport {
    ///         socket: path.path_generation,
    ///         destination: "192.0.2.1:51820".parse().unwrap(),
    ///         message_too_large: true,
    ///         origin: HintOrigin::Icmp,
    ///         icmp_type: 3,
    ///         icmp_code: 4,
    ///         mtu: Some(1400),
    ///         received_at: now,
    ///         quote: &[],
    ///     };
    ///     let _validated = pmtu.hint(&report, now)? == CallDisposition::Output;
    ///     let status = pmtu.status(now)?;
    ///     let _ = (status.secondary, status.secondary_scope, status.os_hint);
    ///     Ok(())
    /// }
    /// ```
    pub fn attach_with_secondary(
        tunnel: &'t mut Tunn,
        config: &OwnerConfig,
        extras: AttachExtras,
        path: &PathFacts,
        now: MonotonicMillis,
    ) -> Result<Option<Self>, OwnerError> {
        let owner = Owner::attach_extended(
            tunnel,
            Accounting::global(),
            config,
            extras,
            path,
            now,
            Box::new(OsEntropy),
        )?;
        Ok(owner.map(move |owner| Self {
            tunnel,
            owner: Some(owner),
        }))
    }

    /// Change the configured secondary: one same-path change that restarts
    /// E and never raises a cap. The target is used only after E's terminal
    /// failure. A refusal before admission changes nothing, the clock
    /// included. `UnsupportedAdapter` on a context made by [`Self::attach`].
    pub fn secondary(
        &mut self,
        update: SecondaryUpdate,
        now: MonotonicMillis,
    ) -> Result<(), OwnerError> {
        let (o, t) = self.parts();
        o.secondary(t, update, now)
    }

    /// Submit one outer size report from the socket whose path token is
    /// `report.socket`. `Output`: validated; `NoOutput`: the classifier
    /// rejected it. A report can only lower or delay; it confirms nothing.
    pub fn hint(
        &mut self,
        report: &HintReport<'_>,
        now: MonotonicMillis,
    ) -> Result<CallDisposition, OwnerError> {
        let (o, t) = self.parts();
        o.hint(t, report, now)
    }

    fn parts(&mut self) -> (&mut Owner, &mut Tunn) {
        let owner = self.owner.as_mut().expect("attached until detach");
        (owner, self.tunnel)
    }

    pub fn path(&mut self, path: &PathFacts, now: MonotonicMillis) -> Result<(), OwnerError> {
        let (o, t) = self.parts();
        o.path_change(t, path, now)
    }

    pub fn update(
        &mut self,
        update: &ProfileUpdate,
        now: MonotonicMillis,
    ) -> Result<(), OwnerError> {
        let (o, t) = self.parts();
        o.update(t, update, now)
    }

    pub fn write(
        &mut self,
        src: &[u8],
        inner: &InnerFacts,
        limits: &CallLimits,
        now: MonotonicMillis,
        dst: &mut [u8],
    ) -> CallOutcome {
        let (o, t) = self.parts();
        o.write(t, src, inner, limits, now, dst)
    }

    pub fn read(
        &mut self,
        src: &[u8],
        rx: &RxFacts,
        limits: &CallLimits,
        now: MonotonicMillis,
        dst: &mut [u8],
    ) -> CallOutcome {
        let (o, t) = self.parts();
        o.read(t, src, rx, limits, now, dst)
    }

    pub fn poll(
        &mut self,
        limits: &CallLimits,
        now: MonotonicMillis,
        dst: &mut [u8],
    ) -> CallOutcome {
        let (o, t) = self.parts();
        o.poll(t, limits, now, dst)
    }

    pub fn event(&mut self, event: &HostEvent, now: MonotonicMillis) -> Result<(), OwnerError> {
        let (o, t) = self.parts();
        o.host_event(t, event, now)
    }

    pub fn status(&mut self, now: MonotonicMillis) -> Result<OwnerStatus, OwnerError> {
        let (o, t) = self.parts();
        o.status(t, now)
    }

    /// Detach deliberately, restoring legacy operation. It is not an
    /// automatic fallback.
    pub fn detach(mut self) {
        if let Some(mut owner) = self.owner.take() {
            owner.detach(self.tunnel);
        }
    }
}

impl Drop for PmtuTunnel<'_> {
    fn drop(&mut self) {
        if let Some(mut owner) = self.owner.take() {
            owner.detach(self.tunnel);
        }
    }
}
