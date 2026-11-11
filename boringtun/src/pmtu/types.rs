use std::convert::TryFrom;
use std::fmt;

/// Debug stand-in for epoch/receiver nonce bytes, which never reach formatted output.
/// Formatting is read-only and never changes matching or wire metadata.
struct Redacted;
impl fmt::Debug for Redacted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

/// Complete BoringTun UDP payload, including S4, excluding IP/UDP headers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct UdpPayloadBytes(u32);
impl UdpPayloadBytes {
    pub fn new(value: u32) -> Result<Self, ConfigError> {
        if value == 0 || value > 65507 {
            Err(ConfigError::InvalidSize)
        } else {
            Ok(Self(value))
        }
    }
    pub fn get(self) -> u32 {
        self.0
    }
}
impl TryFrom<u32> for UdpPayloadBytes {
    type Error = ConfigError;
    fn try_from(value: u32) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InnerIpBytes(pub u32);
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IpPacketBytes(pub u32);
impl IpPacketBytes {
    pub fn udp_payload(self, actual_ip_headers: u32) -> Result<UdpPayloadBytes, ConfigError> {
        let headers = actual_ip_headers
            .checked_add(8)
            .ok_or(ConfigError::InvalidSize)?;
        UdpPayloadBytes::new(
            self.0
                .checked_sub(headers)
                .ok_or(ConfigError::InvalidSize)?,
        )
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct MonotonicMillis(pub u64);
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ProbeId {
    pub epoch_nonce: [u8; 16],
    pub sequence: u64,
}
impl fmt::Debug for ProbeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProbeId")
            .field("epoch_nonce", &Redacted)
            .field("sequence", &self.sequence)
            .finish()
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SendHandle(pub u64);
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Binding {
    pub peer: u64,
    pub path: u64,
    pub session: u64,
    pub profile: u64,
    pub evidence: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Policy {
    Disabled,
    Preferred,
    Required,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    Ipv4,
    Ipv6,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tier {
    None,
    E,
    R,
    I,
    L,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Qualification {
    pub direct_udp: bool,
    pub no_fragmentation: bool,
    pub cache_bypass: bool,
    pub one_datagram: bool,
    pub exact_receive: bool,
}
impl Qualification {
    pub const DIRECT_UDP: Self = Self {
        direct_udp: true,
        no_fragmentation: true,
        cache_bypass: true,
        one_datagram: true,
        exact_receive: true,
    };
    pub fn is_qualified(self) -> bool {
        self.direct_udp
            && self.no_fragmentation
            && self.cache_bypass
            && self.one_datagram
            && self.exact_receive
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InnerHandling {
    pub feedback: bool,
    pub ipv4_fragments: bool,
    pub ipv6_unsupported: bool,
}
impl InnerHandling {
    pub const SUPPORTED: Self = Self {
        feedback: true,
        ipv4_fragments: true,
        ipv6_unsupported: true,
    };
}
/// Profile 1 bounds. All payload quantities have already been converted to U.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    pub policy: Policy,
    pub tier: Tier,
    pub family: Family,
    pub peer: u64,
    pub profile_id: u32,
    pub actual_ip_headers: u32,
    pub outer_cap: IpPacketBytes,
    pub initial: UdpPayloadBytes,
    pub floor: UdpPayloadBytes,
    pub configured_max: UdpPayloadBytes,
    pub fallback: Option<UdpPayloadBytes>,
    pub bootstrap: UdpPayloadBytes,
    pub receive_max: UdpPayloadBytes,
    pub local_max: UdpPayloadBytes,
    pub serializer_max: UdpPayloadBytes,
    /// The largest mandatory datagram of the profile (handshake, keepalive,
    /// E control, imitation, protocol junk): what the bootstrap and recovery
    /// caps must fit before activation.
    pub mandatory_control: UdpPayloadBytes,
    /// The exact U of a CAP_REQ under the profile, `128 + 32 + S4` (R3
    /// section 4). The capability request targets this size, never the
    /// mandatory maximum, which a larger handshake datagram can exceed.
    pub capability_request: UdpPayloadBytes,
    pub qualification: Qualification,
    pub inner_handling: InnerHandling,
}
impl Default for Config {
    fn default() -> Self {
        Self {
            policy: Policy::Disabled,
            tier: Tier::E,
            family: Family::Ipv4,
            peer: 1,
            profile_id: 1,
            actual_ip_headers: 20,
            outer_cap: IpPacketBytes(1500),
            initial: UdpPayloadBytes(1200),
            floor: UdpPayloadBytes(548),
            configured_max: UdpPayloadBytes(1472),
            fallback: None,
            bootstrap: UdpPayloadBytes(548),
            receive_max: UdpPayloadBytes(65507),
            local_max: UdpPayloadBytes(1472),
            serializer_max: UdpPayloadBytes(65507),
            mandatory_control: UdpPayloadBytes(160),
            capability_request: UdpPayloadBytes(160),
            qualification: Qualification::DIRECT_UDP,
            inner_handling: InnerHandling::SUPPORTED,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigError {
    InvalidSize,
    InvalidProfile,
    InvalidIdentity,
    UnsupportedAdapter,
    InnerHandlingRequired,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventError {
    TimeRegression,
    InvalidBinding,
    InvalidConfig(ConfigError),
    InvalidCompletion,
    Exhausted,
    TimeOverflow,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Disabled,
    Capability,
    Base,
    Search,
    Complete,
    Recovery,
    Error,
    LocalFallback,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    None,
    EndpointForward,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CapabilityOutcome {
    None,
    Pending,
    Confirmed,
    UnsupportedVersion,
    Unconfirmed,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    None,
    Config,
    PathChanged,
    SessionChanged,
    EvidenceExpired,
    ConfirmationDeferred,
    CapabilityUnconfirmed,
    UnsupportedVersion,
    TransportNotQualified,
    BootstrapProfileTooLarge,
    LocalBound,
    /// Includes the third completed accepted floor timeout before activation expiry, which is
    /// unavailable in both preferred and required mode: floor failure is not a usable L size.
    NoReturnEvidence,
    SendOutcomeUnknown,
    Idle,
    ProfileChanged,
    Disabled,
    ContradictorySizes,
    /// The fixed activation budget ended before a terminal network outcome. Preferred mode may
    /// then use a valid finite configured/local L; required mode is unavailable. When this
    /// deadline coincides with a pending third floor timeout, expiry is processed first and no
    /// extra network failure is charged.
    ActivationExpired,
    ReadinessHandoffExpired,
}
/// Bitmask of the bounds which tie for the effective cap.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Provenance(pub u16);
impl Provenance {
    pub const CONFIGURED: u16 = 1;
    pub const LOCAL_INTERFACE: u16 = 2;
    pub const PEER_RECEIVE: u16 = 4;
    pub const SERIALIZER: u16 = 8;
    pub const MATCHED_PROBE: u16 = 16;
    pub const FAILED_CANDIDATE: u16 = 32;
    pub const RETAINED_RECOVERY: u16 = 64;
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Status {
    pub state: State,
    pub tier: Tier,
    pub scope: Scope,
    pub binding: Binding,
    pub configured: UdpPayloadBytes,
    pub hinted: Option<UdpPayloadBytes>,
    pub operational: Option<UdpPayloadBytes>,
    pub confirmed: Option<UdpPayloadBytes>,
    pub observed: Option<UdpPayloadBytes>,
    pub historical: Option<UdpPayloadBytes>,
    pub hard_max: UdpPayloadBytes,
    pub lower: Option<UdpPayloadBytes>,
    pub upper: Option<UdpPayloadBytes>,
    pub operational_provenance: Provenance,
    pub upper_provenance: Provenance,
    pub hard_max_provenance: Provenance,
    pub capability: CapabilityOutcome,
    pub reason: Reason,
    pub provisional: bool,
    pub evidence_age_ms: Option<u64>,
    pub confirmation_due: Option<MonotonicMillis>,
    pub evidence_expiry: Option<MonotonicMillis>,
    pub activation_deadline: Option<MonotonicMillis>,
    pub readiness_deadline: Option<MonotonicMillis>,
    pub idle_deadline: Option<MonotonicMillis>,
    pub upward_suspended_until: Option<MonotonicMillis>,
    pub raise_deadline: Option<MonotonicMillis>,
    pub next_deadline: Option<MonotonicMillis>,
    pub retry_deadline: Option<MonotonicMillis>,
    pub pending_count: u8,
    pub accepted_attempts: u8,
    pub candidate_failures: u8,
    pub network_timeouts: u64,
    pub srtt_ms: Option<u64>,
    pub effective_inner: Option<InnerIpBytes>,
    pub inner_ipv6_available: Option<bool>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestKind {
    Capability,
    Probe,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ProbeRequest {
    pub kind: RequestKind,
    pub id: ProbeId,
    pub binding: Binding,
    pub handle: SendHandle,
    pub target: UdpPayloadBytes,
    pub receiver_nonce: [u8; 16],
    pub local_deadline: MonotonicMillis,
}
impl fmt::Debug for ProbeRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProbeRequest")
            .field("kind", &self.kind)
            .field("id", &self.id)
            .field("binding", &self.binding)
            .field("handle", &self.handle)
            .field("target", &self.target)
            .field("receiver_nonce", &Redacted)
            .field("local_deadline", &self.local_deadline)
            .finish()
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// Metadata attached by the library to an authenticated receipt. Public metadata alone
/// cannot be turned into either verified evidence type by an external caller.
pub struct Receipt {
    pub id: ProbeId,
    pub binding: Binding,
    pub handle: SendHandle,
    pub arrived_at: MonotonicMillis,
}
/// Authenticated, replay-checked E receipt; only the later noise integration may construct it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct VerifiedAck {
    pub(super) receipt: Receipt,
    pub(super) observed: UdpPayloadBytes,
    pub(super) receiver_nonce: [u8; 16],
}
impl VerifiedAck {
    #[allow(dead_code)]
    pub(crate) fn new(
        receipt: Receipt,
        observed: UdpPayloadBytes,
        receiver_nonce: [u8; 16],
    ) -> Self {
        Self {
            receipt,
            observed,
            receiver_nonce,
        }
    }
}
impl fmt::Debug for VerifiedAck {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedAck")
            .field("receipt", &self.receipt)
            .field("observed", &self.observed)
            .field("receiver_nonce", &Redacted)
            .finish()
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct CapabilityConfirmed {
    pub(super) receipt: Receipt,
    pub(super) receiver_nonce: [u8; 16],
    pub(super) selected_version: u16,
    pub(super) receive_max: UdpPayloadBytes,
}
impl CapabilityConfirmed {
    #[allow(dead_code)]
    pub(crate) fn new(
        receipt: Receipt,
        receiver_nonce: [u8; 16],
        selected_version: u16,
        receive_max: UdpPayloadBytes,
    ) -> Self {
        Self {
            receipt,
            receiver_nonce,
            selected_version,
            receive_max,
        }
    }
}
impl fmt::Debug for CapabilityConfirmed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CapabilityConfirmed")
            .field("receipt", &self.receipt)
            .field("receiver_nonce", &Redacted)
            .field("selected_version", &self.selected_version)
            .field("receive_max", &self.receive_max)
            .finish()
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalFailure {
    /// Same buffer and handle stay pending until Writable or local expiry; never a loss.
    WouldBlock,
    /// Terminal for this attempt and identity: clears early evidence, rejects late completion
    /// and is local pressure, not a network timeout, candidate failure or path-size conclusion.
    /// A persistently refusing adapter therefore sees at most one fresh request per pacing
    /// interval until the finite activation demand or evidence lease ends the episode.
    Refused,
    OutcomeUnknown,
}
/// Closed host/evidence input vocabulary. Host metadata is never delivery evidence.
///
/// A negotiation restart requires a fresh nonzero cryptographically random epoch nonce
/// from the owning adapter. The controller rejects the current nonce and never resets its
/// sequence/handle counters; the adapter is responsible for randomness across restarts.
/// The first usable session uses the nonce passed to `Controller::new`. Repeated Activate
/// during an existing demand does not consume its supplied nonce or refresh the deadline.
/// An Activate admitted during outage backoff is queued: its fixed `9*T_start` budget starts
/// once, at the later of a usable session and the stored retry deadline, so the backoff wait is
/// not charged while later local deferral still is.
/// Session serials and path/profile generations must increase, not be recycled ring indices.
/// `RealTraffic { accepted: false }` means a valid application write blocked by readiness,
/// not arbitrary control input. Only accepted real writes update application activity.
/// `Debug` redacts every epoch and receiver nonce.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Event {
    PathChanged {
        path: u64,
        config: Config,
        epoch_nonce: [u8; 16],
    },
    ProfileChanged {
        profile: u64,
        config: Config,
        epoch_nonce: [u8; 16],
    },
    SessionChanged {
        session: Option<u64>,
        epoch_nonce: [u8; 16],
    },
    Capability(CapabilityConfirmed),
    Serialized {
        binding: Binding,
        handle: SendHandle,
        actual: UdpPayloadBytes,
    },
    Sent {
        binding: Binding,
        handle: SendHandle,
        bytes: u32,
        accepted_at: MonotonicMillis,
    },
    LocalFailure {
        binding: Binding,
        handle: SendHandle,
        failure: LocalFailure,
    },
    Writable {
        binding: Binding,
        handle: SendHandle,
    },
    Activate {
        epoch_nonce: [u8; 16],
    },
    Ack(VerifiedAck),
    LocalBound {
        binding: Binding,
        maximum: UdpPayloadBytes,
    },
    RealTraffic {
        accepted: bool,
    },
    Tick,
    Disable,
}
impl fmt::Debug for Event {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PathChanged { path, config, .. } => f
                .debug_struct("PathChanged")
                .field("path", path)
                .field("config", config)
                .field("epoch_nonce", &Redacted)
                .finish(),
            Self::ProfileChanged {
                profile, config, ..
            } => f
                .debug_struct("ProfileChanged")
                .field("profile", profile)
                .field("config", config)
                .field("epoch_nonce", &Redacted)
                .finish(),
            Self::SessionChanged { session, .. } => f
                .debug_struct("SessionChanged")
                .field("session", session)
                .field("epoch_nonce", &Redacted)
                .finish(),
            Self::Capability(c) => f.debug_tuple("Capability").field(c).finish(),
            Self::Serialized {
                binding,
                handle,
                actual,
            } => f
                .debug_struct("Serialized")
                .field("binding", binding)
                .field("handle", handle)
                .field("actual", actual)
                .finish(),
            Self::Sent {
                binding,
                handle,
                bytes,
                accepted_at,
            } => f
                .debug_struct("Sent")
                .field("binding", binding)
                .field("handle", handle)
                .field("bytes", bytes)
                .field("accepted_at", accepted_at)
                .finish(),
            Self::LocalFailure {
                binding,
                handle,
                failure,
            } => f
                .debug_struct("LocalFailure")
                .field("binding", binding)
                .field("handle", handle)
                .field("failure", failure)
                .finish(),
            Self::Writable { binding, handle } => f
                .debug_struct("Writable")
                .field("binding", binding)
                .field("handle", handle)
                .finish(),
            Self::Activate { .. } => f
                .debug_struct("Activate")
                .field("epoch_nonce", &Redacted)
                .finish(),
            Self::Ack(ack) => f.debug_tuple("Ack").field(ack).finish(),
            Self::LocalBound { binding, maximum } => f
                .debug_struct("LocalBound")
                .field("binding", binding)
                .field("maximum", maximum)
                .finish(),
            Self::RealTraffic { accepted } => f
                .debug_struct("RealTraffic")
                .field("accepted", accepted)
                .finish(),
            Self::Tick => f.write_str("Tick"),
            Self::Disable => f.write_str("Disable"),
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cancellation {
    pub handle: SendHandle,
    pub reason: Reason,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BudgetChange {
    pub operational: Option<UdpPayloadBytes>,
}
/// Fixed capacity: at most one action of each class. Cancellation is never evicted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
/// `error` is a call diagnostic, not an output action; `len()` counts the four action slots.
pub struct Actions {
    pub probe: Option<ProbeRequest>,
    pub budget: Option<BudgetChange>,
    pub status: Option<Status>,
    pub cancellation: Option<Cancellation>,
    pub error: Option<EventError>,
}
impl Actions {
    pub fn len(&self) -> usize {
        usize::from(self.probe.is_some())
            + usize::from(self.budget.is_some())
            + usize::from(self.status.is_some())
            + usize::from(self.cancellation.is_some())
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}
