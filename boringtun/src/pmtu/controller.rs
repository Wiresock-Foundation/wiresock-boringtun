use super::*;
use rand_chacha::ChaCha20Rng;
use rand_core::{RngCore, SeedableRng};

#[derive(Clone, Copy, Debug)]
enum Evidence {
    Ack(VerifiedAck),
    Capability(CapabilityConfirmed),
}
impl Evidence {
    fn receipt(self) -> Receipt {
        match self {
            Self::Ack(a) => a.receipt,
            Self::Capability(c) => c.receipt,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Purpose {
    Capability,
    Base,
    Candidate,
    Confirmation,
    Reconfirm,
}
#[derive(Clone, Copy, Debug)]
struct Pending {
    request: ProbeRequest,
    requested_at: u64,
    timeout: u64,
    purpose: Purpose,
    serialized: bool,
    accepted_at: Option<u64>,
    network_deadline: Option<u64>,
    blocked: bool,
    early: Option<Evidence>,
}
#[derive(Clone, Copy, Debug)]
struct Candidate {
    size: UdpPayloadBytes,
    failures: u8,
}
/// Larger delivery evidence against which a smaller completed failure cycle is a size
/// contradiction. It keeps the evidence lease expiry of the ACK that observed it: a smaller
/// ACK never renews it, a same-path rekey leaves it unchanged, and path/profile changes or
/// disable discard it. An equal or larger fresh ACK, or any fresh ACK once it has expired,
/// replaces it. A cycle contradicts it only if its third accepted loss completes strictly
/// before that expiry, and counting consumes it: one observation supports at most one count,
/// so a second count needs larger evidence delivered after the first. Accepted failure history
/// is kept independently of this support, and retained historical sizes still limit recovery.
#[derive(Clone, Copy, Debug)]
struct Comparator {
    size: UdpPayloadBytes,
    expiry: u64,
}
#[derive(Clone, Copy, Debug)]
struct Lease {
    success: u64,
    due: u64,
    expiry: u64,
}
#[derive(Clone, Copy, Debug)]
struct Demand {
    deadline: Option<u64>,
    timeout: u64,
}
/// One peer direction. Adapters provide truthful metadata and fresh restart entropy.
/// No clocks, I/O, payload ownership or unbounded event history live here.
pub struct Controller {
    config: Config,
    epoch_nonce: [u8; 16],
    binding: Binding,
    last_session: u64,
    rng: ChaCha20Rng,
    now: Option<u64>,
    sequence: u64,
    handle: u64,
    pending: Option<Pending>,
    last_initiation: Option<u64>,
    state: State,
    tier: Tier,
    capability: CapabilityOutcome,
    reason: Reason,
    operational: Option<UdpPayloadBytes>,
    recovery_cap: UdpPayloadBytes,
    confirmed: Option<UdpPayloadBytes>,
    historical: Option<UdpPayloadBytes>,
    retained_bound: Option<UdpPayloadBytes>,
    hard_max: UdpPayloadBytes,
    peer_max: Option<UdpPayloadBytes>,
    hinted: Option<UdpPayloadBytes>,
    receiver_nonce: [u8; 16],
    // Capability/maintenance retry count is independent of size-specific base history.
    failures: u8,
    base_failure: Option<Candidate>,
    failed_base: Option<UdpPayloadBytes>,
    network_timeouts: u64,
    srtt: Option<u64>,
    lease: Option<Lease>,
    candidate: Option<Candidate>,
    upper: Option<UdpPayloadBytes>,
    raise: Option<u64>,
    active: bool,
    demand: Option<Demand>,
    readiness: Option<u64>,
    idle: Option<u64>,
    failed_cycle: bool,
    retry: Option<u64>,
    outage: u8,
    comparator: Option<Comparator>,
    contradictions: u8,
    suspended: Option<u64>,
}
impl Config {
    fn validate(self) -> Result<UdpPayloadBytes, ConfigError> {
        if self.peer == 0 {
            return Err(ConfigError::InvalidIdentity);
        }
        if matches!(self.tier, Tier::R | Tier::I) {
            return Err(ConfigError::UnsupportedAdapter);
        }
        if self.profile_id != 1 || self.outer_cap.0 > 1500 || self.tier == Tier::None {
            return Err(ConfigError::InvalidProfile);
        }
        let (base, floor) = match self.family {
            Family::Ipv4
                if (20..=60).contains(&self.actual_ip_headers)
                    && self.actual_ip_headers % 4 == 0 =>
            {
                (1200, 548)
            }
            Family::Ipv6 if self.actual_ip_headers >= 40 => {
                let base = IpPacketBytes(1280)
                    .udp_payload(self.actual_ip_headers)?
                    .get();
                (base, base)
            }
            _ => return Err(ConfigError::InvalidProfile),
        };
        if self.initial.get() != base || self.floor.get() != floor {
            return Err(ConfigError::InvalidProfile);
        }
        // A CAP_REQ is one of the mandatory datagrams: it can never be larger
        // than their maximum, which the activation fit checks bound.
        if self.capability_request > self.mandatory_control {
            return Err(ConfigError::InvalidSize);
        }
        if self.policy != Policy::Disabled
            && !(self.inner_handling.feedback
                && self.inner_handling.ipv4_fragments
                && self.inner_handling.ipv6_unsupported)
        {
            return Err(ConfigError::InnerHandlingRequired);
        }
        Ok(self
            .configured_max
            .min(self.local_max)
            .min(self.serializer_max)
            .min(self.outer_cap.udp_payload(self.actual_ip_headers)?))
    }
}
impl Controller {
    pub fn new(config: Config, epoch_nonce: [u8; 16]) -> Result<Self, ConfigError> {
        if epoch_nonce == [0; 16] {
            return Err(ConfigError::InvalidIdentity);
        }
        let hard_max = config.validate()?;
        let provisional = config.initial.min(hard_max);
        let mut seed = [0u8; 32];
        seed[..16].copy_from_slice(&epoch_nonce);
        seed[16..].copy_from_slice(b"PMTU jitter v001");
        let mut c = Self {
            config,
            epoch_nonce,
            binding: Binding {
                peer: config.peer,
                path: 1,
                session: 0,
                profile: 1,
                evidence: 1,
            },
            last_session: 0,
            rng: ChaCha20Rng::from_seed(seed),
            now: None,
            sequence: 0,
            handle: 0,
            pending: None,
            last_initiation: None,
            state: State::Capability,
            tier: Tier::E,
            capability: CapabilityOutcome::Pending,
            reason: Reason::Config,
            operational: Some(provisional),
            recovery_cap: provisional,
            confirmed: None,
            historical: None,
            retained_bound: None,
            hard_max,
            peer_max: None,
            hinted: None,
            receiver_nonce: [0; 16],
            failures: 0,
            base_failure: None,
            failed_base: None,
            network_timeouts: 0,
            srtt: None,
            lease: None,
            candidate: None,
            upper: None,
            raise: None,
            active: true,
            demand: Some(Demand {
                deadline: None,
                timeout: 16000,
            }),
            readiness: None,
            idle: None,
            failed_cycle: false,
            retry: None,
            outage: 0,
            comparator: None,
            contradictions: 0,
            suspended: None,
        };
        c.apply_policy();
        Ok(c)
    }
    fn apply_policy(&mut self) {
        if self.config.policy == Policy::Disabled {
            self.state = State::Disabled;
            self.tier = Tier::None;
            self.operational = None;
            self.active = false;
            self.demand = None;
            self.readiness = None;
            self.idle = None;
        } else if self.unsupportable() {
            self.state = State::Error;
            self.operational = None;
            self.reason = Reason::BootstrapProfileTooLarge;
        } else if !self.config.qualification.is_qualified() {
            self.select_fallback(Reason::TransportNotQualified);
        } else if self.config.tier == Tier::L {
            self.select_fallback(Reason::Config);
        }
    }
    fn unsupportable(&self) -> bool {
        self.recovery_cap < self.config.floor
            || self.config.mandatory_control > self.recovery_cap
            || self.config.mandatory_control > self.config.bootstrap
            || self.config.bootstrap > self.hard_max
    }
    /// All timestamps are supplied by the caller. Invalid updates and time regression consume nothing.
    pub fn on_event(&mut self, now: MonotonicMillis, event: Event) -> Actions {
        let mut a = Actions::default();
        if self.now.is_some_and(|last| now.0 < last) {
            a.error = Some(EventError::TimeRegression);
            return a;
        }
        if let Err(error) = self.validate_event(event) {
            a.error = Some(error);
            return a;
        }
        let before = self.status();
        self.now = Some(now.0);
        // A known invalidation wins over a timeout or evidence delivered at this timestamp.
        let invalidation = match event {
            Event::Disable => {
                self.cancel(Reason::Disabled, &mut a);
                self.config.policy = Policy::Disabled;
                self.confirmed = None;
                self.lease = None;
                self.comparator = None;
                self.demand = None;
                self.readiness = None;
                self.idle = None;
                self.active = false;
                self.reason = Reason::Disabled;
                self.apply_policy();
                true
            }
            Event::PathChanged {
                path,
                config,
                epoch_nonce,
            } => {
                self.change(config, epoch_nonce, Some(path), None, &mut a);
                true
            }
            Event::ProfileChanged {
                profile,
                config,
                epoch_nonce,
            } => {
                self.change(config, epoch_nonce, None, Some(profile), &mut a);
                true
            }
            Event::SessionChanged {
                session,
                epoch_nonce,
            } => {
                self.session_changed(session, epoch_nonce, &mut a);
                true
            }
            Event::LocalBound { binding, maximum } if binding == self.binding => {
                self.local_bound(maximum, &mut a);
                true
            }
            _ => false,
        };
        self.expire(now.0, &mut a);
        if !invalidation && self.config.policy != Policy::Disabled {
            match event {
                Event::Serialized {
                    binding,
                    handle,
                    actual,
                } => {
                    if let Some(p) = self.pending.as_mut() {
                        if p.request.binding == binding
                            && p.request.handle == handle
                            && !p.serialized
                            && p.request.target == actual
                        {
                            p.serialized = true;
                        }
                    }
                }
                Event::Sent {
                    binding,
                    handle,
                    bytes,
                    accepted_at,
                } => self.sent(binding, handle, bytes, accepted_at.0, now.0, &mut a),
                Event::LocalFailure {
                    binding,
                    handle,
                    failure,
                } => {
                    if self.pending.is_some_and(|p| {
                        p.request.binding == binding
                            && p.request.handle == handle
                            && p.accepted_at.is_none()
                    }) {
                        match failure {
                            LocalFailure::WouldBlock => {
                                if let Some(p) = self.pending.as_mut() {
                                    p.blocked = true;
                                }
                            }
                            LocalFailure::Refused => {
                                self.cancel(Reason::ConfirmationDeferred, &mut a);
                                self.reason = Reason::ConfirmationDeferred;
                            }
                            LocalFailure::OutcomeUnknown => {
                                self.cancel(Reason::SendOutcomeUnknown, &mut a);
                                self.reason = Reason::SendOutcomeUnknown;
                            }
                        }
                    }
                }
                Event::Writable { binding, handle } => {
                    if let Some(p) = self.pending.as_mut() {
                        if p.request.binding == binding && p.request.handle == handle {
                            p.blocked = false;
                        }
                    }
                }
                Event::Capability(c) => self.evidence(Evidence::Capability(c), now.0, &mut a),
                Event::Ack(ack) => self.evidence(Evidence::Ack(ack), now.0, &mut a),
                Event::RealTraffic { accepted } => {
                    if accepted {
                        self.readiness = None;
                        self.active = true;
                        if let Some(deadline) = now.0.checked_add(30000) {
                            self.idle = Some(deadline);
                        } else {
                            self.fail(EventError::TimeOverflow, &mut a);
                        }
                    }
                    if !self.failed_cycle
                        && self.demand.is_none()
                        && self.readiness.is_none()
                        && self.confirmed.is_none()
                        && !matches!(self.state, State::Error | State::LocalFallback)
                    {
                        self.demand = Some(Demand {
                            deadline: None,
                            timeout: 16000,
                        });
                        self.active = true;
                    }
                }
                Event::Activate { epoch_nonce } if self.demand.is_none() => {
                    self.restart(epoch_nonce, &mut a);
                }
                _ => {}
            }
        }
        self.start_demand(now.0, &mut a);
        self.schedule(now.0, &mut a);
        let after = self.status();
        if before.operational != after.operational {
            a.budget = Some(BudgetChange {
                operational: after.operational,
            });
        }
        if before != after {
            a.status = Some(after);
        }
        a
    }
    /// A validated local bound is a configuration observation, never delivery evidence or a
    /// failed attempt. It tightens caps and cancels unfit work immediately, but does not
    /// confirm, raise a cap, charge a loss, move the outage retry or rewrite a terminal cause;
    /// only a bound that makes the profile itself unusable becomes a new fatal outcome.
    fn local_bound(&mut self, maximum: UdpPayloadBytes, a: &mut Actions) {
        let old_max = self.hard_max;
        self.hinted = Some(maximum);
        self.config.local_max = self.config.local_max.min(maximum);
        self.recompute_max();
        if self
            .pending
            .is_some_and(|p| p.request.target > self.hard_max)
        {
            self.cancel(Reason::LocalBound, a);
        }
        match self.state {
            State::Disabled => return,
            State::Error | State::LocalFallback => {
                self.operational = self.operational.map(|v| v.min(self.hard_max));
            }
            _ if self.hard_max < old_max => {
                let handoff = self.readiness.is_some();
                let failures = self.failures;
                self.recover(Reason::LocalBound, a);
                if handoff && self.idle.is_none() {
                    self.active = false;
                }
                if self.capability != CapabilityOutcome::Confirmed {
                    // The next work is still CAP_REQ with its accepted-attempt history.
                    self.state = State::Capability;
                    self.failures = failures;
                }
            }
            _ => {}
        }
        if self.unsupportable() {
            self.state = State::Error;
            self.tier = Tier::None;
            self.operational = None;
            self.reason = Reason::BootstrapProfileTooLarge;
        }
    }
    fn validate_event(&self, event: Event) -> Result<(), EventError> {
        let restart = match event {
            Event::PathChanged {
                path,
                config,
                epoch_nonce,
            } => {
                config.validate().map_err(EventError::InvalidConfig)?;
                if path <= self.binding.path || config.peer != self.config.peer {
                    return Err(EventError::InvalidBinding);
                }
                Some(epoch_nonce)
            }
            Event::ProfileChanged {
                profile,
                config,
                epoch_nonce,
            } => {
                config.validate().map_err(EventError::InvalidConfig)?;
                if profile <= self.binding.profile
                    || config.family != self.config.family
                    || config.actual_ip_headers != self.config.actual_ip_headers
                    || config.peer != self.config.peer
                {
                    return Err(EventError::InvalidBinding);
                }
                Some(epoch_nonce)
            }
            Event::SessionChanged {
                session,
                epoch_nonce,
            } => {
                if session.is_some_and(|n| n == 0 || n <= self.last_session) {
                    return Err(EventError::InvalidBinding);
                }
                if self.last_session != 0 {
                    Some(epoch_nonce)
                } else {
                    None
                }
            }
            Event::Activate { epoch_nonce } if self.demand.is_none() => Some(epoch_nonce),
            _ => None,
        };
        if restart.is_some_and(|n| n == [0; 16] || n == self.epoch_nonce) {
            return Err(EventError::InvalidBinding);
        }
        Ok(())
    }
    fn recompute_max(&mut self) {
        self.hard_max = self.config.validate().expect("validated configuration");
        if let Some(peer) = self.peer_max {
            self.hard_max = self.hard_max.min(peer);
        }
        self.recovery_cap = self.recovery_cap.min(self.hard_max);
    }
    fn change(
        &mut self,
        config: Config,
        nonce: [u8; 16],
        path: Option<u64>,
        profile: Option<u64>,
        a: &mut Actions,
    ) {
        let reason = if path.is_some() {
            Reason::PathChanged
        } else {
            Reason::ProfileChanged
        };
        self.cancel(reason, a);
        self.retained_bound = self.operational;
        self.confirmed = None;
        if !self.bump_epoch(nonce, a) {
            return;
        }
        self.config = config;
        self.peer_max = None;
        self.hinted = None;
        self.hard_max = config.validate().unwrap();
        if let Some(path) = path {
            self.binding.path = path;
            self.recovery_cap = config.initial.min(self.hard_max);
            self.historical = None;
            self.retained_bound = None;
            self.lease = None;
            self.candidate = None;
            self.base_failure = None;
            self.failed_base = None;
            self.upper = None;
            self.raise = None;
            self.srtt = None;
            self.suspended = None;
        } else {
            self.recovery_cap = self.recovery_cap.min(config.initial).min(self.hard_max);
            if let Some(size) = self.historical {
                self.recovery_cap = self.recovery_cap.min(size);
            }
        }
        // Old path/profile evidence and an untriggered count cannot combine with later
        // failures; a same-path profile change keeps an already activated cooldown.
        self.comparator = None;
        self.contradictions = 0;
        if let Some(profile) = profile {
            self.binding.profile = profile;
        }
        self.demand = Some(self.demand.unwrap_or(Demand {
            deadline: None,
            timeout: 16000,
        }));
        self.readiness = None;
        if self.failed_cycle && self.base_failure.is_some_and(|c| c.failures == 3) {
            self.base_failure = None;
        }
        self.failed_cycle = false;
        self.operational = Some(self.recovery_cap);
        self.capability = CapabilityOutcome::Pending;
        self.receiver_nonce = [0; 16];
        self.state = State::Capability;
        self.tier = Tier::E;
        self.failures = 0;
        self.reason = reason;
        self.active = true;
        self.apply_policy();
    }
    fn session_changed(&mut self, session: Option<u64>, nonce: [u8; 16], a: &mut Actions) {
        self.cancel(Reason::SessionChanged, a);
        // An unused handoff ended its original demand. Rekey starts one fresh bounded
        // demand; subsequent rekeys during that demand retain its absolute deadline.
        if self.failed_cycle || self.readiness.is_some() {
            if self.failed_cycle && self.base_failure.is_some_and(|c| c.failures == 3) {
                self.base_failure = None;
            }
            self.demand = Some(self.demand.unwrap_or(Demand {
                deadline: None,
                timeout: 16000,
            }));
            self.failed_cycle = false;
            self.active = true;
            self.state = State::Capability;
            self.operational = Some(self.recovery_cap);
        }
        self.readiness = None;
        if self.last_session != 0 {
            self.recover(Reason::SessionChanged, a);
            if !self.bump_epoch(nonce, a) {
                return;
            }
        }
        self.binding.session = session.unwrap_or(0);
        self.last_session = self.last_session.max(self.binding.session);
        self.confirmed = None;
        self.capability = CapabilityOutcome::Pending;
        self.receiver_nonce = [0; 16];
        self.failures = 0;
        if self.state != State::Error
            && self.state != State::Disabled
            && self.state != State::LocalFallback
        {
            self.state = State::Capability;
            self.tier = Tier::E;
        }
        self.apply_policy();
    }
    fn bump_epoch(&mut self, nonce: [u8; 16], a: &mut Actions) -> bool {
        if let Some(g) = self.binding.evidence.checked_add(1) {
            self.binding.evidence = g;
            self.epoch_nonce = nonce;
            true
        } else {
            self.fail(EventError::Exhausted, a);
            false
        }
    }
    fn timeout(&self) -> Option<u64> {
        self.srtt
            .map_or(Some(16000), |r| r.checked_mul(3).map(|v| v.max(16000)))
    }
    fn pace(&self) -> u64 {
        self.srtt.unwrap_or(0).max(1000)
    }
    fn cancel(&mut self, reason: Reason, a: &mut Actions) {
        if let Some(p) = self.pending.take() {
            a.cancellation = Some(Cancellation {
                handle: p.request.handle,
                reason,
            });
        }
    }
    fn fail(&mut self, error: EventError, a: &mut Actions) {
        self.cancel(Reason::NoReturnEvidence, a);
        self.operational = None;
        self.confirmed = None;
        self.lease = None;
        self.demand = None;
        self.readiness = None;
        self.idle = None;
        self.state = State::Error;
        self.active = false;
        self.failed_cycle = true;
        a.error = Some(error);
    }
    /// Selects the finite L or unavailable outcome for `reason` without failure accounting.
    /// Policy-only selection (configured L, unqualified transport) is not a failed discovery
    /// cycle: it neither starts nor advances nor postpones the outage retry.
    fn select_fallback(&mut self, reason: Reason) {
        self.reason = reason;
        self.confirmed = None;
        self.lease = None;
        let bound = self.config.fallback.or(self.hinted);
        let available = bound.map(|bound| self.recovery_cap.min(bound).min(self.hard_max));
        if self.config.policy == Policy::Preferred
            && available.is_some_and(|bound| {
                bound >= self.config.floor && bound >= self.config.mandatory_control
            })
        {
            self.recovery_cap = available.unwrap();
            self.operational = Some(self.recovery_cap);
            self.state = State::LocalFallback;
            self.tier = Tier::L;
        } else {
            self.operational = None;
            self.state = State::Error;
            self.tier = Tier::None;
        }
        self.active = false;
        self.demand = None;
        self.readiness = None;
        self.failed_cycle = true;
    }
    /// A terminal unsuccessful discovery cycle: its outcome, then exactly one outage step.
    fn fallback(&mut self, reason: Reason) {
        self.select_fallback(reason);
        if let Some(now) = self.now {
            let delays = [16000, 32000, 64000, 128000, 256000, 600000];
            self.retry = now.checked_add(delays[usize::from(self.outage)]);
            if self.retry.is_none() {
                self.operational = None;
                self.state = State::Error;
                self.tier = Tier::None;
            }
            self.outage = (self.outage + 1).min(5);
        }
    }
    fn restart(&mut self, nonce: [u8; 16], a: &mut Actions) {
        if self.failed_cycle && self.base_failure.is_some_and(|c| c.failures == 3) {
            // An explicitly authorized retry starts a new failed-floor attempt cycle.
            self.base_failure = None;
        }
        self.recover(Reason::Config, a);
        if !self.bump_epoch(nonce, a) {
            return;
        }
        self.capability = CapabilityOutcome::Pending;
        self.receiver_nonce = [0; 16];
        self.state = State::Capability;
        self.tier = Tier::E;
        self.failed_cycle = false;
        self.active = true;
        self.demand = Some(Demand {
            deadline: None,
            timeout: 16000,
        });
        self.apply_policy();
    }
    fn start_demand(&mut self, now: u64, a: &mut Actions) {
        if self.binding.session == 0
            || matches!(
                self.state,
                State::Error | State::Disabled | State::LocalFallback
            )
        {
            return;
        }
        if self.demand.is_some_and(|d| d.deadline.is_none()) {
            let Some(timeout) = self.timeout() else {
                self.fail(EventError::TimeOverflow, a);
                return;
            };
            // Captured once, at the first instant a usable session and the outage backoff both
            // permit a send. Waiting out the backoff is not local scheduling delay; any later
            // deferral, including a late poll, still consumes this fixed budget.
            let anchor = self.retry.map_or(now, |retry| retry.max(now));
            let Some(deadline) = timeout.checked_mul(9).and_then(|v| anchor.checked_add(v)) else {
                self.fail(EventError::TimeOverflow, a);
                return;
            };
            self.demand = Some(Demand {
                deadline: Some(deadline),
                timeout,
            });
        }
    }
    fn recover(&mut self, reason: Reason, a: &mut Actions) {
        self.cancel(reason, a);
        if let Some(old) = self.operational {
            self.retained_bound = Some(
                self.retained_bound
                    .map_or(old, |retained| retained.min(old)),
            );
            self.recovery_cap = self.recovery_cap.min(old);
        }
        self.recovery_cap = self
            .recovery_cap
            .min(self.config.initial)
            .min(self.hard_max);
        if let Some(old) = self.historical {
            self.recovery_cap = self.recovery_cap.min(old);
        }
        self.confirmed = None;
        self.readiness = None;
        self.operational = Some(self.recovery_cap);
        self.state = State::Recovery;
        self.reason = reason;
        self.failures = 0;
    }
    fn expire(&mut self, now: u64, a: &mut Actions) {
        if self.state == State::Disabled || self.state == State::Error {
            return;
        }
        let lease_expired = self.lease.is_some_and(|lease| now >= lease.expiry);
        if lease_expired {
            let handoff = self.readiness.is_some();
            let pressure = self.pending.map_or(true, |p| p.accepted_at.is_none());
            self.recover(
                if pressure {
                    Reason::ConfirmationDeferred
                } else {
                    Reason::EvidenceExpired
                },
                a,
            );
            self.lease = None;
            if handoff
                && self.demand.is_none()
                && self.idle.map_or(true, |deadline| now >= deadline)
            {
                self.active = false;
                self.idle = None;
            }
        }
        if self
            .demand
            .and_then(|d| d.deadline)
            .is_some_and(|d| now >= d)
        {
            self.cancel(Reason::ActivationExpired, a);
            self.fallback(Reason::ActivationExpired);
            return;
        }
        if self.readiness.is_some_and(|d| now >= d) {
            self.readiness = None;
            // The handoff is only a grace period (R3 section 6): when it ends,
            // the ordinary idle rule applies. Accepted real activity whose idle
            // deadline is still ahead keeps the peer active with its evidence;
            // without it, or at or past that deadline, the peer recovers.
            if self.active && self.idle.is_some_and(|d| now < d) {
                self.reason = Reason::ReadinessHandoffExpired;
            } else {
                self.recover(Reason::ReadinessHandoffExpired, a);
                self.active = false;
                self.lease = None;
                return;
            }
        }
        if self.demand.is_none() && self.readiness.is_none() && self.idle.is_some_and(|d| now >= d)
        {
            // Idle only expires application activity of a finite local fallback; its state,
            // cause, cap and accounting are not an E recovery.
            if !lease_expired && self.state != State::LocalFallback {
                self.recover(Reason::Idle, a);
            }
            self.active = false;
            self.idle = None;
            self.lease = None;
            return;
        }
        if let Some(p) = self.pending {
            if self.lease.is_some_and(|l| now >= l.due)
                && p.purpose == Purpose::Candidate
                && (p.accepted_at.is_none()
                    || p.network_deadline
                        .is_some_and(|d| d > self.lease.unwrap().expiry))
            {
                self.cancel(Reason::ConfirmationDeferred, a);
            }
        }
        if let Some(p) = self.pending {
            if now >= p.network_deadline.unwrap_or(p.request.local_deadline.0) {
                self.cancel(
                    if p.accepted_at.is_some() {
                        Reason::NoReturnEvidence
                    } else {
                        Reason::ConfirmationDeferred
                    },
                    a,
                );
                if let (Some(_), Some(completed)) = (p.accepted_at, p.network_deadline) {
                    self.network_loss(p.purpose, p.request.target, completed, a);
                } else {
                    self.reason = Reason::ConfirmationDeferred;
                }
            }
        }
        if self.suspended.is_some_and(|d| now >= d) {
            self.suspended = None;
        }
        if self.raise.is_some_and(|d| now >= d) {
            self.raise = None;
            self.upper = None;
            self.failed_base = None;
            self.candidate = None;
            if self.confirmed.is_some() {
                self.state = State::Search;
            }
        }
    }
    fn network_loss(
        &mut self,
        purpose: Purpose,
        size: UdpPayloadBytes,
        completed: u64,
        a: &mut Actions,
    ) {
        let Some(count) = self.network_timeouts.checked_add(1) else {
            self.fail(EventError::Exhausted, a);
            return;
        };
        self.network_timeouts = count;
        if purpose == Purpose::Candidate {
            if let Some(c) = self.candidate.as_mut() {
                c.failures = (c.failures + 1).min(3);
                if c.failures == 3 && self.take_contradiction(size, completed) {
                    self.note_contradiction(a);
                }
            }
            return;
        }
        let failures = if purpose == Purpose::Base {
            let previous = self.base_failure.filter(|c| c.size == size);
            let failures = previous.map_or(1, |c| (c.failures + 1).min(3));
            self.base_failure = Some(Candidate { size, failures });
            failures
        } else {
            self.failures = (self.failures + 1).min(3);
            self.failures
        };
        if failures < 3 {
            return;
        }
        if purpose != Purpose::Capability
            && self.take_contradiction(size, completed)
            && !self.note_contradiction(a)
        {
            return;
        }
        match purpose {
            Purpose::Capability => {
                self.capability = CapabilityOutcome::Unconfirmed;
                self.fallback(Reason::CapabilityUnconfirmed);
            }
            Purpose::Base => {
                if self.config.family == Family::Ipv4
                    && self.recovery_cap > self.config.floor
                    && self.config.floor >= self.config.mandatory_control
                {
                    // The failure is history only until matching lower evidence arrives.
                    self.failed_base = Some(self.failed_base.map_or(size, |old| old.min(size)));
                    self.base_failure = None;
                    self.recovery_cap = self.config.floor;
                    self.operational = Some(self.config.floor);
                    self.failures = 0;
                    self.state = State::Recovery;
                } else {
                    self.fallback(if self.reason == Reason::ContradictorySizes {
                        Reason::ContradictorySizes
                    } else {
                        Reason::NoReturnEvidence
                    });
                    self.operational = None;
                    self.state = State::Error;
                    self.tier = Tier::None;
                }
            }
            Purpose::Confirmation | Purpose::Reconfirm => {
                self.recover(Reason::NoReturnEvidence, a);
                self.lease = None;
            }
            Purpose::Candidate => {}
        }
    }
    /// Whether a smaller cycle whose third accepted loss completed at `completed` contradicts
    /// still-valid larger delivery evidence; counting consumes that evidence (see `Comparator`).
    fn take_contradiction(&mut self, size: UdpPayloadBytes, completed: u64) -> bool {
        let supported = self
            .comparator
            .is_some_and(|c| size < c.size && completed < c.expiry);
        if supported {
            self.comparator = None;
        }
        supported
    }
    /// Counts one completed contradictory cycle; the second in a search suspends upward search.
    fn note_contradiction(&mut self, a: &mut Actions) -> bool {
        self.contradictions = (self.contradictions + 1).min(2);
        if self.contradictions == 2 {
            let Some(until) = self.now.unwrap().checked_add(600000) else {
                self.fail(EventError::TimeOverflow, a);
                return false;
            };
            self.suspended = Some(until);
            self.recover(Reason::ContradictorySizes, a);
        }
        true
    }
    fn sent(
        &mut self,
        binding: Binding,
        handle: SendHandle,
        bytes: u32,
        accepted: u64,
        now: u64,
        a: &mut Actions,
    ) {
        let Some(mut p) = self.pending else { return };
        if p.request.binding != binding
            || p.request.handle != handle
            || !p.serialized
            || p.accepted_at.is_some()
        {
            return;
        }
        if bytes != p.request.target.get() {
            self.cancel(Reason::SendOutcomeUnknown, a);
            self.reason = Reason::SendOutcomeUnknown;
            return;
        }
        if accepted < p.requested_at || accepted > now {
            a.error = Some(EventError::InvalidCompletion);
            return;
        }
        let Some(deadline) = accepted.checked_add(p.timeout) else {
            self.fail(EventError::TimeOverflow, a);
            return;
        };
        if now >= deadline {
            return;
        }
        p.accepted_at = Some(accepted);
        p.network_deadline = Some(deadline);
        p.blocked = false;
        self.pending = Some(p);
        if let Some(early) = p.early {
            self.evidence(early, now, a);
        }
    }
    fn evidence(&mut self, e: Evidence, now: u64, a: &mut Actions) {
        let Some(mut p) = self.pending else { return };
        let r = e.receipt();
        if r.id != p.request.id
            || r.binding != p.request.binding
            || r.handle != p.request.handle
            || r.arrived_at.0 > now
            || r.arrived_at.0 < p.requested_at
        {
            return;
        }
        match e {
            Evidence::Ack(ack)
                if p.request.kind != RequestKind::Probe
                    || ack.observed != p.request.target
                    || ack.receiver_nonce != self.receiver_nonce =>
            {
                return
            }
            Evidence::Capability(c)
                if p.request.kind != RequestKind::Capability
                    || c.receiver_nonce == [0; 16]
                    || c.selected_version > 1 =>
            {
                return
            }
            _ => {}
        }
        let Some(accepted) = p.accepted_at else {
            if p.serialized && p.early.is_none() {
                p.early = Some(e);
                self.pending = Some(p);
            }
            return;
        };
        if r.arrived_at.0 < accepted || r.arrived_at.0 >= p.network_deadline.unwrap() {
            return;
        }
        self.pending = None;
        let sample = (r.arrived_at.0 - accepted).max(1);
        let srtt = self.srtt.map_or(Some(sample), |old| {
            old.checked_mul(7)
                .and_then(|v| v.checked_add(sample))
                .map(|v| (v / 8).max(1))
        });
        let Some(srtt) = srtt else {
            self.fail(EventError::TimeOverflow, a);
            return;
        };
        self.srtt = Some(srtt);
        self.failures = 0;
        match e {
            Evidence::Capability(c) => {
                if c.selected_version == 0 {
                    self.capability = CapabilityOutcome::UnsupportedVersion;
                    self.fallback(Reason::UnsupportedVersion);
                    return;
                }
                self.receiver_nonce = c.receiver_nonce;
                self.peer_max = Some(c.receive_max);
                self.recompute_max();
                self.operational = self.operational.map(|v| v.min(self.hard_max));
                self.capability = CapabilityOutcome::Confirmed;
                self.state = State::Base;
                self.apply_policy();
            }
            Evidence::Ack(ack) => {
                if self.base_failure.is_some_and(|c| c.size <= ack.observed) {
                    self.base_failure = None;
                }
                if let Some(failed) = self.failed_base.take() {
                    if ack.observed < failed {
                        let ceiling = UdpPayloadBytes::new(failed.get() - 1)
                            .expect("a larger failed size has a nonzero predecessor");
                        self.upper = Some(self.upper.map_or(ceiling, |old| old.min(ceiling)));
                    }
                }
                self.confirmed = Some(ack.observed);
                self.historical = self.confirmed;
                self.retained_bound = None;
                self.operational = self.confirmed;
                self.recovery_cap = ack.observed;
                self.reason = Reason::None;
                self.state = if self.raise.is_some() {
                    State::Complete
                } else {
                    State::Search
                };
                if !self.renew_lease(r.arrived_at.0, a) {
                    return;
                }
                let expiry = self.lease.expect("renewed lease").expiry;
                if !self
                    .comparator
                    .is_some_and(|c| now < c.expiry && ack.observed < c.size)
                {
                    self.comparator = Some(Comparator {
                        size: ack.observed,
                        expiry,
                    });
                }
                if p.purpose == Purpose::Base {
                    if let Some(demand) = self.demand.take() {
                        let Some(deadline) = now.checked_add(demand.timeout) else {
                            self.fail(EventError::TimeOverflow, a);
                            return;
                        };
                        self.readiness = Some(deadline);
                        self.outage = 0;
                        self.retry = None;
                        self.failed_cycle = false;
                    }
                }
                if p.purpose == Purpose::Candidate {
                    self.candidate = None;
                }
                // A fresh exact lower ACK requested after the third loss also reconfirms that
                // completed candidate when maintenance was due first; partial histories stay.
                if matches!(p.purpose, Purpose::Reconfirm | Purpose::Confirmation) {
                    if let Some(c) = self.candidate.filter(|c| c.failures == 3) {
                        // Inclusive search ceiling: the failed size itself is excluded.
                        let ceiling = c
                            .size
                            .get()
                            .checked_sub(1)
                            .and_then(|u| UdpPayloadBytes::new(u).ok());
                        self.upper = match (self.upper, ceiling) {
                            (Some(old), Some(new)) => Some(old.min(new)),
                            (old, new) => old.or(new),
                        };
                        self.candidate = None;
                    }
                }
            }
        }
    }
    // Rejection sampling avoids modulo bias; only injected entropy seeds this PRNG.
    fn uniform(&mut self, maximum: u64) -> u64 {
        let range = maximum + 1;
        let zone = u64::MAX - u64::MAX % range;
        loop {
            let value = self.rng.next_u64();
            if value < zone {
                return value % range;
            }
        }
    }
    fn renew_lease(&mut self, now: u64, a: &mut Actions) -> bool {
        let jitter = self.uniform(3000);
        let deadlines = self
            .timeout()
            .and_then(|t| t.checked_mul(3))
            .and_then(|lifetime| {
                now.checked_add(30000)?
                    .checked_add(jitter)
                    .and_then(|due| Some((due, due.checked_add(lifetime)?)))
            });
        if let Some((due, expiry)) = deadlines {
            self.lease = Some(Lease {
                success: now,
                due,
                expiry,
            });
            true
        } else {
            self.fail(EventError::TimeOverflow, a);
            false
        }
    }
    fn choose(&mut self, now: u64, a: &mut Actions) -> Option<(Purpose, UdpPayloadBytes)> {
        if self.capability != CapabilityOutcome::Confirmed {
            return Some((Purpose::Capability, self.config.capability_request));
        }
        let Some(lower) = self.confirmed else {
            if self
                .base_failure
                .is_some_and(|c| Some(c.size) != self.operational)
            {
                // A smaller recovery/configured cap has invalidated the former target.
                self.base_failure = None;
            }
            return self.operational.map(|v| (Purpose::Base, v));
        };
        let upper = self.upper.unwrap_or(self.hard_max).min(self.hard_max);
        if self.candidate.is_some_and(|c| c.size > upper) {
            // A tighter temporary or hard bound invalidates only the excluded target.
            self.candidate = None;
        }
        if self.lease.is_some_and(|l| now >= l.due) {
            return Some((Purpose::Confirmation, lower));
        }
        if self.candidate.is_some_and(|c| c.failures == 3) {
            return Some((Purpose::Reconfirm, lower));
        }
        if self.raise.is_some() || self.suspended.is_some_and(|d| now < d) {
            return None;
        }
        if let Some(c) = self.candidate {
            return Some((Purpose::Candidate, c.size));
        }
        if upper.get().saturating_sub(lower.get()) < 8 {
            self.state = State::Complete;
            self.contradictions = 0;
            let delay = 600000 + self.uniform(60000);
            if let Some(deadline) = now.checked_add(delay) {
                self.raise = Some(deadline);
            } else {
                self.fail(EventError::TimeOverflow, a);
            }
            return None;
        }
        let target = if self.upper.is_none() {
            self.hard_max
        } else {
            let gap = upper
                .get()
                .checked_sub(lower.get())
                .expect("ordered search bounds");
            let midpoint = lower
                .get()
                .checked_add(gap / 2)
                .expect("bounded payload size");
            let rounded = (midpoint / 8).checked_mul(8).expect("bounded grid");
            let next_grid = (lower.get() / 8)
                .checked_add(1)
                .and_then(|u| u.checked_mul(8))
                .expect("bounded grid");
            UdpPayloadBytes::new(rounded.max(next_grid)).expect("nonzero bounded candidate")
        };
        if target <= lower {
            self.state = State::Complete;
            self.contradictions = 0;
            let delay = 600000 + self.uniform(60000);
            if let Some(deadline) = now.checked_add(delay) {
                self.raise = Some(deadline);
            } else {
                self.fail(EventError::TimeOverflow, a);
            }
            return None;
        }
        self.candidate = Some(Candidate {
            size: target,
            failures: 0,
        });
        Some((Purpose::Candidate, target))
    }
    fn schedule(&mut self, now: u64, a: &mut Actions) {
        if self.demand.is_none()
            && self.readiness.is_none()
            && self.idle.map_or(true, |deadline| now >= deadline)
        {
            self.active = false;
        }
        if self.config.policy == Policy::Disabled
            || self.pending.is_some()
            || self.binding.session == 0
            || !self.active
            || self.failed_cycle
            || self.readiness.is_some()
            || self.retry.is_some_and(|d| now < d)
            || matches!(
                self.state,
                State::Error | State::Disabled | State::LocalFallback
            )
        {
            return;
        }
        if let Some(last) = self.last_initiation {
            match last.checked_add(self.pace()) {
                Some(next) if now < next => return,
                None => {
                    self.fail(EventError::TimeOverflow, a);
                    return;
                }
                _ => {}
            }
        }
        let Some((purpose, target)) = self.choose(now, a) else {
            return;
        };
        let Some(timeout) = self.timeout() else {
            self.fail(EventError::TimeOverflow, a);
            return;
        };
        let (Some(sequence), Some(handle)) =
            (self.sequence.checked_add(1), self.handle.checked_add(1))
        else {
            self.fail(EventError::Exhausted, a);
            return;
        };
        let Some(deadline) = now.checked_add(timeout) else {
            self.fail(EventError::TimeOverflow, a);
            return;
        };
        self.sequence = sequence;
        self.handle = handle;
        let kind = if purpose == Purpose::Capability {
            RequestKind::Capability
        } else {
            RequestKind::Probe
        };
        let request = ProbeRequest {
            kind,
            id: ProbeId {
                epoch_nonce: self.epoch_nonce,
                sequence,
            },
            binding: self.binding,
            handle: SendHandle(handle),
            target,
            receiver_nonce: self.receiver_nonce,
            local_deadline: MonotonicMillis(deadline),
        };
        self.pending = Some(Pending {
            request,
            requested_at: now,
            timeout,
            purpose,
            serialized: false,
            accepted_at: None,
            network_deadline: None,
            blocked: false,
            early: None,
        });
        self.last_initiation = Some(now);
        a.probe = Some(request);
    }
    /// Earliest strictly future deadline. In Error/LocalFallback only a pending outage retry is
    /// reported: reaching it is a wake-up opportunity, not a restart, so discovery still waits
    /// for an explicit permitted demand and an expired retry is not reported again.
    pub fn next_deadline(&self) -> Option<MonotonicMillis> {
        let now = self.now.unwrap_or(0);
        match self.state {
            State::Disabled => return None,
            State::Error | State::LocalFallback => {
                return self.retry.filter(|d| *d > now).map(MonotonicMillis);
            }
            _ => {}
        }
        let pending = self
            .pending
            .map(|p| p.network_deadline.unwrap_or(p.request.local_deadline.0));
        let pace = if self.pending.is_none() && self.binding.session != 0 && self.active {
            self.last_initiation
                .and_then(|v| v.checked_add(self.pace()))
        } else {
            None
        };
        [
            pending,
            pace,
            self.lease.map(|l| l.due),
            self.lease.map(|l| l.expiry),
            self.raise,
            self.demand.and_then(|d| d.deadline),
            self.readiness,
            self.idle,
            self.retry,
            self.suspended,
        ]
        .iter()
        .flatten()
        .copied()
        .filter(|d| *d > now)
        .min()
        .map(MonotonicMillis)
    }
    fn hard_provenance(&self) -> u16 {
        let mut sources = 0;
        for (bound, source) in [
            (self.config.configured_max, Provenance::CONFIGURED),
            (
                self.config
                    .outer_cap
                    .udp_payload(self.config.actual_ip_headers)
                    .expect("validated outer cap"),
                Provenance::CONFIGURED,
            ),
            (self.config.local_max, Provenance::LOCAL_INTERFACE),
            (self.config.serializer_max, Provenance::SERIALIZER),
        ] {
            if self.hard_max == bound {
                sources |= source;
            }
        }
        if self.peer_max == Some(self.hard_max) {
            sources |= Provenance::PEER_RECEIVE;
        }
        sources
    }
    /// Snapshot at the most recent event time. Supply Tick before reading at a later time.
    pub fn status(&self) -> Status {
        let hard_sources = self.hard_provenance();
        let upper = self.upper.map(|failed| failed.min(self.hard_max));
        let mut upper_sources = 0;
        if let Some(bound) = upper {
            if self.upper == Some(bound) {
                upper_sources |= Provenance::FAILED_CANDIDATE;
            }
            if bound == self.hard_max {
                upper_sources |= hard_sources;
            }
        }
        let mut provenance = 0;
        if let Some(op) = self.operational {
            for (bound, source) in [
                (self.config.configured_max, Provenance::CONFIGURED),
                (self.config.local_max, Provenance::LOCAL_INTERFACE),
                (self.config.serializer_max, Provenance::SERIALIZER),
            ] {
                if op == bound {
                    provenance |= source;
                }
            }
            if op == self.config.initial
                || op == self.config.floor
                || self.config.fallback == Some(op)
            {
                provenance |= Provenance::CONFIGURED;
            }
            if self.peer_max == Some(op) {
                provenance |= Provenance::PEER_RECEIVE;
            }
            if self.confirmed == Some(op) {
                provenance |= Provenance::MATCHED_PROBE;
            }
            if op == self.hard_max {
                provenance |= hard_sources;
            }
            if self.confirmed.is_none() && self.retained_bound == Some(op) {
                provenance |= Provenance::RETAINED_RECOVERY;
            }
        }
        Status {
            state: self.state,
            tier: self.tier,
            scope: if self.confirmed.is_some() {
                Scope::EndpointForward
            } else {
                Scope::None
            },
            binding: self.binding,
            configured: self.config.configured_max,
            hinted: self.hinted,
            operational: self.operational,
            confirmed: self.confirmed,
            observed: self.confirmed,
            historical: self.historical,
            hard_max: self.hard_max,
            lower: self.confirmed,
            upper,
            operational_provenance: Provenance(provenance),
            upper_provenance: Provenance(upper_sources),
            hard_max_provenance: Provenance(hard_sources),
            capability: self.capability,
            reason: self.reason,
            provisional: self.confirmed.is_none(),
            evidence_age_ms: self
                .confirmed
                .and(self.lease)
                .map(|l| self.now.unwrap_or(l.success) - l.success),
            confirmation_due: self.lease.map(|l| MonotonicMillis(l.due)),
            evidence_expiry: self.lease.map(|l| MonotonicMillis(l.expiry)),
            activation_deadline: self.demand.and_then(|d| d.deadline).map(MonotonicMillis),
            readiness_deadline: self.readiness.map(MonotonicMillis),
            idle_deadline: self.idle.map(MonotonicMillis),
            upward_suspended_until: self.suspended.map(MonotonicMillis),
            raise_deadline: self.raise.map(MonotonicMillis),
            next_deadline: self.next_deadline(),
            retry_deadline: self.retry.map(MonotonicMillis),
            pending_count: u8::from(self.pending.is_some()),
            accepted_attempts: if self
                .pending
                .is_some_and(|p| p.purpose == Purpose::Candidate)
            {
                self.candidate.map_or(0, |c| c.failures)
                    + u8::from(self.pending.is_some_and(|p| p.accepted_at.is_some()))
            } else if self.pending.is_some_and(|p| p.purpose == Purpose::Base) {
                self.base_failure.map_or(0, |c| c.failures)
                    + u8::from(self.pending.is_some_and(|p| p.accepted_at.is_some()))
            } else {
                self.failures + u8::from(self.pending.is_some_and(|p| p.accepted_at.is_some()))
            },
            candidate_failures: self.candidate.map_or(0, |c| c.failures),
            network_timeouts: self.network_timeouts,
            srtt_ms: self.srtt,
            effective_inner: None,
            inner_ipv6_available: None,
        }
    }
}

#[cfg(test)]
pub(super) fn set_test_counter(c: &mut Controller, field: &str, value: u64) {
    match field {
        "sequence" => c.sequence = value,
        "handle" => c.handle = value,
        "evidence" => c.binding.evidence = value,
        "srtt" => c.srtt = Some(value),
        _ => panic!("unknown test counter"),
    }
}
#[cfg(test)]
pub(super) fn test_uniform(c: &mut Controller, maximum: u64) -> u64 {
    c.uniform(maximum)
}
#[cfg(test)]
pub(super) fn set_test_activity_deadline(c: &mut Controller, deadline: u64, idle: bool) {
    c.readiness = if idle { None } else { Some(deadline) };
    c.idle = if idle { Some(deadline) } else { None };
}

#[cfg(test)]
pub(super) fn set_test_upper(c: &mut Controller, upper: UdpPayloadBytes) {
    c.upper = Some(upper);
}
#[cfg(test)]
pub(super) fn test_contradictions(c: &Controller) -> u8 {
    c.contradictions
}
