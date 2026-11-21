use super::*;
fn u(value: u32) -> UdpPayloadBytes {
    UdpPayloadBytes::new(value).unwrap()
}
fn config() -> Config {
    Config {
        policy: Policy::Required,
        ..Config::default()
    }
}
fn binding() -> Binding {
    Binding {
        peer: 1,
        path: 1,
        session: 1,
        profile: 1,
        evidence: 1,
    }
}
fn receipt(sequence: u64, at: u64) -> Receipt {
    Receipt {
        id: ProbeId {
            epoch_nonce: [1; 16],
            sequence,
        },
        binding: binding(),
        handle: SendHandle(sequence),
        arrived_at: MonotonicMillis(at),
    }
}
#[test]
fn base_requires_matching_ack() {
    // Without the exact accepted receipt the provisional base is not confirmation.
    let mut c = Controller::new(config(), [1; 16]).unwrap();
    c.on_event(
        MonotonicMillis(0),
        Event::SessionChanged {
            session: Some(1),
            epoch_nonce: [1; 16],
        },
    );
    c.on_event(
        MonotonicMillis(0),
        Event::Serialized {
            binding: binding(),
            handle: SendHandle(1),
            actual: u(160),
        },
    );
    c.on_event(
        MonotonicMillis(0),
        Event::Sent {
            binding: binding(),
            handle: SendHandle(1),
            bytes: 160,
            accepted_at: MonotonicMillis(0),
        },
    );
    c.on_event(
        MonotonicMillis(100),
        Event::Capability(CapabilityConfirmed::new(
            receipt(1, 100),
            [2; 16],
            1,
            u(1472),
        )),
    );
    assert_eq!(c.status().confirmed, None);
    c.on_event(MonotonicMillis(1000), Event::Tick);
    c.on_event(
        MonotonicMillis(1000),
        Event::Serialized {
            binding: binding(),
            handle: SendHandle(2),
            actual: u(1200),
        },
    );
    c.on_event(
        MonotonicMillis(1000),
        Event::Sent {
            binding: binding(),
            handle: SendHandle(2),
            bytes: 1200,
            accepted_at: MonotonicMillis(1000),
        },
    );
    assert_eq!(c.status().confirmed, None);
    let mut wrong = receipt(2, 1100);
    wrong.id.sequence = 999;
    c.on_event(
        MonotonicMillis(1100),
        Event::Ack(VerifiedAck::new(wrong, u(1200), [2; 16])),
    );
    assert_eq!(c.status().confirmed, None);
    c.on_event(
        MonotonicMillis(1100),
        Event::Ack(VerifiedAck::new(receipt(2, 1100), u(1200), [2; 16])),
    );
    assert_eq!(
        c.status().confirmed,
        Some(u(1200)),
        "only the matching accepted ACK confirms base U"
    );
}

fn event(c: &mut Controller, at: u64, e: Event) -> Actions {
    c.on_event(MonotonicMillis(at), e)
}
fn session(c: &mut Controller, at: u64, serial: u64) -> Actions {
    event(
        c,
        at,
        Event::SessionChanged {
            session: Some(serial),
            epoch_nonce: [serial as u8; 16],
        },
    )
}
fn serialize(c: &mut Controller, p: ProbeRequest, at: u64) -> Actions {
    event(
        c,
        at,
        Event::Serialized {
            binding: p.binding,
            handle: p.handle,
            actual: p.target,
        },
    )
}
fn send(c: &mut Controller, p: ProbeRequest, at: u64) -> Actions {
    event(
        c,
        at,
        Event::Sent {
            binding: p.binding,
            handle: p.handle,
            bytes: p.target.get(),
            accepted_at: MonotonicMillis(at),
        },
    )
}
fn rec(p: ProbeRequest, at: u64) -> Receipt {
    Receipt {
        id: p.id,
        binding: p.binding,
        handle: p.handle,
        arrived_at: MonotonicMillis(at),
    }
}
fn ack(c: &mut Controller, p: ProbeRequest, at: u64) -> Actions {
    event(
        c,
        at,
        Event::Ack(VerifiedAck::new(rec(p, at), p.target, [2; 16])),
    )
}
fn capable() -> (Controller, ProbeRequest) {
    let mut c = Controller::new(config(), [1; 16]).unwrap();
    let cap = session(&mut c, 0, 1).probe.unwrap();
    assert_eq!(cap.kind, RequestKind::Capability);
    serialize(&mut c, cap, 0);
    send(&mut c, cap, 0);
    event(
        &mut c,
        100,
        Event::Capability(CapabilityConfirmed::new(rec(cap, 100), [2; 16], 1, u(1472))),
    );
    let base = event(&mut c, 1000, Event::Tick).probe.unwrap();
    assert_eq!(base.kind, RequestKind::Probe);
    assert_eq!(base.target, u(1200));
    (c, base)
}
#[test]
fn send_success_does_not_confirm() {
    let (mut c, base) = capable();
    serialize(&mut c, base, 1000);
    send(&mut c, base, 1000);
    assert_eq!(c.status().confirmed, None);
    assert_eq!(c.status().accepted_attempts, 1);
}
#[test]
fn old_epoch_and_session_acks_are_ignored() {
    let (mut c, p) = capable();
    serialize(&mut c, p, 1000);
    send(&mut c, p, 1000);
    for field in 0..10 {
        let mut r = rec(p, 1100);
        match field {
            0 => r.id.epoch_nonce = [9; 16],
            1 => r.id.sequence += 1,
            2 => r.binding.peer += 1,
            3 => r.binding.path += 1,
            4 => r.binding.session += 1,
            5 => r.binding.profile += 1,
            6 => r.binding.evidence += 1,
            7 => r.handle.0 += 1,
            _ => {}
        }
        let observed = if field == 8 { u(1199) } else { p.target };
        let nonce = if field == 9 { [3; 16] } else { [2; 16] };
        event(
            &mut c,
            1100,
            Event::Ack(VerifiedAck::new(r, observed, nonce)),
        );
        assert_eq!(c.status().confirmed, None, "wrong binding field {field}");
    }
    ack(&mut c, p, 1100);
    assert_eq!(c.status().confirmed, Some(u(1200)));
    let before = c.status();
    ack(&mut c, p, 1100);
    assert_eq!(c.status(), before);
}
#[test]
fn reply_before_send_completion() {
    let (mut c, p) = capable();
    serialize(&mut c, p, 1000);
    ack(&mut c, p, 1100);
    assert_eq!(c.status().confirmed, None);
    let mut stale = rec(p, 1100);
    stale.id.sequence += 1;
    event(
        &mut c,
        1100,
        Event::Ack(VerifiedAck::new(stale, p.target, [2; 16])),
    );
    event(
        &mut c,
        1200,
        Event::Sent {
            binding: p.binding,
            handle: p.handle,
            bytes: 1200,
            accepted_at: MonotonicMillis(1050),
        },
    );
    assert_eq!(c.status().confirmed, Some(u(1200)));
    let (mut c, p) = capable();
    serialize(&mut c, p, 1000);
    ack(&mut c, p, 1100);
    event(
        &mut c,
        1200,
        Event::Sent {
            binding: p.binding,
            handle: p.handle,
            bytes: 1200,
            accepted_at: MonotonicMillis(1150),
        },
    );
    assert_eq!(c.status().confirmed, None);
}
#[test]
fn deadline_precedes_same_timestamp_ack() {
    let (mut c, p) = capable();
    serialize(&mut c, p, 1000);
    send(&mut c, p, 1000);
    ack(&mut c, p, 17000);
    assert_eq!(c.status().confirmed, None);
    assert_eq!(c.status().network_timeouts, 1);
}
#[test]
fn send_completion_cannot_revive_expired_request() {
    let (mut c, p) = capable();
    serialize(&mut c, p, 1000);
    ack(&mut c, p, 1100);
    let a = event(
        &mut c,
        17000,
        Event::Sent {
            binding: p.binding,
            handle: p.handle,
            bytes: 1200,
            accepted_at: MonotonicMillis(1000),
        },
    );
    assert_eq!(c.status().confirmed, None);
    assert_eq!(c.status().network_timeouts, 0);
    assert_eq!(a.cancellation.unwrap().handle, p.handle);
}
#[test]
fn local_backpressure_is_not_loss() {
    let (mut c, p) = capable();
    serialize(&mut c, p, 1000);
    event(
        &mut c,
        1000,
        Event::LocalFailure {
            binding: p.binding,
            handle: p.handle,
            failure: LocalFailure::WouldBlock,
        },
    );
    for t in 1001..1100 {
        assert!(event(&mut c, t, Event::Tick).probe.is_none());
    }
    assert_eq!(c.status().network_timeouts, 0);
    assert_eq!(c.status().accepted_attempts, 0);
    assert!(event(
        &mut c,
        1100,
        Event::Writable {
            binding: p.binding,
            handle: p.handle
        }
    )
    .probe
    .is_none());
    send(&mut c, p, 1100);
    ack(&mut c, p, 1200);
    assert_eq!(c.status().confirmed, Some(u(1200)));
}
#[test]
fn unsent_probe_expires_at_t() {
    let (mut c, p) = capable();
    serialize(&mut c, p, 1000);
    let a = event(&mut c, 17000, Event::Tick);
    assert_eq!(a.cancellation.unwrap().handle, p.handle);
    assert_eq!(c.status().network_timeouts, 0);
    assert!(event(&mut c, 17000, Event::Tick).cancellation.is_none());
}
#[test]
fn unknown_send_is_terminal() {
    for failure in [LocalFailure::Refused, LocalFailure::OutcomeUnknown] {
        let (mut c, p) = capable();
        serialize(&mut c, p, 1000);
        ack(&mut c, p, 1100);
        event(
            &mut c,
            1100,
            Event::LocalFailure {
                binding: p.binding,
                handle: p.handle,
                failure,
            },
        );
        send(&mut c, p, 1100);
        ack(&mut c, p, 1100);
        assert_eq!(c.status().confirmed, None);
        assert_eq!(c.status().network_timeouts, 0);
    }
    let (mut c, p) = capable();
    serialize(&mut c, p, 1000);
    event(
        &mut c,
        1000,
        Event::Sent {
            binding: p.binding,
            handle: p.handle,
            bytes: 1199,
            accepted_at: MonotonicMillis(1000),
        },
    );
    ack(&mut c, p, 1100);
    assert_eq!(c.status().confirmed, None);
    assert_eq!(c.status().reason, Reason::SendOutcomeUnknown);
}

struct Sim {
    c: Controller,
    now: u64,
    output: Option<ProbeRequest>,
    accepted: Vec<(u64, ProbeRequest)>,
    trace: bool,
}
impl Sim {
    fn new(cfg: Config) -> Self {
        Self {
            c: Controller::new(cfg, [1; 16]).unwrap(),
            now: 0,
            output: None,
            accepted: Vec::new(),
            trace: false,
        }
    }
    fn step(&mut self, at: u64, e: Event) -> Actions {
        self.now = at;
        let a = self.c.on_event(MonotonicMillis(at), e);
        if let Some(cancel) = a.cancellation {
            if self.output.is_some_and(|p| p.handle == cancel.handle) {
                self.output = None;
            }
        }
        if let Some(p) = a.probe {
            self.output = Some(p);
        }
        if self.trace {
            let s = self.c.status();
            println!("t={at} event={:?} handle={:?} state={:?} op={:?} confirmed={:?} failures={} timeouts={}",event_kind(e),self.output.map(|p|p.handle.0),s.state,s.operational,s.confirmed,s.candidate_failures,s.network_timeouts);
        }
        assert!(a.len() <= 4);
        assert!(self.c.status().pending_count <= 1);
        a
    }
    fn start(&mut self) {
        self.step(
            0,
            Event::SessionChanged {
                session: Some(1),
                epoch_nonce: [1; 16],
            },
        );
    }
    fn transmit(&mut self) -> ProbeRequest {
        let p = self.output.take().expect("one scheduled request");
        self.step(
            self.now,
            Event::Serialized {
                binding: p.binding,
                handle: p.handle,
                actual: p.target,
            },
        );
        self.step(
            self.now,
            Event::Sent {
                binding: p.binding,
                handle: p.handle,
                bytes: p.target.get(),
                accepted_at: MonotonicMillis(self.now),
            },
        );
        self.accepted.push((self.now, p));
        p
    }
    fn deliver(&mut self, p: ProbeRequest, at: u64) {
        let e = if p.kind == RequestKind::Capability {
            Event::Capability(CapabilityConfirmed::new(rec(p, at), [2; 16], 1, u(1472)))
        } else {
            Event::Ack(VerifiedAck::new(rec(p, at), p.target, [2; 16]))
        };
        self.step(at, e);
    }
    fn establish(&mut self) {
        self.start();
        let p = self.transmit();
        self.deliver(p, 100);
        self.step(1000, Event::Tick);
        let p = self.transmit();
        self.deliver(p, 1100);
    }
    fn active(&mut self) {
        let accepted = self.c.status().confirmed.is_some();
        self.step(self.now, Event::RealTraffic { accepted });
    }
    fn traffic(&mut self, at: u64) {
        self.step(at, Event::Tick);
        self.active();
    }
    fn advance(&mut self, threshold: u32, until: u64) {
        while self.now < until {
            let next = ((self.now / 1000) + 1) * 1000;
            self.traffic(next);
            if self.output.is_some() {
                let p = self.transmit();
                if p.kind == RequestKind::Capability || p.target.get() <= threshold {
                    self.deliver(p, next + 100);
                }
            }
        }
    }
}
fn event_kind(e: Event) -> &'static str {
    match e {
        Event::Tick => "tick",
        Event::RealTraffic { .. } => "traffic",
        Event::Serialized { .. } => "serialized",
        Event::Sent { .. } => "sent",
        Event::Ack(_) => "ack",
        Event::Capability(_) => "capability",
        Event::SessionChanged { .. } => "session",
        Event::PathChanged { .. } => "path",
        Event::ProfileChanged { .. } => "profile",
        Event::LocalFailure { .. } => "local-failure",
        Event::Writable { .. } => "writable",
        Event::Activate { .. } => "activate",
        Event::LocalBound { .. } => "bound",
        Event::Disable => "disable",
        Event::EchoReply(_) => "echo_reply",
        Event::ResponderReply(_) => "responder_reply",
        Event::Hint(_) => "hint",
        Event::SecondaryChanged { .. } => "secondary_changed",
    }
}
#[test]
fn three_failures_reconfirm_lower() {
    let mut s = Sim::new(config());
    s.establish();
    s.active();
    s.advance(1200, 70000);
    let large: Vec<_> = s
        .accepted
        .iter()
        .filter(|(_, p)| p.target == u(1472))
        .collect();
    assert_eq!(large.len(), 3);
    let third = large[2].0;
    let next = s
        .accepted
        .iter()
        .find(|(t, _)| *t >= third + 16000)
        .unwrap();
    assert_eq!(next.1.target, u(1200));
    assert!(s.c.status().upper.is_some());
    assert_eq!(s.c.status().confirmed, Some(u(1200)));
}
#[test]
fn confirmation_loss_recovers() {
    let mut s = Sim::new(config());
    s.establish();
    s.active();
    s.advance(1472, 5000);
    assert_eq!(s.c.status().confirmed, Some(u(1472)));
    s.advance(0, 90000);
    assert!(s.c.status().operational.map_or(true, |v| v.get() <= 1200));
    assert_eq!(s.c.status().confirmed, None);
}
#[test]
fn floor_failure_is_unavailable() {
    let mut s = Sim::new(config());
    s.start();
    let p = s.transmit();
    s.deliver(p, 100);
    s.advance(0, 120000);
    assert_eq!(
        s.accepted
            .iter()
            .filter(|(_, p)| p.target == u(1200))
            .count(),
        3
    );
    assert_eq!(
        s.accepted
            .iter()
            .filter(|(_, p)| p.target == u(548))
            .count(),
        3
    );
    assert_eq!(s.c.status().operational, None);
    assert_eq!(s.c.status().state, State::Error);
}
/// Genuine discovery of U1000 below base U1200 under the unchanged hard maximum U1472.
fn discovered_below_base() -> Sim {
    let mut s = Sim::new(config());
    s.start();
    let cap = s.transmit();
    s.deliver(cap, 100);
    while s.c.status().state != State::Complete {
        s.advance(1000, s.now + 1);
        assert!(s.now < 400000, "below-base search did not complete");
    }
    let st = s.c.status();
    assert_eq!(st.hard_max, u(1472));
    assert_eq!(st.confirmed, Some(u(1000)));
    assert_eq!(st.operational, Some(u(1000)));
    assert!(s
        .accepted
        .iter()
        .any(|(_, p)| p.kind == RequestKind::Probe && p.target == u(1200)));
    s
}
/// The next emitted recovery probe uses the retained U1000, and its ACK reconfirms U1000.
fn below_base_recovers_at_1000(s: &mut Sim) {
    let st = s.c.status();
    assert_eq!(st.confirmed, None);
    assert_eq!(
        st.operational,
        Some(u(1000)),
        "recovery cap is the retained U1000"
    );
    assert_eq!(st.hard_max, u(1472));
    let start = s.now;
    while s.output.is_none() {
        s.traffic((s.now / 1000 + 1) * 1000);
        assert!(s.now < start + 5000, "no recovery probe");
    }
    let p = s.output.unwrap();
    let p = if p.kind == RequestKind::Capability {
        let cap = s.transmit();
        s.deliver(cap, s.now + 100);
        while s.output.is_none() {
            s.traffic((s.now / 1000 + 1) * 1000);
            assert!(s.now < start + 5000, "no recovery probe after capability");
        }
        s.output.unwrap()
    } else {
        p
    };
    assert_eq!(p.kind, RequestKind::Probe);
    assert_eq!(
        p.target,
        u(1000),
        "recovery target never rises to base U1200"
    );
    let p = s.transmit();
    s.deliver(p, s.now + 100);
    assert_eq!(s.c.status().confirmed, Some(u(1000)));
    assert_eq!(s.c.status().operational, Some(u(1000)));
    assert_eq!(s.c.status().hard_max, u(1472));
}
#[test]
fn below_base_recovery_never_raises_limit() {
    // Network timeout: accepted maintenance attempts are lost until the lease clamps.
    let mut s = discovered_below_base();
    let expiry = s.c.status().evidence_expiry.unwrap().0;
    let losses = s.c.status().network_timeouts;
    s.advance(0, (expiry - 1) / 1000 * 1000);
    assert!(s.now < expiry);
    assert_eq!(s.c.status().confirmed, Some(u(1000)));
    s.traffic(expiry);
    assert_eq!(s.c.status().reason, Reason::EvidenceExpired);
    assert!(s.c.status().network_timeouts >= losses + 2);
    below_base_recovers_at_1000(&mut s);

    // Local deferral: every maintenance request stays blocked until the lease clamps.
    let mut s = discovered_below_base();
    let expiry = s.c.status().evidence_expiry.unwrap().0;
    let losses = s.c.status().network_timeouts;
    let mut at = s.now;
    while (at / 1000 + 1) * 1000 < expiry {
        at = (at / 1000 + 1) * 1000;
        s.traffic(at);
        if let Some(p) = s.output.take() {
            serialize(&mut s.c, p, at);
            event(
                &mut s.c,
                at,
                Event::LocalFailure {
                    binding: p.binding,
                    handle: p.handle,
                    failure: LocalFailure::WouldBlock,
                },
            );
        }
    }
    assert_eq!(s.c.status().confirmed, Some(u(1000)));
    s.traffic(expiry);
    assert_eq!(s.c.status().reason, Reason::ConfirmationDeferred);
    assert_eq!(s.c.status().network_timeouts, losses);
    below_base_recovers_at_1000(&mut s);

    // Same-path rekey.
    let mut s = discovered_below_base();
    let at = s.now + 1;
    s.step(
        at,
        Event::SessionChanged {
            session: Some(2),
            epoch_nonce: [3; 16],
        },
    );
    assert_eq!(s.c.status().reason, Reason::SessionChanged);
    below_base_recovers_at_1000(&mut s);

    // Idle expiry, then a resumed (still blocked) application write.
    let mut s = discovered_below_base();
    s.active();
    let idle = s.c.status().idle_deadline.unwrap().0;
    assert!(idle < s.c.status().evidence_expiry.unwrap().0);
    s.step(idle, Event::Tick);
    assert_eq!(s.c.status().reason, Reason::Idle);
    assert!(s.output.is_none());
    s.step(idle + 5000, Event::RealTraffic { accepted: false });
    below_base_recovers_at_1000(&mut s);
}
#[test]
fn initial_target_respects_maximum() {
    let mut s = Sim::new(Config {
        configured_max: u(1000),
        ..config()
    });
    s.establish();
    assert_eq!(s.accepted[1].1.target, u(1000));
    for maximum in [547, 159] {
        let mut s = Sim::new(Config {
            configured_max: u(maximum),
            ..config()
        });
        s.start();
        assert_eq!(s.c.status().operational, None);
        assert!(s.output.is_none());
    }
    let cfg = Config {
        family: Family::Ipv6,
        actual_ip_headers: 64,
        initial: u(1208),
        floor: u(1208),
        configured_max: u(1428),
        ..config()
    };
    let mut s = Sim::new(cfg);
    s.establish();
    assert_eq!(s.c.status().confirmed, Some(u(1208)));
    s.active();
    s.advance(0, 120000);
    assert!(!s
        .accepted
        .iter()
        .any(|(_, p)| p.kind == RequestKind::Probe && p.target < u(1208)));
}
#[test]
fn zero_and_overflow_are_rejected() {
    for n in [0, 65508, u32::MAX] {
        assert!(UdpPayloadBytes::new(n).is_err());
    }
    for headers in [u32::MAX, 1492, 1500] {
        assert!(IpPacketBytes(1500).udp_payload(headers).is_err());
    }
    assert_eq!(IpPacketBytes(1500).udp_payload(20).unwrap(), u(1472));
    assert!(Controller::new(
        Config {
            outer_cap: IpPacketBytes(1501),
            ..config()
        },
        [1; 16]
    )
    .is_err());
    assert!(Controller::new(config(), [0; 16]).is_err());
    let mut c = Controller::new(config(), [1; 16]).unwrap();
    let a = session(&mut c, u64::MAX - 1, 1);
    assert!(a.error.is_some());
    assert_eq!(c.status().operational, None);
    assert_eq!(c.next_deadline(), None);
}
#[test]
fn time_regression_does_not_mutate() {
    let (mut c, p) = capable();
    serialize(&mut c, p, 1000);
    let before = c.status();
    let a = event(&mut c, 999, Event::Disable);
    assert_eq!(a.error, Some(EventError::TimeRegression));
    assert_eq!(before, c.status());
    assert!(a.is_empty());
}
#[test]
fn search_cannot_extend_evidence_age() {
    let mut s = Sim::new(config());
    s.establish();
    s.active();
    let expiry = s.c.status().evidence_expiry.unwrap().0;
    s.advance(0, expiry + 1000);
    assert_eq!(s.c.status().confirmed, None);
    assert!(s.c.status().operational.map_or(true, |v| v <= u(1200)));
}
#[test]
fn rekey_cannot_extend_evidence_age() {
    let mut s = Sim::new(config());
    s.establish();
    s.active();
    let expiry = s.c.status().evidence_expiry;
    s.step(
        20000,
        Event::SessionChanged {
            session: Some(2),
            epoch_nonce: [3; 16],
        },
    );
    assert_eq!(s.c.status().evidence_expiry, expiry);
    assert_eq!(s.c.status().confirmed, None);
    s.step(expiry.unwrap().0, Event::Tick);
    assert!(s.c.status().operational.map_or(true, |v| v <= u(1200)));
}
#[test]
fn deferred_confirmation_expires_evidence() {
    let mut s = Sim::new(config());
    s.establish();
    s.active();
    s.advance(1472, 5000);
    let expiry = s.c.status().evidence_expiry.unwrap().0;
    for at in (6000..expiry).step_by(1000) {
        s.step(at, Event::RealTraffic { accepted: true });
    }
    let before = s.c.status().network_timeouts;
    s.step(expiry, Event::Tick);
    assert_eq!(s.c.status().confirmed, None);
    assert_eq!(s.c.status().network_timeouts, before);
    assert_eq!(s.c.status().reason, Reason::ConfirmationDeferred);
}
#[test]
fn evidence_expiry_does_not_invent_loss() {
    let mut s = Sim::new(config());
    s.establish();
    s.active();
    let expiry = s.c.status().evidence_expiry.unwrap().0;
    s.step(expiry - 1, Event::RealTraffic { accepted: true });
    let n = s.c.status().network_timeouts;
    s.step(expiry, Event::Tick);
    assert_eq!(s.c.status().network_timeouts, n);
}
#[test]
fn candidate_failures_survive_maintenance() {
    let mut s = Sim::new(config());
    s.establish();
    s.active();
    s.advance(1200, 80000);
    assert_eq!(
        s.accepted
            .iter()
            .filter(|(_, p)| p.target == u(1472))
            .count(),
        3
    );
    assert!(
        s.accepted
            .iter()
            .filter(|(_, p)| p.target == u(1200))
            .count()
            >= 3
    );
}
#[test]
fn candidate_failures_survive_rekey() {
    let mut s = Sim::new(config());
    s.establish();
    s.active();
    s.advance(1200, 19000);
    let failures = s.c.status().candidate_failures;
    assert!(failures > 0);
    s.step(
        19000,
        Event::SessionChanged {
            session: Some(2),
            epoch_nonce: [3; 16],
        },
    );
    assert_eq!(s.c.status().candidate_failures, failures);
    s.advance(1200, 100000);
    assert!(s.c.status().upper.is_some());
    assert!(
        s.accepted
            .iter()
            .filter(|(_, p)| p.target == u(1472))
            .count()
            <= 4
    );
}
#[test]
fn tier_switch_invalidates_evidence() {
    let mut s = Sim::new(Config {
        policy: Policy::Preferred,
        fallback: Some(u(1400)),
        ..config()
    });
    s.establish();
    let old = s.accepted[1].1;
    s.step(
        1200,
        Event::ProfileChanged {
            profile: 2,
            config: Config {
                policy: Policy::Preferred,
                tier: Tier::L,
                fallback: Some(u(1400)),
                ..config()
            },
            epoch_nonce: [3; 16],
        },
    );
    assert_eq!(s.c.status().tier, Tier::L);
    assert_eq!(s.c.status().confirmed, None);
    s.deliver(old, 1300);
    assert_eq!(s.c.status().confirmed, None);
}
#[test]
fn downgrade_never_raises_same_path_limit() {
    let mut s = Sim::new(Config {
        policy: Policy::Preferred,
        fallback: Some(u(1400)),
        ..config()
    });
    s.establish();
    s.step(
        1200,
        Event::ProfileChanged {
            profile: 2,
            config: Config {
                policy: Policy::Preferred,
                tier: Tier::L,
                fallback: Some(u(1400)),
                ..config()
            },
            epoch_nonce: [3; 16],
        },
    );
    assert_eq!(s.c.status().operational, Some(u(1200)));
    let b = s.c.status().binding;
    s.step(
        1300,
        Event::LocalBound {
            binding: b,
            maximum: u(1000),
        },
    );
    assert_eq!(s.c.status().operational, Some(u(1000)));
    assert_eq!(s.c.status().confirmed, None);
}
#[test]
fn hints_never_confirm() {
    let (mut c, p) = capable();
    serialize(&mut c, p, 1000);
    let a = event(
        &mut c,
        1100,
        Event::LocalBound {
            binding: p.binding,
            maximum: u(1000),
        },
    );
    assert_eq!(c.status().confirmed, None);
    assert_eq!(c.status().hinted, Some(u(1000)));
    assert_eq!(c.status().operational, Some(u(1000)));
    assert_eq!(a.cancellation.unwrap().handle, p.handle);
}
#[test]
fn unsupported_adapters_are_rejected() {
    for tier in [Tier::R, Tier::I] {
        assert!(matches!(
            Controller::new(Config { tier, ..config() }, [1; 16]),
            Err(ConfigError::UnsupportedAdapter)
        ));
    }
}

#[test]
fn activation_deadline_survives_rekey() {
    let mut s = Sim::new(config());
    s.start();
    assert_eq!(
        s.c.status().activation_deadline,
        Some(MonotonicMillis(144000))
    );
    s.step(
        20000,
        Event::SessionChanged {
            session: Some(2),
            epoch_nonce: [3; 16],
        },
    );
    assert_eq!(
        s.c.status().activation_deadline,
        Some(MonotonicMillis(144000))
    );
    s.step(144000, Event::Tick);
    assert_eq!(s.c.status().reason, Reason::ActivationExpired);
    assert_eq!(s.c.status().operational, None);
    assert!(s.c.next_deadline().map_or(true, |t| t.0 > 144000));
}
#[test]
fn blocked_writes_do_not_refresh_activation() {
    let mut s = Sim::new(config());
    s.start();
    for at in (1000..144000).step_by(1000) {
        s.step(at, Event::RealTraffic { accepted: false });
        assert_eq!(
            s.c.status().activation_deadline,
            Some(MonotonicMillis(144000))
        );
    }
    s.step(144000, Event::RealTraffic { accepted: false });
    assert_eq!(s.c.status().reason, Reason::ActivationExpired);
    assert_eq!(s.c.status().activation_deadline, None);
    s.step(145000, Event::RealTraffic { accepted: false });
    assert!(s.output.is_none());
}
#[test]
fn failed_capability_requires_explicit_restart() {
    let mut s = Sim::new(config());
    s.start();
    s.transmit();
    for at in [16000, 32000] {
        s.step(at, Event::Tick);
        s.transmit();
    }
    s.step(48000, Event::Tick);
    assert_eq!(s.c.status().capability, CapabilityOutcome::Unconfirmed);
    assert_eq!(s.c.status().reason, Reason::CapabilityUnconfirmed);
    s.step(48001, Event::RealTraffic { accepted: false });
    assert!(s.output.is_none());
    assert_eq!(s.c.status().retry_deadline, Some(MonotonicMillis(64000)));
    s.step(
        48002,
        Event::Activate {
            epoch_nonce: [3; 16],
        },
    );
    assert!(s.output.is_none());
    s.step(64000, Event::Tick);
    assert!(s.output.is_some());
    let mut s = Sim::new(config());
    s.start();
    let p = s.transmit();
    s.step(
        100,
        Event::Capability(CapabilityConfirmed::new(rec(p, 100), [2; 16], 0, u(1472))),
    );
    assert_eq!(
        s.c.status().capability,
        CapabilityOutcome::UnsupportedVersion
    );
    assert_eq!(s.c.status().reason, Reason::UnsupportedVersion);
    let mut cfg = config();
    cfg.qualification.cache_bypass = false;
    let s = Sim::new(cfg);
    assert_eq!(s.c.status().reason, Reason::TransportNotQualified);
}
fn delayed_readiness() -> Sim {
    let mut s = Sim::new(config());
    s.start();
    s.transmit();
    s.step(16000, Event::Tick);
    s.transmit();
    s.step(32000, Event::Tick);
    let cap = s.transmit();
    s.deliver(cap, 32000);
    s.step(33000, Event::Tick);
    let base = s.transmit();
    s.deliver(base, 33000);
    s
}
#[test]
fn one_way_activation_handoff() {
    let mut s = delayed_readiness();
    assert_eq!(s.c.status().confirmed, Some(u(1200)));
    assert_eq!(
        s.c.status().readiness_deadline,
        Some(MonotonicMillis(49000))
    );
    assert_eq!(s.c.status().activation_deadline, None);
    s.step(34000, Event::RealTraffic { accepted: true });
    assert_eq!(s.c.status().readiness_deadline, None);
    assert_eq!(s.c.status().idle_deadline, Some(MonotonicMillis(64000)));
}
#[test]
fn readiness_handoff_expires() {
    let mut s = delayed_readiness();
    let base = s.accepted[3].1;
    s.step(48000, Event::RealTraffic { accepted: false });
    assert_eq!(
        s.c.status().readiness_deadline,
        Some(MonotonicMillis(49000))
    );
    assert!(s.output.is_none());
    s.deliver(base, 49000);
    assert_eq!(s.c.status().readiness_deadline, None);
    assert_eq!(s.c.status().confirmed, None);
    assert_eq!(s.c.status().reason, Reason::ReadinessHandoffExpired);
    assert!(s.output.is_none());
}
#[test]
fn readiness_invalidations_win() {
    for kind in 0..5 {
        let mut s = delayed_readiness();
        let old = s.accepted[3].1;
        let e = match kind {
            0 => Event::Disable,
            1 => Event::SessionChanged {
                session: Some(2),
                epoch_nonce: [3; 16],
            },
            2 => Event::PathChanged {
                path: 2,
                config: config(),
                epoch_nonce: [3; 16],
            },
            3 => Event::ProfileChanged {
                profile: 2,
                config: config(),
                epoch_nonce: [3; 16],
            },
            _ => Event::LocalBound {
                binding: s.c.status().binding,
                maximum: u(1000),
            },
        };
        s.step(34000, e);
        assert_eq!(s.c.status().readiness_deadline, None);
        assert_eq!(s.c.status().confirmed, None);
        s.deliver(old, 34000);
        assert_eq!(s.c.status().confirmed, None);
    }
}
#[test]
fn idle_resume_reconfirms() {
    let mut s = Sim::new(config());
    s.establish();
    s.active();
    s.step(31100, Event::Tick);
    assert_eq!(s.c.status().confirmed, None);
    assert_eq!(s.c.status().reason, Reason::Idle);
    assert!(s.output.is_none());
    s.step(40000, Event::RealTraffic { accepted: false });
    let p = s.output.unwrap();
    assert_eq!(p.target, u(1200));
    assert_eq!(s.c.status().confirmed, None);
}
#[test]
fn control_does_not_refresh_activity() {
    let mut s = Sim::new(config());
    s.establish();
    s.active();
    s.step(2000, Event::Tick);
    let p = s.transmit();
    s.deliver(p, 2100);
    assert_eq!(s.c.status().idle_deadline, Some(MonotonicMillis(31100)));
    s.step(31100, Event::Tick);
    assert_eq!(s.c.status().reason, Reason::Idle);
    assert_eq!(s.c.status().confirmed, None);
}
#[test]
fn disabled_controller_emits_no_probes() {
    let mut s = Sim::new(Config::default());
    s.start();
    s.step(1000, Event::RealTraffic { accepted: true });
    assert!(s.output.is_none());
    assert_eq!(s.c.status().state, State::Disabled);
    let (mut c, p) = capable();
    serialize(&mut c, p, 1000);
    let a = event(&mut c, 1100, Event::Disable);
    assert_eq!(a.cancellation.unwrap().handle, p.handle);
    ack(&mut c, p, 1200);
    assert_eq!(c.status().confirmed, None);
    assert_eq!(c.next_deadline(), None);
}

#[test]
fn identities_never_wrap() {
    for field in ["sequence", "handle"] {
        let mut c = Controller::new(config(), [1; 16]).unwrap();
        super::controller::set_test_counter(&mut c, field, u64::MAX);
        let a = session(&mut c, 0, 1);
        assert_eq!(a.error, Some(EventError::Exhausted));
        assert!(a.probe.is_none());
        assert_eq!(c.status().operational, None);
    }
    let (mut c, _) = capable();
    super::controller::set_test_counter(&mut c, "evidence", u64::MAX);
    let a = session(&mut c, 2000, 2);
    assert_eq!(a.error, Some(EventError::Exhausted));
    assert!(a.probe.is_none());
    let (mut c, p) = capable();
    serialize(&mut c, p, 1000);
    send(&mut c, p, 1000);
    super::controller::set_test_counter(&mut c, "srtt", u64::MAX);
    let a = ack(&mut c, p, 1100);
    assert_eq!(a.error, Some(EventError::TimeOverflow));
    assert_eq!(c.status().confirmed, None);
    let mut s = Sim::new(config());
    s.establish();
    s.active();
    s.step(
        2000,
        Event::SessionChanged {
            session: Some(2),
            epoch_nonce: [3; 16],
        },
    );
    let before = s.c.status();
    let a = s.step(
        2000,
        Event::SessionChanged {
            session: Some(3),
            epoch_nonce: [3; 16],
        },
    );
    assert_eq!(a.error, Some(EventError::InvalidBinding));
    assert_eq!(before, s.c.status());
    s.step(
        3000,
        Event::SessionChanged {
            session: Some(3),
            epoch_nonce: [1; 16],
        },
    );
    s.deliver(s.accepted[1].1, 3000);
    assert_eq!(s.c.status().confirmed, None);
    assert!(s
        .output
        .map_or(true, |p| p.id.sequence > 2 && p.handle.0 > 2));
}
#[test]
fn peer_states_are_independent() {
    let mut peers: Vec<_> = (1..=1000)
        .map(|peer| Sim::new(Config { peer, ..config() }))
        .collect();
    for p in &mut peers {
        p.establish();
    }
    for i in 0..1000 {
        let wrong = peers[(i + 1) % 1000].accepted[1].1;
        let before = peers[i].c.status();
        peers[i].deliver(wrong, 1100);
        assert_eq!(peers[i].c.status(), before);
    }
    for (i, p) in peers.iter_mut().enumerate() {
        if i % 2 == 0 {
            p.step(1200, Event::Disable);
        } else {
            assert_eq!(p.c.status().confirmed, Some(u(1200)));
        }
    }
}
#[test]
fn actions_and_pending_are_bounded() {
    assert!(std::mem::size_of::<Controller>() < 2048);
    let (mut c, p) = capable();
    serialize(&mut c, p, 1000);
    for at in 1001..2000 {
        ack(&mut c, p, at);
        let a = event(&mut c, at, Event::Tick);
        assert!(a.len() <= 4);
        assert_eq!(c.status().pending_count, 1);
    }
    let a = event(
        &mut c,
        2000,
        Event::ProfileChanged {
            profile: 2,
            config: config(),
            epoch_nonce: [3; 16],
        },
    );
    assert_eq!(a.cancellation.unwrap().handle, p.handle);
    assert!(a.len() <= 4);
    assert!(c.status().pending_count <= 1);
    send(&mut c, p, 2000);
    assert_eq!(c.status().confirmed, None);
}
#[test]
fn next_deadline_does_not_busy_loop() {
    let mut s = Sim::new(config());
    s.start();
    for _ in 0..50 {
        let Some(next) = s.c.next_deadline() else {
            break;
        };
        assert!(next.0 > s.now);
        s.step(next.0, Event::Tick);
    }
    assert_eq!(s.c.status().state, State::Error);
    assert_eq!(s.c.next_deadline(), None);
    let mut s = Sim::new(config());
    s.establish();
    s.step(17100, Event::Tick);
    assert!(s.c.next_deadline().map_or(true, |d| d.0 > 17100));
}
#[test]
fn raise_timer_clears_failed_bound() {
    let mut s = Sim::new(config());
    s.establish();
    s.active();
    s.advance(1200, 500000);
    let status = s.c.status();
    assert_eq!(status.state, State::Complete);
    assert!(status.upper.is_some());
    let raise = status.raise_deadline.unwrap().0;
    let accepted = s.accepted.len();
    s.advance(1472, raise + 1000);
    assert_eq!(s.c.status().upper, None);
    assert!(s.accepted[accepted..]
        .iter()
        .any(|(_, p)| p.target == u(1472)));
}
#[test]
fn rtt_and_jitter_follow_profile() {
    let mut c = Controller::new(config(), [1; 16]).unwrap();
    let mut endpoints = [false; 2];
    for _ in 0..100000 {
        let v = super::controller::test_uniform(&mut c, 3000);
        assert!(v <= 3000);
        if v == 0 {
            endpoints[0] = true;
        }
        if v == 3000 {
            endpoints[1] = true;
        }
    }
    assert_eq!(endpoints, [true, true]);
    let mut s = Sim::new(config());
    s.start();
    let p = s.transmit();
    s.deliver(p, 100);
    assert_eq!(s.c.status().srtt_ms, Some(100));
    s.step(1000, Event::Tick);
    let p = s.transmit();
    s.deliver(p, 1400);
    assert_eq!(s.c.status().srtt_ms, Some(137));
    let due = s.c.status().confirmation_due.unwrap().0;
    let expiry = s.c.status().evidence_expiry.unwrap().0;
    assert!((31400..=34400).contains(&due));
    assert_eq!(expiry - due, 48000);
    s.active();
    super::controller::set_test_counter(&mut s.c, "srtt", 8000);
    s.step(8999, Event::Tick);
    assert!(s.output.is_none());
    s.step(9000, Event::Tick);
    assert_eq!(s.output.unwrap().local_deadline, MonotonicMillis(33000));
}
#[test]
fn search_width_512_is_bounded() {
    // U548 is deliberately off-grid. U1060 - U548 is the full permitted width512.
    let cases = (548..=1060).map(|threshold| (1060, threshold)).chain(
        [1200, 1201, 1248, 1300, 1392, 1471, 1472]
            .iter()
            .copied()
            .map(|threshold| (1472, threshold)),
    );
    for (maximum, threshold) in cases {
        let mut s = Sim::new(Config {
            configured_max: u(maximum),
            ..config()
        });
        s.trace = threshold == 548;
        s.start();
        let cap = s.transmit();
        s.deliver(cap, 100);
        while s.now < 630000 && s.c.status().state != State::Complete {
            s.advance(threshold, s.now + 1);
        }
        let probes = s
            .accepted
            .iter()
            .filter(|(_, p)| p.kind == RequestKind::Probe)
            .count();
        println!("convergence maximum={maximum} threshold={threshold} accepted_probes={probes} all_requests={} elapsed_ms={}", s.accepted.len(), s.now);
        assert_eq!(s.c.status().state, State::Complete);
        assert!(
            probes <= 37,
            "maximum {}, threshold {}, accepted probes {}",
            maximum,
            threshold,
            probes
        );
        // Also retain the stronger original total-request assertion (including CAP).
        assert!(s.accepted.len() <= 37);
        assert!(s.now <= 37 * (16000 + 1000 + 100));
        let confirmed = s.c.status().confirmed.unwrap().get();
        assert!(confirmed <= threshold);
        assert!(threshold - confirmed < 8);
        assert!(s
            .accepted
            .iter()
            .all(|(_, p)| p.kind == RequestKind::Capability
                || p.target == u(548)
                || p.target == u(1200)
                || p.target == u(maximum)
                || p.target.get() % 8 == 0));
        if threshold == 548 {
            assert_eq!(
                s.accepted
                    .iter()
                    .filter(|(_, p)| p.target == u(1060))
                    .count(),
                3
            );
        }
    }
}
#[test]
fn active_blackhole_clamps_within_82_seconds() {
    let nonce = (1u64..100000)
        .find_map(|seed| {
            let mut nonce = [0u8; 16];
            nonce[..8].copy_from_slice(&seed.to_le_bytes());
            let mut c = Controller::new(config(), nonce).unwrap();
            super::controller::test_uniform(&mut c, 3000);
            if super::controller::test_uniform(&mut c, 3000) == 3000 {
                Some(nonce)
            } else {
                None
            }
        })
        .expect("deterministic maximum-jitter seed");
    let mut s = Sim::new(config());
    s.c = Controller::new(config(), nonce).unwrap();
    s.trace = true;
    s.establish();
    s.active();
    s.advance(1472, 3000);
    assert_eq!(s.c.status().confirmed, Some(u(1472)));
    assert_eq!(s.c.status().confirmation_due.unwrap().0, 35100);
    let drop_at = s.now;
    while s.now - drop_at <= 82000 && s.c.status().operational.is_some_and(|v| v.get() > 1252) {
        s.advance(1252, s.now + 1);
    }
    println!(
        "outer 1500->1280, U 1472->1252, clamped_at={} drop_at={drop_at}",
        s.now
    );
    assert!(s.now - drop_at <= 82000);
    assert!(s.c.status().operational.map_or(true, |v| v.get() <= 1252));
}
#[test]
fn loss_never_exceeds_confirmed_ceiling() {
    let mut s = Sim::new(config());
    s.establish();
    s.active();
    s.advance(1472, 3000);
    let confirmed = s.c.status().confirmed;
    let due = s.c.status().confirmation_due.unwrap().0;
    for at in ((s.now + 1000)..due).step_by(1000) {
        s.step(at, Event::RealTraffic { accepted: true });
    }
    s.step(due, Event::RealTraffic { accepted: true });
    let p = s.transmit();
    assert_eq!(p.target, u(1472));
    for at in ((due + 1000)..(due + 16000)).step_by(1000) {
        s.step(at, Event::RealTraffic { accepted: true });
    }
    s.step(due + 16000, Event::RealTraffic { accepted: true });
    assert_eq!(s.c.status().confirmed, confirmed);
    s.transmit();
    for at in ((due + 17000)..(due + 32000)).step_by(1000) {
        s.step(at, Event::RealTraffic { accepted: true });
    }
    s.step(due + 32000, Event::RealTraffic { accepted: true });
    assert_eq!(s.c.status().confirmed, confirmed);
    let p = s.transmit();
    s.deliver(p, due + 32100);
    assert_eq!(s.c.status().confirmed, confirmed);
}
#[test]
fn scripted_loss_reorder_preserves_invariants() {
    use rand_core::{RngCore, SeedableRng};
    for seed in [1u64, 0x5EED, 0xD1500001] {
        println!("model seed={seed:#x}");
        let mut entropy = [0u8; 32];
        entropy[..8].copy_from_slice(&seed.to_le_bytes());
        let mut rng = rand_chacha::ChaCha20Rng::from_seed(entropy);
        let mut s = Sim::new(config());
        s.trace = true;
        s.establish();
        s.active();
        let mut receipts: Vec<(u64, ProbeRequest)> = Vec::new();
        let mut stale = None;
        for tick in 2..600u64 {
            let at = tick * 1000;
            s.traffic(at);
            if let Some(p) = s.output.take() {
                s.output = Some(p);
                let p = s.transmit();
                let random = rng.next_u32();
                let lost = random % 10 == 0 || tick % 127 < 2 || p.target.get() > 1392;
                if !lost {
                    receipts.push((at + if random % 3 == 0 { 2000 } else { 0 }, p));
                }
                if tick % 17 == 0 {
                    if let Some(old) = stale {
                        s.deliver(old, at);
                    }
                }
                stale = Some(p);
            }
            if rng.next_u32() % 2 == 0 {
                receipts.reverse();
            }
            let mut i = 0;
            while i < receipts.len() {
                if receipts[i].0 <= at {
                    let (_, p) = receipts.remove(i);
                    s.deliver(p, at);
                    if rng.next_u32() % 4 == 0 {
                        s.deliver(p, at);
                    }
                } else {
                    i += 1;
                }
            }
            if let Some(confirmed) = s.c.status().confirmed {
                assert!(confirmed.get() <= 1392, "seed {} tick {}", seed, tick);
                assert_eq!(s.c.status().observed, Some(confirmed));
            }
            assert!(s.c.status().operational.map_or(true, |v| v.get() >= 548));
            assert!(receipts.len() <= 3);
        }
        s.advance(1392, 1300000);
        println!(
            "seed={seed:#x} final={:?} sends={}",
            s.c.status(),
            s.accepted.len()
        );
        assert_eq!(s.c.status().confirmed, Some(u(1392)));
        assert!(s.accepted.len() < 300);
        for pair in s.accepted.windows(2) {
            assert!(pair[1].0 - pair[0].0 >= 1000);
            assert!(pair[1].1.id.sequence > pair[0].1.id.sequence);
            assert!(pair[1].1.handle.0 > pair[0].1.handle.0);
        }
    }
}

#[test]
fn hard_cap_reduction_ends_readiness_even_when_base_fits() {
    let mut s = delayed_readiness();
    let binding = s.c.status().binding;
    s.step(
        34000,
        Event::LocalBound {
            binding,
            maximum: u(1400),
        },
    );
    assert_eq!(s.c.status().readiness_deadline, None);
}
#[test]
fn maintenance_can_reconfirm_a_failed_candidate_without_duplicate_work() {
    let mut s = Sim::new(config());
    s.establish();
    s.active();
    s.advance(1200, 70000);
    let rejected: Vec<_> = s
        .accepted
        .iter()
        .filter(|(_, p)| p.target == u(1472))
        .collect();
    let third = rejected[2].0;
    let following: Vec<_> = s
        .accepted
        .iter()
        .filter(|(t, _)| *t >= third + 16000)
        .take(2)
        .collect();
    assert_eq!(following[0].1.target, u(1200));
    assert!(following[1].1.target > u(1200));
}
#[test]
fn repeated_smaller_failures_suspend_upward_search() {
    // First count as in repeated_contradictions_recover_to_base. Second count from independent
    // evidence: after the fresh U872, a rekey whose peer now advertises receive max U800 and
    // base U800 losses on a U700 path, completing before the U872 evidence expires.
    let mut s = Sim::new(config());
    let (_, _, fresh_expiry) = contradiction_then_fresh_872(&mut s);
    let rekey = s.now + 1;
    s.step(
        rekey,
        Event::SessionChanged {
            session: Some(3),
            epoch_nonce: [4; 16],
        },
    );
    s.traffic((rekey / 1000 + 1) * 1000);
    let cap = s.transmit();
    assert_eq!(cap.kind, RequestKind::Capability);
    let at = s.now + 100;
    s.step(
        at,
        Event::Capability(CapabilityConfirmed::new(rec(cap, at), [2; 16], 1, u(800))),
    );
    assert_eq!(s.c.status().hard_max, u(800));
    assert_eq!(s.c.status().operational, Some(u(800)));
    let (at, st) = until_suspended(&mut s, 700, fresh_expiry);
    assert_eq!(st.reason, Reason::ContradictorySizes);
    let suspend = st.upward_suspended_until.unwrap().0;
    assert_eq!(suspend, at + 600000);
    let base = s
        .accepted
        .iter()
        .filter(|(t, p)| *t > rekey && p.target == u(800))
        .count();
    assert_eq!(base, 3);
    s.advance(548, at + 50000);
    s.active();
    assert_eq!(s.c.status().confirmed, Some(u(548)));
    assert_eq!(s.c.status().upper, Some(u(799)));
    let count = s.accepted.len();
    s.advance(1472, suspend - 1000);
    assert!(!s.accepted[count..]
        .iter()
        .any(|(_, p)| p.kind == RequestKind::Probe && p.target > u(548)));
    s.advance(1472, suspend + 2000);
    assert!(s.accepted[count..]
        .iter()
        .any(|(_, p)| p.target > u(548) && p.target <= u(799)));
}

#[test]
fn confirmation_due_cancels_only_ineligible_upward_work() {
    for accepted in [false, true] {
        let mut s = Sim::new(config());
        s.establish();
        s.active();
        s.step(2000, Event::RealTraffic { accepted: true });
        s.transmit();
        s.step(18000, Event::RealTraffic { accepted: true });
        let p = s.output.unwrap();
        if accepted {
            s.transmit();
        } else {
            s.step(
                18000,
                Event::Serialized {
                    binding: p.binding,
                    handle: p.handle,
                    actual: p.target,
                },
            );
        }
        let due = s.c.status().confirmation_due.unwrap().0;
        let a = s.step(due, Event::RealTraffic { accepted: true });
        if accepted {
            assert!(a.cancellation.is_none());
            s.deliver(p, due + 1);
            assert_eq!(s.c.status().confirmed, Some(u(1472)));
        } else {
            assert_eq!(a.cancellation.unwrap().handle, p.handle);
            assert_eq!(a.probe.unwrap().target, u(1200));
        }
    }
    let mut s = Sim::new(config());
    s.establish();
    s.active();
    super::controller::set_test_counter(&mut s.c, "srtt", 26000);
    s.step(27000, Event::RealTraffic { accepted: true });
    let p = s.transmit();
    let due = s.c.status().confirmation_due.unwrap().0;
    let a = s.step(due, Event::RealTraffic { accepted: true });
    assert_eq!(a.cancellation.unwrap().handle, p.handle);
    assert_eq!(s.c.status().network_timeouts, 0);
}
#[test]
fn late_completion_and_early_ack_cannot_extend_lease() {
    let mut s = Sim::new(config());
    s.establish();
    s.active();
    s.advance(1472, 3000);
    let expiry = s.c.status().evidence_expiry.unwrap().0;
    for at in (4000..expiry).step_by(1000) {
        s.step(at, Event::RealTraffic { accepted: true });
    }
    let p = s.output.unwrap();
    s.step(
        expiry - 1,
        Event::Serialized {
            binding: p.binding,
            handle: p.handle,
            actual: p.target,
        },
    );
    s.deliver(p, expiry - 1);
    let before = s.c.status().network_timeouts;
    s.step(
        expiry,
        Event::Sent {
            binding: p.binding,
            handle: p.handle,
            bytes: p.target.get(),
            accepted_at: MonotonicMillis(expiry - 2),
        },
    );
    assert_eq!(s.c.status().confirmed, None);
    assert_eq!(s.c.status().network_timeouts, before);
    assert!(s.c.status().operational.map_or(true, |v| v <= u(1200)));
}
#[test]
fn outage_backoff_is_capped_and_packet_stream_cannot_restart_it() {
    let mut s = Sim::new(config());
    s.start();
    for (cycle, delay) in [16000, 32000, 64000, 128000, 256000, 600000, 600000]
        .iter()
        .enumerate()
    {
        for attempt in 0..3 {
            if attempt > 0 {
                s.step(s.now + 16000, Event::Tick);
            }
            s.transmit();
        }
        s.step(s.now + 16000, Event::Tick);
        let failed = s.now;
        assert_eq!(
            s.c.status().retry_deadline,
            Some(MonotonicMillis(failed + delay))
        );
        let binding = s.c.status().binding;
        s.step(
            failed + 1,
            Event::LocalBound {
                binding,
                maximum: u(1200),
            },
        );
        s.step(failed + 2, Event::RealTraffic { accepted: false });
        assert!(s.output.is_none());
        s.step(failed + delay - 1, Event::Tick);
        assert!(s.output.is_none());
        s.step(
            failed + delay,
            Event::Activate {
                epoch_nonce: [(cycle + 3) as u8; 16],
            },
        );
        assert!(s.output.is_some());
    }
}
#[test]
fn fallback_is_finite_and_required_never_uses_l() {
    for (policy, bound, available) in [
        (Policy::Preferred, Some(u(1000)), true),
        (Policy::Preferred, None, false),
        (Policy::Required, Some(u(1000)), false),
    ] {
        let mut s = Sim::new(Config {
            policy,
            fallback: bound,
            ..config()
        });
        s.start();
        let p = s.transmit();
        s.step(
            100,
            Event::Capability(CapabilityConfirmed::new(rec(p, 100), [2; 16], 0, u(1472))),
        );
        assert_eq!(
            s.c.status().operational,
            if available { Some(u(1000)) } else { None }
        );
        assert_eq!(s.c.status().confirmed, None);
        assert_eq!(s.c.status().observed, None);
        assert_eq!(s.c.status().scope, Scope::None);
    }
}
#[test]
fn successful_lower_is_not_rounded_and_invalid_updates_are_atomic() {
    let mut cfg = config();
    cfg.configured_max = u(1001);
    let mut s = Sim::new(cfg);
    s.establish();
    s.active();
    assert_eq!(s.c.status().confirmed, Some(u(1001)));
    let before = s.c.status();
    let mut bad = cfg;
    bad.outer_cap = IpPacketBytes(1501);
    let a = s.step(
        1200,
        Event::ProfileChanged {
            profile: 2,
            config: bad,
            epoch_nonce: [3; 16],
        },
    );
    assert!(a.error.is_some());
    assert_eq!(s.c.status(), before);
    s.step(
        1200,
        Event::ProfileChanged {
            profile: 2,
            config: config(),
            epoch_nonce: [3; 16],
        },
    );
    s.advance(1001, 150000);
    assert_eq!(s.c.status().confirmed, Some(u(1001)));
    assert!(s.c.status().operational.unwrap().get() <= 1001);
    assert!(s
        .accepted
        .iter()
        .all(|(_, p)| p.kind == RequestKind::Capability
            || p.target.get() == 1001
            || p.target.get() == 1472
            || p.target.get() % 8 == 0));
}
#[test]
fn preferred_floor_failure_is_unavailable() {
    let mut s = Sim::new(Config {
        policy: Policy::Preferred,
        fallback: Some(u(1400)),
        ..config()
    });
    s.start();
    let p = s.transmit();
    s.deliver(p, 100);
    s.advance(0, 120000);
    assert_eq!(s.c.status().operational, None);
    assert_eq!(s.c.status().confirmed, None);
    assert_eq!(s.c.status().state, State::Error);
}
#[test]
fn fallback_bound_updates_do_not_restart_capability() {
    let mut s = Sim::new(Config {
        policy: Policy::Preferred,
        fallback: Some(u(1000)),
        ..config()
    });
    s.start();
    let p = s.transmit();
    s.step(
        100,
        Event::Capability(CapabilityConfirmed::new(rec(p, 100), [2; 16], 0, u(1472))),
    );
    let binding = s.c.status().binding;
    s.step(
        200,
        Event::LocalBound {
            binding,
            maximum: u(900),
        },
    );
    s.step(17000, Event::RealTraffic { accepted: true });
    assert!(s.output.is_none());
    assert_eq!(s.c.status().state, State::LocalFallback);
    assert_eq!(s.c.status().operational, Some(u(900)));
}
#[test]
fn session_changes_cannot_bypass_policy_or_qualification() {
    let mut cfg = config();
    cfg.qualification.direct_udp = false;
    let mut s = Sim::new(cfg);
    s.start();
    assert!(s.output.is_none());
    assert_eq!(s.c.status().reason, Reason::TransportNotQualified);
    let mut s = Sim::new(Config {
        policy: Policy::Preferred,
        tier: Tier::L,
        fallback: Some(u(1000)),
        ..config()
    });
    s.start();
    assert!(s.output.is_none());
    assert_eq!(s.c.status().tier, Tier::L);
    s.step(100, Event::Disable);
    s.step(
        200,
        Event::SessionChanged {
            session: Some(2),
            epoch_nonce: [3; 16],
        },
    );
    assert!(s.output.is_none());
    assert_eq!(s.c.status().state, State::Disabled);
}
#[test]
fn fallback_below_floor_is_unavailable() {
    let mut s = Sim::new(Config {
        policy: Policy::Preferred,
        tier: Tier::L,
        fallback: Some(u(1)),
        ..config()
    });
    s.start();
    assert_eq!(s.c.status().operational, None);
    assert!(s.output.is_none());
}
#[test]
fn early_receipt_age_uses_arrival_not_processing_time() {
    let (mut c, p) = capable();
    serialize(&mut c, p, 1000);
    ack(&mut c, p, 1100);
    event(
        &mut c,
        1500,
        Event::Sent {
            binding: p.binding,
            handle: p.handle,
            bytes: 1200,
            accepted_at: MonotonicMillis(1000),
        },
    );
    assert_eq!(c.status().evidence_age_ms, Some(400));
    assert!((31100..=34100).contains(&c.status().confirmation_due.unwrap().0));
    assert_eq!(c.status().readiness_deadline, Some(MonotonicMillis(17500)));
}
#[test]
fn reduced_bounds_never_emit_the_retained_large_candidate() {
    let mut s = Sim::new(config());
    s.establish();
    s.active();
    s.step(2000, Event::RealTraffic { accepted: true });
    s.transmit();
    s.step(18000, Event::RealTraffic { accepted: true });
    s.step(
        19000,
        Event::ProfileChanged {
            profile: 2,
            config: Config {
                configured_max: u(1300),
                ..config()
            },
            epoch_nonce: [3; 16],
        },
    );
    let n = s.accepted.len();
    s.advance(1300, 60000);
    assert!(s.accepted[n..].iter().all(|(_, p)| p.target <= u(1300)));
    assert!(s.c.status().operational.unwrap() <= u(1300));
}
#[test]
fn completed_search_has_less_than_one_grid_step_remaining() {
    let mut s = Sim::new(config());
    s.establish();
    s.active();
    s.advance(1392, 200000);
    let status = s.c.status();
    assert_eq!(status.state, State::Complete);
    assert!(status.upper.unwrap().get() - status.confirmed.unwrap().get() < 8);
}
#[test]
fn suspension_also_blocks_a_retained_candidate() {
    // First count and fresh U872 as in repeated_contradictions_recover_to_base. Candidate U1032
    // then loses once on a U1000 path and stays partial. A rekey whose peer advertises receive
    // max U548 loses base U548 three times on a U500 path before U872 expires: the second count
    // suspends upward search and the failed floor is unavailable. An explicit restart at the
    // outage retry confirms U548 under a restored U1472 peer maximum. The partial U1032 stays
    // within every bound but is not probed until the suspension ends.
    let mut s = Sim::new(config());
    let (_, _, fresh_expiry) = contradiction_then_fresh_872(&mut s);
    while s.c.status().candidate_failures == 0 {
        let at = (s.now / 1000 + 1) * 1000;
        s.traffic(at);
        if s.c.status().candidate_failures == 0 && s.output.is_some() {
            let p = s.transmit();
            if p.kind == RequestKind::Capability || p.target <= u(1000) {
                s.deliver(p, at + 100);
            }
        }
    }
    let retained = s.accepted.last().unwrap().1.target;
    assert_eq!(retained, u(1032));
    assert_eq!(s.c.status().upper, Some(u(1199)));
    let rekey = s.now + 1;
    s.step(
        rekey,
        Event::SessionChanged {
            session: Some(3),
            epoch_nonce: [4; 16],
        },
    );
    assert_eq!(s.c.status().candidate_failures, 1);
    s.traffic((rekey / 1000 + 1) * 1000);
    let cap = s.transmit();
    assert_eq!(cap.kind, RequestKind::Capability);
    let at = s.now + 100;
    s.step(
        at,
        Event::Capability(CapabilityConfirmed::new(rec(cap, at), [2; 16], 1, u(548))),
    );
    assert_eq!(s.c.status().hard_max, u(548));
    let (at, st) = until_suspended(&mut s, 500, fresh_expiry);
    let until = st.upward_suspended_until.unwrap().0;
    assert_eq!(until, at + 600000);
    assert_eq!(st.reason, Reason::ContradictorySizes);
    assert_eq!(st.state, State::Error);
    assert_eq!(st.operational, None);
    assert_eq!(st.candidate_failures, 1);
    let second: Vec<_> = s
        .accepted
        .iter()
        .filter(|(t, p)| *t > rekey && p.kind == RequestKind::Probe)
        .collect();
    assert!(second.len() == 3 && second.iter().all(|(_, p)| p.target == u(548)));
    let restart = st.retry_deadline.unwrap().0;
    assert!(restart > at && restart + 1000 < until);
    s.step(
        restart,
        Event::Activate {
            epoch_nonce: [5; 16],
        },
    );
    while s.now + 1000 < until {
        s.advance(548, s.now + 1);
        assert!(s.c.status().operational.unwrap() <= u(548));
    }
    let first = s
        .accepted
        .iter()
        .position(|(t, p)| *t >= restart && p.kind == RequestKind::Probe && p.target == u(548))
        .unwrap();
    assert!(s.accepted[first..]
        .iter()
        .all(|(_, p)| p.kind == RequestKind::Capability || p.target == u(548)));
    assert_eq!(s.c.status().confirmed, Some(u(548)));
    assert_eq!(s.c.status().hard_max, u(1472));
    assert_eq!(s.c.status().upper, Some(u(1199)));
    assert_eq!(s.c.status().candidate_failures, 1);
    s.advance(548, until + 2000);
    assert!(s.accepted[first..]
        .iter()
        .any(|(_, p)| p.target == retained));
}
/// Fresh U1472 delivery evidence at 2.1 s, then a same-path rekey; returns the evidence expiry.
fn fresh_large_then_rekey(s: &mut Sim) -> u64 {
    s.establish();
    s.active();
    s.step(2000, Event::RealTraffic { accepted: true });
    let large = s.transmit();
    assert_eq!(large.target, u(1472));
    s.deliver(large, 2100);
    let expiry = s.c.status().evidence_expiry.unwrap().0;
    s.step(
        2200,
        Event::SessionChanged {
            session: Some(2),
            epoch_nonce: [3; 16],
        },
    );
    // Rekey cleared confirmation, so required-mode writes stay blocked until fresh CAP/base.
    let st = s.c.status();
    assert_eq!(st.confirmed, None);
    assert_eq!(st.capability, CapabilityOutcome::Pending);
    s.traffic(3000);
    let cap = s.transmit();
    s.deliver(cap, 3100);
    expiry
}
/// First count: fresh U1472 and a same-path rekey, then the path drops to U1000 and base U1200
/// loses three accepted attempts before that evidence expires. The path then recovers: floor
/// U548 and candidate U872 are delivered after that count, so U872 is independent larger
/// evidence. Returns (U1472 expiry, first count time, U872 expiry).
fn contradiction_then_fresh_872(s: &mut Sim) -> (u64, u64, u64) {
    let larger_expiry = fresh_large_then_rekey(s);
    while s.c.status().operational != Some(u(548)) {
        s.advance(1000, s.now + 1);
        assert!(
            s.now < larger_expiry,
            "base U1200 did not fail inside the U1472 lease"
        );
    }
    let first = s.now;
    assert_eq!(super::controller::test_contradictions(&s.c), 1);
    assert_eq!(s.c.status().upward_suspended_until, None);
    while s.c.status().confirmed != Some(u(872)) {
        s.advance(1472, s.now + 1);
        assert!(s.now < first + 5000, "no fresh U872");
    }
    (
        larger_expiry,
        first,
        s.c.status().evidence_expiry.unwrap().0,
    )
}
/// Polls on the 1 s grid, delivering only requests within `threshold`, until upward search is
/// suspended before `limit`; returns that tick and the status at it.
fn until_suspended(s: &mut Sim, threshold: u32, limit: u64) -> (u64, Status) {
    loop {
        let at = (s.now / 1000 + 1) * 1000;
        s.traffic(at);
        let st = s.c.status();
        if st.upward_suspended_until.is_some() {
            return (at, st);
        }
        assert!(at < limit, "no second contradiction before {}", limit);
        if s.output.is_some() {
            let p = s.transmit();
            if p.kind == RequestKind::Capability || p.target.get() <= threshold {
                s.deliver(p, at + 100);
            }
        }
    }
}
/// Second count from independent evidence: a same-path local bound U800 below the fresh U872,
/// then base U800 loses three accepted attempts on a U700 path before U872 expires.
/// Returns (suspending tick, suspension end).
fn followup_review_suspend(s: &mut Sim) -> (u64, u64) {
    let (larger_expiry, first, fresh_expiry) = contradiction_then_fresh_872(s);
    let binding = s.c.status().binding;
    let bound = s.now + 1;
    s.step(
        bound,
        Event::LocalBound {
            binding,
            maximum: u(800),
        },
    );
    assert_eq!(s.c.status().operational, Some(u(800)));
    let (at, st) = until_suspended(s, 700, fresh_expiry);
    let until = st.upward_suspended_until.unwrap().0;
    assert_eq!(until, at + 600000);
    assert_eq!(st.reason, Reason::ContradictorySizes);
    let base: Vec<_> = s
        .accepted
        .iter()
        .filter(|(t, p)| *t > bound && p.target == u(800))
        .collect();
    assert_eq!(base.len(), 3);
    println!(
        "contradictions: u1472_expiry={larger_expiry} first_count={first} u872_expiry={fresh_expiry} bound={bound} base800={:?} second_count={at} until={until}",
        base.iter().map(|(t, _)| *t).collect::<Vec<_>>()
    );
    (at, until)
}
#[test]
fn repeated_contradictions_recover_to_base() {
    // Two contradictions, each supported by its own fresh larger delivery: base U1200 against
    // U1472, then base U800 against U872 obtained after the first count. Upward search is
    // suspended for exactly 600 s, recovery never raises the cap and search resumes afterwards.
    let mut s = Sim::new(config());
    let (_, until) = followup_review_suspend(&mut s);
    assert!(s.c.status().operational.unwrap() <= u(548));
    let n = s.accepted.len();
    while s.now + 1000 < until {
        s.advance(1472, s.now + 1);
        assert!(s.c.status().operational.unwrap() <= u(548));
    }
    assert!(s.accepted[n..]
        .iter()
        .all(|(_, p)| p.kind == RequestKind::Capability || p.target <= u(548)));
    assert_eq!(s.c.status().confirmed, Some(u(548)));
    assert_eq!(s.c.status().upper, Some(u(799)));
    s.advance(1472, until + 2000);
    assert!(s.accepted[n..]
        .iter()
        .any(|(_, p)| p.target > u(548) && p.target <= u(799)));
}
#[test]
fn bound_provenance_is_distinct_and_combines_ties() {
    let mut s = Sim::new(Config {
        configured_max: u(1000),
        local_max: u(1000),
        serializer_max: u(1000),
        ..config()
    });
    assert_eq!(s.c.status().hard_max_provenance, Provenance(1 | 2 | 8));
    assert_eq!(s.c.status().operational_provenance, Provenance(1 | 2 | 8));
    s.establish();
    assert_eq!(
        s.c.status().operational_provenance,
        Provenance(1 | 2 | 8 | 16)
    );
    assert_eq!(s.c.status().upper_provenance, Provenance(0));
    s.step(
        1200,
        Event::ProfileChanged {
            profile: 2,
            config: config(),
            epoch_nonce: [3; 16],
        },
    );
    assert_eq!(s.c.status().operational, Some(u(1000)));
    assert_eq!(s.c.status().operational_provenance, Provenance(64));
    let mut s = Sim::new(config());
    s.establish();
    s.active();
    s.advance(1200, 400000);
    let upper = s.c.status().upper.unwrap();
    assert_eq!(upper, u(1207));
    assert_eq!(s.c.status().upper_provenance, Provenance(32));
    s.step(
        400001,
        Event::ProfileChanged {
            profile: 2,
            config: Config {
                configured_max: upper,
                local_max: upper,
                serializer_max: upper,
                ..config()
            },
            epoch_nonce: [3; 16],
        },
    );
    assert_eq!(s.c.status().upper, Some(upper));
    assert_eq!(s.c.status().upper_provenance, Provenance(1 | 2 | 8 | 32));
    assert_eq!(s.c.status().hard_max_provenance, Provenance(1 | 2 | 8));
}
#[test]
fn evidence_expiry_precedes_coincident_readiness_expiry() {
    // A long captured T_start can outlive a newer, shorter lease after rekeys.
    let mut s = Sim::new(config());
    s.establish();
    let expiry = s.c.status().evidence_expiry.unwrap().0;
    super::controller::set_test_activity_deadline(&mut s.c, expiry, false);
    let old = s.accepted[1].1;
    s.deliver(old, expiry);
    assert_eq!(s.c.status().confirmed, None);
    assert_eq!(s.c.status().readiness_deadline, None);
    assert_eq!(s.c.status().reason, Reason::ConfirmationDeferred);
    assert_eq!(s.c.status().network_timeouts, 0);
    assert!(s.output.is_none());
}

#[test]
fn review_handoff_invalidation_keeps_restart_bounded() {
    for kind in 0..4 {
        let mut s = delayed_readiness();
        let old = s.accepted[3].1;
        let event = match kind {
            0 => Event::SessionChanged {
                session: Some(2),
                epoch_nonce: [3; 16],
            },
            1 => Event::PathChanged {
                path: 2,
                config: config(),
                epoch_nonce: [3; 16],
            },
            2 => Event::ProfileChanged {
                profile: 2,
                config: config(),
                epoch_nonce: [3; 16],
            },
            _ => Event::LocalBound {
                binding: s.c.status().binding,
                maximum: u(1000),
            },
        };
        s.step(34000, event);
        let deadline = s.c.status().activation_deadline;
        if kind < 3 {
            assert_eq!(deadline, Some(MonotonicMillis(178000)));
        } else {
            assert!(s.output.is_none());
        }
        s.deliver(old, 34000);
        for at in (35000..=400000).step_by(1000) {
            // No accepted application write or send completion, only local deferral.
            if kind < 3 && [50000, 80000, 110000].contains(&at) {
                let session = s.c.status().binding.session + 1;
                s.step(
                    at,
                    Event::SessionChanged {
                        session: Some(session),
                        epoch_nonce: [session as u8 + 3; 16],
                    },
                );
                assert_eq!(s.c.status().activation_deadline, deadline);
            } else {
                s.step(at, Event::Tick);
            }
            assert_eq!(s.c.status().network_timeouts, 2);
            assert_eq!(s.c.status().confirmed, None);
            if at >= 178000 {
                assert!(s.output.is_none());
            }
        }
        assert_eq!(s.c.status().pending_count, 0);
    }
}
#[test]
fn review_base_and_floor_failures_survive_rekey() {
    for maximum in [1200, 548] {
        let mut s = Sim::new(Config {
            configured_max: u(maximum),
            ..config()
        });
        s.start();
        let cap = s.transmit();
        s.deliver(cap, 100);
        s.step(1000, Event::RealTraffic { accepted: false });
        assert_eq!(s.transmit().target, u(maximum));
        s.step(17000, Event::RealTraffic { accepted: false });
        assert_eq!(s.transmit().target, u(maximum));
        s.step(33000, Event::RealTraffic { accepted: false });
        let canceled = s.output.unwrap();
        s.step(
            33001,
            Event::SessionChanged {
                session: Some(2),
                epoch_nonce: [3; 16],
            },
        );
        s.step(34000, Event::Tick);
        let cap = s.transmit();
        s.deliver(cap, 34100);
        assert_eq!(s.c.status().network_timeouts, 2);
        s.step(35000, Event::RealTraffic { accepted: false });
        assert_eq!(s.transmit().target, u(maximum));
        s.step(51000, Event::RealTraffic { accepted: false });
        assert_eq!(s.c.status().network_timeouts, 3);
        assert!(!s.accepted.iter().any(|(_, p)| p.handle == canceled.handle));
        if maximum > 548 {
            assert_eq!(s.output.unwrap().target, u(548));
            assert_eq!(s.c.status().upper, None);
            let floor = s.transmit();
            s.deliver(floor, 51100);
            assert_eq!(s.c.status().upper, Some(u(maximum - 1)));
        } else {
            assert_eq!(s.c.status().state, State::Error);
            assert_eq!(s.c.status().operational, None);
            assert_eq!(s.c.status().confirmed, None);
            assert!(s.output.is_none());
        }
    }
}

#[test]
fn review_evidence_expiry_precedes_earlier_or_coincident_activity_expiry() {
    for idle in [false, true] {
        for remaining in [0, 1000] {
            let mut s = Sim::new(config());
            s.establish();
            let expiry = s.c.status().evidence_expiry.unwrap().0;
            let cap = s.c.status().operational.unwrap();
            let old = s.accepted[1].1;
            super::controller::set_test_activity_deadline(&mut s.c, expiry + remaining, idle);
            s.deliver(old, expiry);
            assert_eq!(s.c.status().confirmed, None);
            assert_eq!(s.c.status().evidence_expiry, None);
            assert_eq!(s.c.status().readiness_deadline, None);
            assert_eq!(s.c.status().reason, Reason::ConfirmationDeferred);
            assert_eq!(s.c.status().network_timeouts, 0);
            assert!(s.c.status().operational.unwrap() <= cap);
            if !idle || remaining == 0 {
                assert!(s.output.is_none());
            }
            s.step(expiry + remaining, Event::Tick);
            assert!(s.output.is_none());
            assert_eq!(s.c.status().network_timeouts, 0);
        }
    }
}
#[test]
fn review_failed_base_bound_waits_for_lower_ack_after_rekey() {
    let mut s = Sim::new(Config {
        configured_max: u(1060),
        ..config()
    });
    s.start();
    let cap = s.transmit();
    s.deliver(cap, 100);
    for at in [1000, 17000, 33000] {
        s.step(at, Event::RealTraffic { accepted: false });
        assert_eq!(s.transmit().target, u(1060));
    }
    s.step(49000, Event::Tick);
    assert_eq!(s.c.status().upper, None);
    assert_eq!(s.c.status().confirmed, None);
    let old = s.accepted[3].1;
    s.step(
        49001,
        Event::SessionChanged {
            session: Some(2),
            epoch_nonce: [3; 16],
        },
    );
    s.step(50000, Event::Tick);
    let cap = s.transmit();
    s.deliver(cap, 50100);
    s.step(51000, Event::Tick);
    let floor = s.transmit();
    assert_eq!(floor.target, u(548));
    s.deliver(old, 51100);
    assert_eq!(s.c.status().upper, None);
    assert_eq!(s.c.status().confirmed, None);
    s.deliver(floor, 51200);
    assert_eq!(s.c.status().upper, Some(u(1059)));
    assert_eq!(
        s.c.status().upper_provenance,
        Provenance(Provenance::FAILED_CANDIDATE)
    );
    assert_eq!(s.c.status().confirmed, Some(u(548)));
    assert_eq!(s.c.status().network_timeouts, 3);
}
#[test]
fn review_new_path_clears_base_history_and_floor_retry_starts_new_cycle() {
    let mut s = Sim::new(config());
    s.start();
    let cap = s.transmit();
    s.deliver(cap, 100);
    for at in [1000, 17000] {
        s.step(at, Event::Tick);
        s.transmit();
    }
    s.step(33000, Event::Tick);
    s.step(
        33001,
        Event::PathChanged {
            path: 2,
            config: config(),
            epoch_nonce: [3; 16],
        },
    );
    s.step(34000, Event::Tick);
    let cap = s.transmit();
    s.deliver(cap, 34100);
    s.step(35000, Event::Tick);
    s.transmit();
    s.step(51000, Event::Tick);
    assert_eq!(s.c.status().network_timeouts, 3);
    assert_eq!(s.output.unwrap().target, u(1200));

    for restart in 0..3 {
        let cfg = Config {
            configured_max: u(548),
            ..config()
        };
        let mut s = Sim::new(cfg);
        s.start();
        let cap = s.transmit();
        s.deliver(cap, 100);
        for at in [1000, 17000, 33000] {
            s.step(at, Event::Tick);
            s.transmit();
        }
        s.step(49000, Event::Tick);
        assert_eq!(s.c.status().state, State::Error);
        let event = match restart {
            0 => Event::Activate {
                epoch_nonce: [3; 16],
            },
            1 => Event::SessionChanged {
                session: Some(2),
                epoch_nonce: [3; 16],
            },
            _ => Event::ProfileChanged {
                profile: 2,
                config: cfg,
                epoch_nonce: [3; 16],
            },
        };
        s.step(49001, event);
        s.step(65000, Event::Tick);
        let cap = s.transmit();
        s.deliver(cap, 65100);
        s.step(66000, Event::Tick);
        s.transmit();
        s.step(82000, Event::Tick);
        assert_eq!(s.c.status().network_timeouts, 4);
        assert_eq!(s.c.status().state, State::Base, "restart {}", restart);
        assert_eq!(s.output.unwrap().target, u(548));
    }
}

fn retained_candidate_after_failed_base(failures: u8) -> Sim {
    let mut s = Sim::new(config());
    s.establish();
    s.active();
    while s.c.status().candidate_failures < failures {
        let next = (s.now / 1000 + 1) * 1000;
        s.traffic(next);
        if s.c.status().candidate_failures == failures {
            break;
        }
        if s.output.is_some() {
            let p = s.transmit();
            if p.target <= u(1200) {
                s.deliver(p, next + 100);
            }
        }
        assert!(s.now < 60000);
    }
    let rekey = s.now + 1;
    s.step(
        rekey,
        Event::SessionChanged {
            session: Some(2),
            epoch_nonce: [3; 16],
        },
    );
    let cap_at = (rekey / 1000 + 1) * 1000;
    s.traffic(cap_at);
    let cap = s.transmit();
    s.deliver(cap, cap_at + 100);
    let base_at = cap_at + 1000;
    for at in [base_at, base_at + 16000, base_at + 32000] {
        s.traffic(at);
        assert_eq!(s.transmit().target, u(1200));
    }
    s.traffic(base_at + 48000);
    let floor = s.transmit();
    assert_eq!(floor.target, u(548));
    s.deliver(floor, base_at + 48100);
    assert_eq!(s.c.status().confirmed, Some(u(548)));
    assert_eq!(s.c.status().upper, Some(u(1199)));
    s
}
#[test]
fn review_round2_partial_candidate_respects_failed_base_upper() {
    let mut s = retained_candidate_after_failed_base(1);
    assert_eq!(s.now, 68100);
    s.traffic(69000);
    let p = s.output.unwrap();
    println!(
        "t={} target={} upper={} confirmed={} failures={}",
        s.now,
        p.target.get(),
        s.c.status().upper.unwrap().get(),
        s.c.status().confirmed.unwrap().get(),
        s.c.status().candidate_failures
    );
    assert!(
        p.target <= u(1199),
        "retained target bypasses failed-base upper"
    );
    assert_eq!(s.c.status().candidate_failures, 0);
}
#[test]
fn review_round2_fully_failed_candidate_cannot_relax_upper() {
    let mut s = retained_candidate_after_failed_base(3);
    let start = s.accepted.len();
    let next = (s.now / 1000 + 1) * 1000;
    s.traffic(next);
    let p = s.transmit();
    assert!(p.target <= u(1199));
    s.deliver(p, next + 100);
    println!(
        "after retained-failure processing upper={:?} confirmed={:?}",
        s.c.status().upper,
        s.c.status().confirmed
    );
    assert!(
        s.c.status().upper.unwrap() <= u(1199),
        "reconfirmation relaxed tighter upper"
    );
    while s.c.status().state != State::Complete {
        assert!(s.now < 200000);
        s.advance(1200, s.now + 1);
    }
    let raise = s.c.status().raise_deadline.unwrap().0;
    s.advance(1200, raise);
    let later = &s.accepted[start..];
    assert!(later
        .iter()
        .filter(|(at, _)| *at < raise)
        .all(|(_, p)| p.target <= u(1199)));
    assert!(later
        .iter()
        .any(|(at, p)| *at >= raise && p.target == u(1472)));
    assert_eq!(s.c.status().upper, None);
}
#[test]
fn review_round2_candidate_history_at_inclusive_upper_boundary() {
    for failures in [1, 3] {
        for upper in [1327, 1328, 1329] {
            let mut s = Sim::new(config());
            s.establish();
            s.active();
            loop {
                let next = (s.now / 1000 + 1) * 1000;
                s.traffic(next);
                if s.c.status().candidate_failures == failures
                    && s.accepted.last().unwrap().1.target == u(1328)
                {
                    break;
                }
                if s.output.is_some() {
                    let p = s.transmit();
                    if p.target <= u(1200) {
                        s.deliver(p, next + 100);
                    }
                }
                assert!(s.now < 160000);
            }
            let rekey = s.now + 1;
            s.step(
                rekey,
                Event::SessionChanged {
                    session: Some(2),
                    epoch_nonce: [3; 16],
                },
            );
            let cap_at = (rekey / 1000 + 1) * 1000;
            s.traffic(cap_at);
            let cap = s.transmit();
            s.deliver(cap, cap_at + 100);
            s.traffic(cap_at + 1000);
            let base = s.transmit();
            s.deliver(base, cap_at + 1100);
            // Isolate inclusive-bound selection; the two other tests install the tighter
            // failed-base bound using only public events and matching lower evidence.
            super::controller::set_test_upper(&mut s.c, u(upper));
            s.traffic(cap_at + 2000);
            let target = s.output.unwrap().target;
            assert!(
                target <= u(upper),
                "candidate exceeds inclusive upper {}",
                upper
            );
            if upper >= 1328 {
                assert_eq!(s.c.status().candidate_failures, failures);
                if failures == 1 {
                    assert_eq!(target, u(1328));
                } else {
                    assert_eq!(target, u(1200));
                    let reconfirm = s.transmit();
                    // Also exercise a tighter ceiling at evidence processing, so the
                    // reconfirmation branch itself cannot relax an existing upper.
                    let expected = if upper == 1329 { 1300 } else { 1327 };
                    if upper == 1329 {
                        super::controller::set_test_upper(&mut s.c, u(expected));
                    }
                    s.deliver(reconfirm, cap_at + 2100);
                    assert_eq!(s.c.status().upper, Some(u(expected)));
                    assert_eq!(s.c.status().candidate_failures, 0);
                }
            } else {
                assert_ne!(target, u(1328));
                assert_eq!(s.c.status().candidate_failures, 0);
            }
        }
    }
}

// ---- Independent-review regressions (F1-F9) ----

/// F1: established U1472, then a permanent same-path decrease to `ceiling` with active traffic.
fn external_review_decrease(ceiling: u32, expected: u32) {
    let mut s = Sim::new(config());
    s.establish();
    s.active();
    s.advance(1472, 3000);
    let before = s.c.status();
    assert_eq!(before.confirmed, Some(u(1472)));
    assert_eq!(before.state, State::Complete);
    assert_eq!(before.hard_max, u(1472));
    let raise = before
        .raise_deadline
        .expect("completed search schedules a raise")
        .0;
    let drop_at = s.now;
    assert!(raise <= drop_at + 660000);
    while s.c.status().operational.is_some_and(|v| v.get() > ceiling) {
        s.advance(ceiling, s.now + 1);
        assert!(s.now - drop_at <= 82000, "no clamp within 82 s of the drop");
    }
    let clamp_at = s.now;
    // Fresh lower revalidation; the expired U1472 confirmation cannot satisfy the new size.
    while s.c.status().confirmed.is_none() {
        s.advance(ceiling, s.now + 1);
        assert!(s.now <= clamp_at + 5000, "no fresh lower revalidation");
    }
    let revalidated_at = s.now;
    assert_eq!(s.c.status().confirmed, Some(u(1200)));
    assert_eq!(s.c.status().raise_deadline, Some(MonotonicMillis(raise)));
    // Raise wait is accounted separately; then the width<=512 budget applies.
    let horizon = raise + 37 * (16000 + 1000 + 100);
    loop {
        s.advance(ceiling, s.now + 1);
        let st = s.c.status();
        assert_eq!(
            st.upward_suspended_until, None,
            "spurious suspension at {}",
            s.now
        );
        assert_ne!(st.reason, Reason::ContradictorySizes, "at {}", s.now);
        let confirmed = st
            .confirmed
            .unwrap_or_else(|| panic!("valid lower confirmation lost at {}", s.now));
        assert!(confirmed.get() <= ceiling);
        assert_eq!(st.hard_max, u(1472));
        if s.now >= raise && st.state == State::Complete && ceiling - confirmed.get() < 8 {
            break;
        }
        assert!(
            s.now <= horizon,
            "no convergence by raise + budget ({})",
            horizon
        );
    }
    let sends = s.accepted.iter().filter(|(at, _)| *at >= raise).count();
    println!(
        "decrease 1472->{ceiling}: drop_at={drop_at} clamp_at={clamp_at} revalidated_at={revalidated_at} raise={raise} complete_at={} sends_after_raise={sends} elapsed_after_raise={}",
        s.now,
        s.now - raise
    );
    assert!(sends <= 37);
    assert_eq!(s.c.status().confirmed, Some(u(expected)));
}
#[test]
fn external_review_f1_decrease_to_1252_converges_without_suspension() {
    external_review_decrease(1252, 1248);
}
#[test]
fn external_review_f1_decrease_to_1392_converges_without_suspension() {
    external_review_decrease(1392, 1392);
}
#[test]
fn external_review_f1_rekey_then_monotone_decrease_is_not_repeated() {
    // The former repeated_contradictions_recover_to_base trace: fresh U1472, rekey, and a
    // single monotone decrease to U1336. At most one cycle overlaps the larger evidence.
    let mut s = Sim::new(config());
    fresh_large_then_rekey(&mut s);
    while !(s.c.status().state == State::Complete
        && s.c.status().confirmed.is_some_and(|c| c.get() > 1328))
    {
        s.advance(1336, s.now + 1);
        assert!(s.now < 400000, "single decrease did not converge");
        assert_eq!(s.c.status().upward_suspended_until, None, "at {}", s.now);
        assert_ne!(s.c.status().reason, Reason::ContradictorySizes);
    }
    assert_eq!(s.c.status().confirmed, Some(u(1336)));
    assert!(super::controller::test_contradictions(&s.c) <= 1);
}
/// F1 boundary: a same-path base cycle whose first accepted attempt is `offset` ms before the
/// larger evidence's own expiry, so its third loss completes well after that expiry. Lower
/// ACKs keep renewing the lease in between.
fn external_review_comparator_boundary(offset: u64) -> u8 {
    let mut s = Sim::new(config());
    s.establish();
    s.active();
    s.advance(1472, 3000);
    let old_large = s.accepted.last().unwrap().1;
    assert_eq!(old_large.target, u(1472));
    let larger_expiry = s.c.status().evidence_expiry.unwrap().0;
    s.step(
        3500,
        Event::SessionChanged {
            session: Some(2),
            epoch_nonce: [3; 16],
        },
    );
    s.advance(1200, larger_expiry - 10000);
    // Smaller ACKs renewed the lease well beyond the larger evidence.
    assert_eq!(s.c.status().confirmed, Some(u(1200)));
    assert!(s.c.status().evidence_expiry.unwrap().0 > larger_expiry + 16000);
    // A stale larger receipt cannot revive anything.
    let before = s.c.status();
    s.deliver(old_large, s.now);
    assert_eq!(s.c.status(), before);
    let w = s.now;
    s.step(
        w + 1,
        Event::SessionChanged {
            session: Some(3),
            epoch_nonce: [4; 16],
        },
    );
    s.step(w + 1000, Event::Tick);
    let cap = s.transmit();
    s.deliver(cap, w + 1100);
    s.step(w + 2100, Event::Tick);
    let base = s.output.take().unwrap();
    assert_eq!(base.target, u(1200));
    serialize(&mut s.c, base, w + 2100);
    let accepted = larger_expiry - offset;
    assert!(accepted < w + 2100 + 16000);
    s.step(
        accepted,
        Event::Sent {
            binding: base.binding,
            handle: base.handle,
            bytes: 1200,
            accepted_at: MonotonicMillis(accepted),
        },
    );
    s.accepted.push((accepted, base));
    while s.c.status().confirmed != Some(u(548)) {
        s.advance(548, s.now + 1);
        assert!(s.now < accepted + 200000, "base/floor cycle did not finish");
    }
    let base_attempts = s
        .accepted
        .iter()
        .filter(|(at, p)| *at >= accepted && p.target == u(1200))
        .count();
    assert!(base_attempts >= 3);
    super::controller::test_contradictions(&s.c)
}
#[test]
fn external_review_f1_comparator_expiry_boundary() {
    assert_eq!(
        external_review_comparator_boundary(1),
        0,
        "a cycle begun before expiry but completed after it is not contradictory"
    );
    assert_eq!(
        external_review_comparator_boundary(0),
        0,
        "a cycle starting exactly at the larger evidence's expiry is not contradictory"
    );
}
#[test]
fn external_review_f1_incompatible_changes_invalidate_comparator() {
    for kind in 0..2 {
        let mut s = Sim::new(config());
        s.establish();
        s.active();
        s.advance(1472, 3000);
        let e = if kind == 0 {
            Event::ProfileChanged {
                profile: 2,
                config: config(),
                epoch_nonce: [3; 16],
            }
        } else {
            Event::PathChanged {
                path: 2,
                config: config(),
                epoch_nonce: [3; 16],
            }
        };
        s.step(3500, e);
        // Collapse to U548 right after the change; nothing remains to contradict.
        s.advance(548, 300000);
        assert_eq!(s.c.status().upward_suspended_until, None, "kind {kind}");
        assert_ne!(s.c.status().reason, Reason::ContradictorySizes);
        assert_eq!(super::controller::test_contradictions(&s.c), 0);
        assert!(s.c.status().confirmed.is_some_and(|c| c.get() <= 548));
    }
}

/// F2: fails `cycles` capability cycles, restarting each at exactly its retry deadline.
fn external_review_backoff(cycles: usize) -> (Sim, u64, u64) {
    let delays = [16000u64, 32000, 64000, 128000, 256000, 600000, 600000];
    let mut s = Sim::new(config());
    s.start();
    for (cycle, &delay) in delays.iter().enumerate().take(cycles) {
        for attempt in 0..3 {
            if attempt > 0 {
                s.step(s.now + 16000, Event::Tick);
            }
            assert_eq!(s.transmit().kind, RequestKind::Capability);
        }
        s.step(s.now + 16000, Event::Tick);
        let failed = s.now;
        let st = s.c.status();
        assert_eq!(st.state, State::Error);
        assert_eq!(st.reason, Reason::CapabilityUnconfirmed);
        assert_eq!(
            st.retry_deadline,
            Some(MonotonicMillis(failed + delay)),
            "backoff step {cycle}"
        );
        if cycle + 1 == cycles {
            return (s, failed, delay);
        }
        s.step(
            failed + delay,
            Event::Activate {
                epoch_nonce: [cycle as u8 + 3; 16],
            },
        );
        assert!(s.output.is_some());
    }
    unreachable!()
}
/// Completes a capability then base exchange from the currently emitted CAP_REQ.
fn external_review_complete_activation(s: &mut Sim, deadline: u64) {
    let cap = s.transmit();
    assert_eq!(cap.kind, RequestKind::Capability);
    let at = s.now;
    s.deliver(cap, at + 100);
    s.step(at + 1000, Event::Tick);
    let base = s.transmit();
    assert_eq!(base.target, u(1200));
    s.deliver(base, at + 1100);
    assert!(at + 1100 < deadline);
    let st = s.c.status();
    assert_eq!(st.confirmed, Some(u(1200)));
    assert_eq!(st.retry_deadline, None);
    assert_eq!(st.activation_deadline, None);
    assert!(st.readiness_deadline.is_some());
}
#[test]
fn external_review_f2_each_backoff_step_queues_early_activation() {
    for (cycles, delay) in [
        (1usize, 16000u64),
        (2, 32000),
        (3, 64000),
        (4, 128000),
        (5, 256000),
        (6, 600000),
        (7, 600000),
    ] {
        let (mut s, failed, actual) = external_review_backoff(cycles);
        assert_eq!(actual, delay);
        let retry = failed + delay;
        let a = s.step(
            failed + 1,
            Event::Activate {
                epoch_nonce: [40; 16],
            },
        );
        assert!(a.error.is_none());
        assert!(a.probe.is_none());
        let st = s.c.status();
        assert_eq!(st.retry_deadline, Some(MonotonicMillis(retry)));
        assert_eq!(
            st.activation_deadline,
            Some(MonotonicMillis(retry + 144000))
        );
        if delay > 16000 {
            s.step(retry - 1000, Event::Tick);
        }
        s.step(retry - 1, Event::Tick);
        assert!(
            s.output.is_none(),
            "no request before retry, step {}",
            cycles
        );
        s.step(retry, Event::Tick);
        let p = s.output.expect("request becomes possible at retry");
        assert_eq!(p.id.epoch_nonce, [40; 16]);
        external_review_complete_activation(&mut s, retry + 144000);
    }
}
#[test]
fn external_review_f2_starving_steps_admit_queued_activation() {
    for cycles in [5usize, 6] {
        // Early, just before and exactly at retry: one fixed anchor at the retry deadline.
        for early in [1u64, 2, 3] {
            let (mut s, failed, delay) = external_review_backoff(cycles);
            let retry = failed + delay;
            let at = match early {
                1 => failed + 1,
                2 => retry - 1,
                _ => retry,
            };
            s.step(
                at,
                Event::Activate {
                    epoch_nonce: [40; 16],
                },
            );
            assert_eq!(
                s.c.status().activation_deadline,
                Some(MonotonicMillis(retry + 144000))
            );
            assert_eq!(s.c.status().retry_deadline, Some(MonotonicMillis(retry)));
            if at < retry {
                assert!(s.output.is_none());
                s.step(retry, Event::Tick);
            }
            assert!(s.output.is_some());
            external_review_complete_activation(&mut s, retry + 144000);
        }
        // A late Activate anchors at its own processing time.
        let (mut s, failed, delay) = external_review_backoff(cycles);
        let retry = failed + delay;
        s.step(
            retry + 5000,
            Event::Activate {
                epoch_nonce: [40; 16],
            },
        );
        assert_eq!(
            s.c.status().activation_deadline,
            Some(MonotonicMillis(retry + 149000))
        );
        assert!(s.output.is_some());

        // Delayed local processing after eligibility consumes the fixed budget; failed
        // eligible cycles keep the intended outage progression.
        let (mut s, failed, delay) = external_review_backoff(cycles);
        let retry = failed + delay;
        s.step(
            failed + 1,
            Event::Activate {
                epoch_nonce: [40; 16],
            },
        );
        s.step(retry + 20000, Event::Tick);
        assert!(s.output.is_some());
        assert_eq!(
            s.c.status().activation_deadline,
            Some(MonotonicMillis(retry + 144000))
        );
        for attempt in 0..3 {
            if attempt > 0 {
                s.step(s.now + 16000, Event::Tick);
            }
            s.transmit();
        }
        s.step(s.now + 16000, Event::Tick);
        assert_eq!(s.c.status().reason, Reason::CapabilityUnconfirmed);
        assert_eq!(
            s.c.status().retry_deadline,
            Some(MonotonicMillis(s.now + 600000))
        );

        // Scheduling delay up to the fixed deadline: expiry first, no network loss, and
        // a late completion/ACK cannot revive it.
        let (mut s, failed, delay) = external_review_backoff(cycles);
        let retry = failed + delay;
        s.step(
            failed + 1,
            Event::Activate {
                epoch_nonce: [40; 16],
            },
        );
        s.step(retry + 140000, Event::Tick);
        let p = s.output.take().unwrap();
        serialize(&mut s.c, p, retry + 140000);
        send(&mut s.c, p, retry + 143000);
        let losses = s.c.status().network_timeouts;
        let a = s.step(
            retry + 144000,
            Event::Capability(CapabilityConfirmed::new(
                rec(p, retry + 144000),
                [2; 16],
                1,
                u(1472),
            )),
        );
        assert_eq!(a.cancellation.unwrap().handle, p.handle);
        let st = s.c.status();
        assert_eq!(st.reason, Reason::ActivationExpired);
        assert_eq!(st.state, State::Error);
        assert_eq!(st.capability, CapabilityOutcome::Pending);
        assert_eq!(st.network_timeouts, losses);
        assert_eq!(st.retry_deadline, Some(MonotonicMillis(retry + 744000)));
        s.step(
            retry + 145000,
            Event::Capability(CapabilityConfirmed::new(
                rec(p, retry + 143500),
                [2; 16],
                1,
                u(1472),
            )),
        );
        assert_eq!(s.c.status().capability, CapabilityOutcome::Pending);
        assert!(s.output.is_none());
    }
}
#[test]
fn external_review_f2_queued_demand_cannot_be_refreshed() {
    let (mut s, failed, delay) = external_review_backoff(6);
    let retry = failed + delay;
    s.step(
        failed + 1,
        Event::Activate {
            epoch_nonce: [40; 16],
        },
    );
    let deadline = s.c.status().activation_deadline;
    assert_eq!(deadline, Some(MonotonicMillis(retry + 144000)));
    let mut serial = s.c.status().binding.session;
    for (i, at) in ((failed + 1000)..retry).step_by(37000).enumerate() {
        let e = match i % 4 {
            0 => Event::Activate {
                epoch_nonce: [41; 16],
            },
            1 => Event::RealTraffic { accepted: false },
            2 => {
                serial += 1;
                Event::SessionChanged {
                    session: Some(serial),
                    epoch_nonce: [serial as u8 + 60; 16],
                }
            }
            _ => Event::Tick,
        };
        let a = s.step(at, e);
        assert!(a.error.is_none(), "event {}", i);
        assert!(s.output.is_none());
        let st = s.c.status();
        assert_eq!(st.activation_deadline, deadline);
        assert_eq!(st.retry_deadline, Some(MonotonicMillis(retry)));
    }
    s.step(retry, Event::Tick);
    let p = s.output.unwrap();
    assert_ne!(
        p.id.epoch_nonce, [41; 16],
        "duplicate Activate consumed a nonce"
    );
    // A competing Activate during the live demand is still ignored.
    s.step(
        retry + 1,
        Event::Activate {
            epoch_nonce: [42; 16],
        },
    );
    assert_eq!(s.c.status().activation_deadline, deadline);
    external_review_complete_activation(&mut s, retry + 144000);
}
#[test]
fn external_review_f2_session_arrival_and_quiescent_cases() {
    for after_retry in [false, true] {
        let (mut s, failed, delay) = external_review_backoff(5);
        let retry = failed + delay;
        // Session loss is itself a permitted restart, queued without a usable session.
        s.step(
            failed + 1,
            Event::SessionChanged {
                session: None,
                epoch_nonce: [50; 16],
            },
        );
        assert_eq!(s.c.status().activation_deadline, None);
        assert_eq!(s.c.status().retry_deadline, Some(MonotonicMillis(retry)));
        assert!(s.output.is_none());
        let arrival = if after_retry {
            retry + 7000
        } else {
            retry - 7000
        };
        s.step(
            arrival,
            Event::SessionChanged {
                session: Some(9),
                epoch_nonce: [51; 16],
            },
        );
        let anchor = arrival.max(retry);
        assert_eq!(
            s.c.status().activation_deadline,
            Some(MonotonicMillis(anchor + 144000))
        );
        assert_eq!(s.output.is_some(), after_retry);
        s.step(anchor, Event::Tick);
        assert!(s.output.is_some());
        external_review_complete_activation(&mut s, anchor + 144000);
    }
    // Disabled stays quiescent.
    let mut s = Sim::new(Config::default());
    s.start();
    let a = s.step(
        1000,
        Event::Activate {
            epoch_nonce: [40; 16],
        },
    );
    assert!(a.probe.is_none());
    assert_eq!(s.c.status().activation_deadline, None);
    assert_eq!(s.c.status().state, State::Disabled);
    assert_eq!(s.c.next_deadline(), None);
    // Checked overflow of the anchored deadline is unavailable, not wrapped.
    let start = u64::MAX - 200000;
    let mut s = Sim::new(config());
    s.step(
        start,
        Event::SessionChanged {
            session: Some(1),
            epoch_nonce: [1; 16],
        },
    );
    for attempt in 0..3 {
        if attempt > 0 {
            s.step(s.now + 16000, Event::Tick);
        }
        s.transmit();
    }
    s.step(s.now + 16000, Event::Tick);
    let retry = s.c.status().retry_deadline.unwrap().0;
    assert_eq!(retry, start + 64000);
    let a = s.step(
        s.now + 1,
        Event::Activate {
            epoch_nonce: [40; 16],
        },
    );
    assert_eq!(a.error, Some(EventError::TimeOverflow));
    assert_eq!(s.c.status().state, State::Error);
    assert_eq!(s.c.status().operational, None);
    assert!(s.output.is_none());
}

#[test]
fn external_review_f4_local_bound_keeps_pending_capability() {
    let mut s = Sim::new(config());
    s.start();
    s.transmit();
    s.step(16000, Event::Tick);
    s.transmit();
    s.step(32000, Event::Tick);
    assert_eq!(s.c.status().network_timeouts, 2);
    assert!(s.output.is_some());
    let binding = s.c.status().binding;
    s.step(
        32001,
        Event::LocalBound {
            binding,
            maximum: u(1400),
        },
    );
    let st = s.c.status();
    assert_eq!(st.state, State::Capability);
    assert_eq!(st.capability, CapabilityOutcome::Pending);
    assert_eq!(st.hard_max, u(1400));
    assert_eq!(st.operational, Some(u(1200)));
    assert_eq!(st.confirmed, None);
    assert_eq!(st.network_timeouts, 2);
    assert_eq!(st.retry_deadline, None);
    s.step(33000, Event::Tick);
    let cap = s.transmit();
    assert_eq!(cap.kind, RequestKind::Capability);
    // The bound did not grant extra capability attempts.
    s.step(49000, Event::Tick);
    let st = s.c.status();
    assert_eq!(st.network_timeouts, 3);
    assert_eq!(st.capability, CapabilityOutcome::Unconfirmed);
    assert_eq!(st.reason, Reason::CapabilityUnconfirmed);
}
#[test]
fn external_review_f4_local_bound_preserves_terminal_cause() {
    // (config, expected terminal state, cause, operational)
    let cases = [
        (config(), State::Error, Reason::CapabilityUnconfirmed, None),
        (
            Config {
                policy: Policy::Preferred,
                fallback: Some(u(1000)),
                ..config()
            },
            State::LocalFallback,
            Reason::CapabilityUnconfirmed,
            Some(u(1000)),
        ),
    ];
    for (cfg, state, reason, op) in cases {
        let mut s = Sim::new(cfg);
        s.start();
        for attempt in 0..3 {
            if attempt > 0 {
                s.step(s.now + 16000, Event::Tick);
            }
            s.transmit();
        }
        s.step(48000, Event::Tick);
        let before = s.c.status();
        assert_eq!(
            (before.state, before.reason, before.operational),
            (state, reason, op)
        );
        let retry = before.retry_deadline;
        assert_eq!(retry, Some(MonotonicMillis(64000)));
        let binding = before.binding;
        let a = s.step(
            48001,
            Event::LocalBound {
                binding,
                maximum: u(900),
            },
        );
        let st = s.c.status();
        assert_eq!(st.state, state);
        assert_eq!(st.reason, reason, "terminal cause rewritten");
        assert_eq!(st.retry_deadline, retry);
        assert_eq!(st.network_timeouts, 3);
        assert_eq!(st.confirmed, None);
        assert_eq!(st.operational, op.map(|v| v.min(u(900))));
        assert!(a.probe.is_none());
        assert_eq!(a.budget.is_some(), op.is_some());
        // A newly impossible bound is a new fatal configuration outcome without a retry change.
        let a = s.step(
            48002,
            Event::LocalBound {
                binding,
                maximum: u(500),
            },
        );
        let st = s.c.status();
        assert_eq!(st.state, State::Error);
        assert_eq!(st.reason, Reason::BootstrapProfileTooLarge);
        assert_eq!(st.operational, None);
        assert_eq!(st.tier, Tier::None);
        assert_eq!(st.retry_deadline, retry);
        assert!(a.probe.is_none());
        // Outage accounting was not advanced by the bound updates.
        s.step(
            64000,
            Event::Activate {
                epoch_nonce: [3; 16],
            },
        );
        assert!(s.output.is_none());
        assert_eq!(s.c.status().reason, Reason::BootstrapProfileTooLarge);
    }
    // Preferred configured-L and unqualified fallback keep their cause and accounting.
    for unqualified in [false, true] {
        let mut cfg = Config {
            policy: Policy::Preferred,
            fallback: Some(u(1000)),
            ..config()
        };
        let reason = if unqualified {
            cfg.qualification.direct_udp = false;
            Reason::TransportNotQualified
        } else {
            cfg.tier = Tier::L;
            Reason::Config
        };
        let mut s = Sim::new(cfg);
        s.start();
        let st = s.c.status();
        assert_eq!((st.state, st.reason), (State::LocalFallback, reason));
        let retry = st.retry_deadline;
        let binding = st.binding;
        for (at, maximum) in [(1000, 1100), (2000, 900), (3000, 900)] {
            s.step(
                at,
                Event::LocalBound {
                    binding,
                    maximum: u(maximum),
                },
            );
            let st = s.c.status();
            assert_eq!(st.state, State::LocalFallback);
            assert_eq!(st.tier, Tier::L);
            assert_eq!(st.reason, reason);
            assert_eq!(st.retry_deadline, retry, "bound counted as a failed cycle");
            assert_eq!(st.operational, Some(u(maximum.min(1000))));
            assert!(s.output.is_none());
        }
    }
}
#[test]
fn external_review_f4_local_bound_combined_actions() {
    let mut s = Sim::new(config());
    s.establish();
    s.active();
    s.step(2000, Event::RealTraffic { accepted: true });
    let large = s.transmit();
    let losses = s.c.status().network_timeouts;
    let binding = s.c.status().binding;
    let a = s.step(
        3000,
        Event::LocalBound {
            binding,
            maximum: u(1100),
        },
    );
    assert_eq!(a.cancellation.unwrap().handle, large.handle);
    assert_eq!(a.cancellation.unwrap().reason, Reason::LocalBound);
    assert_eq!(a.budget.unwrap().operational, Some(u(1100)));
    assert!(a.status.is_some());
    assert!(a.len() <= 4);
    if let Some(p) = a.probe {
        assert!(p.target <= u(1100));
    }
    let st = s.c.status();
    assert_eq!(st.state, State::Recovery);
    assert_eq!(st.reason, Reason::LocalBound);
    assert_eq!(st.confirmed, None);
    assert_eq!(st.network_timeouts, losses);
    assert_eq!(st.retry_deadline, None);
    // Stale completion/ACK of the canceled probe has no effect.
    send(&mut s.c, large, 3000);
    s.deliver(large, 3100);
    assert_eq!(s.c.status().confirmed, None);
    // Disabled controllers only record the bound.
    let mut s = Sim::new(Config::default());
    s.start();
    let binding = s.c.status().binding;
    let a = s.step(
        1000,
        Event::LocalBound {
            binding,
            maximum: u(1000),
        },
    );
    assert!(a.probe.is_none());
    assert_eq!(s.c.status().state, State::Disabled);
    assert_eq!(s.c.status().operational, None);
}

/// F5: established U1200 with a U1472 candidate. `held` chooses the local acceptance time of
/// each candidate attempt from (attempt index, request time, current lease due); `None` leaves
/// it serialized but unsent. Lower probes are acknowledged after 100 ms.
fn external_review_candidate_trace(
    mut held: impl FnMut(u8, u64, u64) -> Option<u64>,
    stop: impl Fn(&Sim) -> bool,
) -> Sim {
    let mut s = Sim::new(config());
    s.establish();
    s.active();
    let mut index = 0u8;
    let mut network_deadline = None;
    while !stop(&s) {
        // One-second ticks, plus a timely tick at a candidate's exact network deadline.
        let tick = (s.now / 1000 + 1) * 1000;
        let at = match network_deadline {
            Some(d) if d > s.now && d < tick => d,
            _ => tick,
        };
        s.traffic(at);
        if stop(&s) {
            break;
        }
        let Some(p) = s.output else { continue };
        if p.target == u(1472) {
            let due = s.c.status().confirmation_due.unwrap().0;
            s.output = None;
            serialize(&mut s.c, p, at);
            if let Some(accepted) = held(index, at, due) {
                assert!(accepted >= at && accepted < at + 16000);
                s.step(
                    accepted,
                    Event::Sent {
                        binding: p.binding,
                        handle: p.handle,
                        bytes: 1472,
                        accepted_at: MonotonicMillis(accepted),
                    },
                );
                s.accepted.push((accepted, p));
                network_deadline = Some(accepted + 16000);
            }
            index += 1;
        } else {
            let p = s.transmit();
            s.deliver(p, at + 100);
        }
        assert!(s.now < 200000);
    }
    s
}
/// The third U1472 attempt's network deadline is exactly the renewed confirmation due.
fn external_review_third_loss_at_due() -> Sim {
    let s = external_review_candidate_trace(
        |i, at, due| Some(if i == 2 { due - 16000 } else { at }),
        |s| s.c.status().candidate_failures == 3,
    );
    assert_eq!(
        s.c.status().confirmation_due,
        Some(MonotonicMillis(s.now)),
        "third loss coincides with maintenance"
    );
    assert_eq!(s.output.expect("maintenance follows").target, u(1200));
    s
}
#[test]
fn external_review_f5_coincident_third_loss_and_maintenance() {
    for tighter in [false, true] {
        let mut s = external_review_third_loss_at_due();
        let third = s.now;
        let stale = s
            .accepted
            .iter()
            .rev()
            .find(|(_, p)| p.target == u(1200))
            .unwrap()
            .1;
        if tighter {
            super::controller::set_test_upper(&mut s.c, u(1300));
        }
        let p = s.transmit();
        // A lower receipt predating the third loss cannot discharge the completed history.
        s.deliver(stale, s.now + 50);
        assert_eq!(s.c.status().candidate_failures, 3);
        s.deliver(p, s.now + 100);
        let st = s.c.status();
        assert_eq!(st.candidate_failures, 0);
        assert_eq!(st.upper, Some(u(if tighter { 1300 } else { 1471 })));
        assert_eq!(st.confirmed, Some(u(1200)));
        while s.output.is_none() {
            s.traffic((s.now / 1000 + 1) * 1000);
        }
        let next = s.output.unwrap();
        assert!(
            next.target > u(1200),
            "duplicate lower round trip {:?}",
            next.target
        );
        assert_eq!(
            s.accepted
                .iter()
                .filter(|(at, p)| *at >= third && p.target == u(1200))
                .count(),
            1
        );
    }
}
#[test]
fn external_review_f5_partial_history_and_lower_failure() {
    // One failure: the second attempt is still unaccepted at due and is canceled.
    let mut s = external_review_candidate_trace(
        |i, at, _| if i == 0 { Some(at) } else { None },
        |s| s.c.status().candidate_failures == 1 && s.output.is_some_and(|p| p.target == u(1200)),
    );
    let p = s.transmit();
    s.deliver(p, s.now + 100);
    assert_eq!(s.c.status().candidate_failures, 1);
    assert_eq!(s.c.status().upper, None);
    s.traffic((s.now / 1000 + 1) * 1000);
    assert_eq!(s.output.unwrap().target, u(1472));
    // Two failures before maintenance.
    let mut s = external_review_candidate_trace(
        |_, at, _| Some(at),
        |s| s.c.status().candidate_failures == 2 && s.output.is_some_and(|p| p.target == u(1200)),
    );
    let p = s.transmit();
    s.deliver(p, s.now + 100);
    assert_eq!(s.c.status().candidate_failures, 2);
    assert_eq!(s.c.status().upper, None);
    s.traffic((s.now / 1000 + 1) * 1000);
    assert_eq!(s.output.unwrap().target, u(1472));
    // Third loss at due; the lower probe is lost (its ACK arrives at the network deadline),
    // then an early ACK of the next attempt applies only after its matching Sent.
    let mut s = external_review_third_loss_at_due();
    let lower = s.transmit();
    let deadline = s.now + 16000;
    s.step(deadline, Event::Tick);
    s.deliver(lower, deadline);
    assert_eq!(s.c.status().candidate_failures, 3);
    assert_eq!(s.c.status().upper, None);
    assert_eq!(s.c.status().confirmed, Some(u(1200)));
    let again = s.output.take().unwrap();
    assert_eq!(again.target, u(1200));
    let at = s.now;
    serialize(&mut s.c, again, at);
    s.deliver(again, at + 10);
    assert_eq!(s.c.status().upper, None);
    event(
        &mut s.c,
        at + 20,
        Event::Sent {
            binding: again.binding,
            handle: again.handle,
            bytes: 1200,
            accepted_at: MonotonicMillis(at + 5),
        },
    );
    assert_eq!(s.c.status().candidate_failures, 0);
    assert_eq!(s.c.status().upper, Some(u(1471)));
}

#[test]
fn external_review_f6_terminal_retry_is_a_wakeup_only() {
    for preferred in [false, true] {
        let cfg = if preferred {
            Config {
                policy: Policy::Preferred,
                fallback: Some(u(1000)),
                ..config()
            }
        } else {
            config()
        };
        let mut s = Sim::new(cfg);
        s.start();
        for attempt in 0..3 {
            if attempt > 0 {
                s.step(s.now + 16000, Event::Tick);
            }
            s.transmit();
        }
        s.step(48000, Event::Tick);
        let state = s.c.status().state;
        assert!(matches!(state, State::Error | State::LocalFallback));
        let retry = MonotonicMillis(64000);
        assert_eq!(s.c.next_deadline(), Some(retry));
        assert_eq!(s.c.status().next_deadline, Some(retry));
        s.step(63999, Event::Tick);
        assert_eq!(s.c.next_deadline(), Some(retry));
        for at in [64000, 64000, 70000] {
            s.step(at, Event::Tick);
            assert_eq!(s.c.next_deadline(), None);
            assert_eq!(s.c.status().next_deadline, None);
            assert!(s.output.is_none(), "retry restarted discovery");
            assert_eq!(s.c.status().state, state);
        }
    }
    // No-retry terminal and disabled states report no wake-up.
    let s = Sim::new(Config {
        policy: Policy::Preferred,
        tier: Tier::L,
        fallback: Some(u(1000)),
        ..config()
    });
    assert_eq!(s.c.status().state, State::LocalFallback);
    assert_eq!(s.c.status().retry_deadline, None);
    assert_eq!(s.c.next_deadline(), None);
    let mut c = Controller::new(config(), [1; 16]).unwrap();
    session(&mut c, u64::MAX - 1, 1);
    assert_eq!(c.status().state, State::Error);
    assert_eq!(c.status().retry_deadline, None);
    assert_eq!(c.next_deadline(), None);
    assert_eq!(Sim::new(Config::default()).c.next_deadline(), None);
    // A queued demand (F2) is not terminal and proceeds at retry.
    let (mut s, failed, delay) = external_review_backoff(5);
    s.step(
        failed + 1,
        Event::Activate {
            epoch_nonce: [40; 16],
        },
    );
    assert_eq!(s.c.next_deadline(), Some(MonotonicMillis(failed + delay)));
    s.step(failed + delay, Event::Tick);
    assert!(s.output.is_some());
}

#[test]
fn external_review_f7_persistent_refusal_is_bounded_local_pressure() {
    // Activation: every request is refused locally until the fixed demand deadline.
    let mut s = Sim::new(config());
    s.start();
    let mut requests: Vec<(u64, ProbeRequest)> = Vec::new();
    for at in (0..=150000).step_by(1000) {
        if at > 0 {
            s.step(at, Event::Tick);
        }
        if let Some(p) = s.output.take() {
            requests.push((at, p));
            serialize(&mut s.c, p, at);
            let a = event(
                &mut s.c,
                at,
                Event::LocalFailure {
                    binding: p.binding,
                    handle: p.handle,
                    failure: LocalFailure::Refused,
                },
            );
            assert_eq!(a.cancellation.unwrap().handle, p.handle);
            // The refused identity is terminal: stale completion and ACK do nothing.
            send(&mut s.c, p, at);
            event(
                &mut s.c,
                at,
                Event::Capability(CapabilityConfirmed::new(rec(p, at), [2; 16], 1, u(1472))),
            );
            assert_eq!(s.c.status().capability, CapabilityOutcome::Pending);
            assert_eq!(s.c.status().accepted_attempts, 0);
        }
        let st = s.c.status();
        assert_eq!(st.network_timeouts, 0);
        assert_eq!(st.confirmed, None);
        assert_eq!(st.upper, None);
    }
    assert!(!requests.is_empty() && requests.len() <= 144);
    assert!(requests.iter().all(|(at, _)| *at < 144000));
    for pair in requests.windows(2) {
        assert!(pair[1].0 - pair[0].0 >= 1000);
        assert!(pair[1].1.handle.0 > pair[0].1.handle.0);
        assert!(pair[1].1.id.sequence > pair[0].1.id.sequence);
    }
    let st = s.c.status();
    assert_eq!(st.state, State::Error);
    assert_eq!(st.reason, Reason::ActivationExpired);
    assert_eq!(st.operational, None);
    // Established evidence: refusal never becomes a path-size failure; the lease clamps.
    let mut s = Sim::new(config());
    s.establish();
    s.active();
    s.advance(1472, 3000);
    let expiry = s.c.status().evidence_expiry.unwrap().0;
    let losses = s.c.status().network_timeouts;
    let mut last = 0;
    let mut at = s.now;
    let mut refused = 0;
    while at < expiry + 5000 {
        at += 1000;
        s.traffic(at);
        if let Some(p) = s.output.take() {
            assert!(at - last >= 1000);
            last = at;
            refused += 1;
            event(
                &mut s.c,
                at,
                Event::LocalFailure {
                    binding: p.binding,
                    handle: p.handle,
                    failure: LocalFailure::Refused,
                },
            );
        }
        let st = s.c.status();
        assert_eq!(st.network_timeouts, losses);
        assert_eq!(st.candidate_failures, 0);
        assert_eq!(st.upper, None);
        if at < expiry {
            assert_eq!(st.confirmed, Some(u(1472)));
        } else {
            assert_eq!(st.confirmed, None);
            assert_eq!(st.reason, Reason::ConfirmationDeferred);
            assert!(st.operational.unwrap() <= u(1200));
        }
    }
    assert!(refused > 0);
}

/// F8: CAP losses at 0/16 s, CAP success at 32 s, then six base/floor attempts each locally
/// accepted `delays[i]` after its request; nothing after the capability is acknowledged.
fn external_review_floor_timeline(cfg: Config, delays: [u64; 6]) -> (Sim, Vec<ProbeRequest>) {
    let mut s = Sim::new(cfg);
    s.start();
    s.transmit();
    s.step(16000, Event::Tick);
    s.transmit();
    s.step(32000, Event::Tick);
    let cap = s.transmit();
    s.deliver(cap, 32100);
    let mut sent = Vec::new();
    let mut held: Option<(ProbeRequest, u64)> = None;
    for at in (33000..=150000).step_by(1000) {
        s.step(at, Event::Tick);
        if let Some(p) = s.output.take() {
            assert!(sent.len() < 6);
            serialize(&mut s.c, p, at);
            held = Some((p, at + delays[sent.len()]));
            sent.push(p);
        }
        if let Some((p, accept)) = held {
            if accept == at {
                send(&mut s.c, p, at);
                s.accepted.push((at, p));
                held = None;
            }
        }
    }
    (s, sent)
}
#[test]
fn external_review_f8_floor_failure_and_activation_expiry_precedence() {
    let preferred = Config {
        policy: Policy::Preferred,
        fallback: Some(u(1000)),
        ..config()
    };
    let timelines: [(&str, [u64; 6]); 3] = [
        ("floor-first", [0; 6]),
        ("activation-first", [5000; 6]),
        ("coincident", [0, 0, 0, 0, 0, 15000]),
    ];
    for (name, delays) in timelines {
        for cfg in [preferred, config()] {
            let (mut s, sent) = external_review_floor_timeline(cfg, delays);
            let targets: Vec<u32> = sent.iter().map(|p| p.target.get()).collect();
            let st = s.c.status();
            println!(
                "F8 {name} policy={:?} targets={targets:?} state={:?} tier={:?} reason={:?} op={:?} provenance={:?} losses={}",
                cfg.policy, st.state, st.tier, st.reason, st.operational, st.operational_provenance, st.network_timeouts
            );
            assert_eq!(&targets[..3], &[1200, 1200, 1200]);
            assert!(targets[3..].iter().all(|t| *t == 548));
            assert_eq!(st.confirmed, None);
            assert_eq!(st.activation_deadline, None);
            if name == "floor-first" {
                assert_eq!(targets.len(), 6);
                assert_eq!(st.network_timeouts, 8);
                assert_eq!(st.reason, Reason::NoReturnEvidence);
            } else {
                // Activation expiry first; a coincident third floor timeout is not charged.
                assert_eq!(st.network_timeouts, 7);
                assert_eq!(st.reason, Reason::ActivationExpired);
            }
            if name != "floor-first" && cfg.policy == Policy::Preferred {
                assert_eq!(st.state, State::LocalFallback);
                assert_eq!(st.tier, Tier::L);
                assert_eq!(st.operational, Some(u(548)));
                // The finite L is the configured IPv4 floor retained after the failed base.
                assert_eq!(
                    st.operational_provenance,
                    Provenance(Provenance::CONFIGURED)
                );
                assert_eq!(st.hard_max, u(1472));
            } else {
                assert_eq!(st.state, State::Error);
                assert_eq!(st.tier, Tier::None);
                assert_eq!(st.operational, None);
            }
            // A late ACK of the last floor attempt cannot revive either outcome.
            let last = *sent.last().unwrap();
            s.deliver(last, s.now);
            assert_eq!(s.c.status(), st);
        }
    }
}

#[test]
fn external_review_f9_debug_redacts_nonces() {
    let epoch: [u8; 16] = [
        231, 232, 233, 234, 235, 236, 237, 238, 239, 240, 241, 242, 243, 244, 245, 246,
    ];
    let receiver: [u8; 16] = [
        247, 248, 249, 250, 251, 252, 253, 254, 230, 229, 228, 227, 226, 225, 224, 223,
    ];
    let mut c = Controller::new(config(), epoch).unwrap();
    let cap = event(
        &mut c,
        0,
        Event::SessionChanged {
            session: Some(1),
            epoch_nonce: epoch,
        },
    )
    .probe
    .unwrap();
    serialize(&mut c, cap, 0);
    send(&mut c, cap, 0);
    let confirmed = CapabilityConfirmed::new(rec(cap, 100), receiver, 1, u(1472));
    event(&mut c, 100, Event::Capability(confirmed));
    let actions = event(&mut c, 1000, Event::Tick);
    let probe = actions.probe.unwrap();
    assert_eq!(probe.receiver_nonce, receiver);
    let ack = VerifiedAck::new(rec(probe, 1100), probe.target, receiver);
    let cfg = config();
    let events = [
        Event::Activate { epoch_nonce: epoch },
        Event::SessionChanged {
            session: Some(2),
            epoch_nonce: receiver,
        },
        Event::PathChanged {
            path: 2,
            config: cfg,
            epoch_nonce: epoch,
        },
        Event::ProfileChanged {
            profile: 2,
            config: cfg,
            epoch_nonce: receiver,
        },
        Event::Capability(confirmed),
        Event::Ack(ack),
    ];
    let mut outputs = vec![
        format!("{:?}", probe.id),
        format!("{:?}", probe),
        format!("{:?}", rec(probe, 1100)),
        format!("{:?}", ack),
        format!("{:?}", confirmed),
        format!("{:?}", actions),
    ];
    outputs.extend(events.iter().map(|e| format!("{:?}", e)));
    let mut pretty = vec![
        format!("{:#?}", probe.id),
        format!("{:#?}", probe),
        format!("{:#?}", rec(probe, 1100)),
        format!("{:#?}", ack),
        format!("{:#?}", confirmed),
        format!("{:#?}", actions),
    ];
    pretty.extend(events.iter().map(|e| format!("{:#?}", e)));
    for out in outputs.iter().chain(pretty.iter()) {
        for b in epoch.iter().chain(receiver.iter()) {
            for token in [format!("{b},"), format!("{b}]")] {
                assert!(!out.contains(&token), "nonce byte {} in {}", token, out);
            }
        }
        assert!(!out.contains(&format!("{:?}", epoch)));
        assert!(!out.contains(&format!("{:?}", receiver)));
    }
    assert!(outputs[0].contains("<redacted>") && outputs[0].contains("sequence: 2"));
    assert!(outputs[1].contains("SendHandle(2)") && outputs[1].contains("target"));
    assert!(outputs[3].contains("observed") && outputs[3].contains("1200"));
    assert!(outputs[4].contains("selected_version: 1"));
    assert!(outputs[5].contains("status") && outputs[5].contains("Base"));
    assert!(outputs[6..10].iter().all(|o| o.contains("<redacted>")));
    assert!(pretty[1].contains("<redacted>") && pretty[1].contains('\n'));
    // Formatting is read-only: the exact request still matches and confirms.
    assert_eq!(probe, actions.probe.unwrap());
    serialize(&mut c, probe, 1000);
    send(&mut c, probe, 1000);
    event(&mut c, 1100, Event::Ack(ack));
    assert_eq!(c.status().confirmed, Some(u(1200)));
}

// ---- Follow-up review regressions (F1 contradiction support, F10, F11) ----

/// Accepted probe attempts after the change that a same-path search of width <= 651 (U548..U1199)
/// may need: base 3 + floor 1 + 7 grid halvings * (3 losses + 1 reconfirmation). A spurious
/// 600-second suspension cannot fit inside this many timeout intervals.
const FOLLOWUP_ATTEMPTS: u64 = 32;
/// F1: fresh U1472, then one permanent same-path drop to `ceiling`: either right after an immediate
/// rekey, or through ordinary lease-expiry recovery of a completed search. Returns the final
/// lower size, the most contradictions counted at once (completion resets the count) and the
/// completion time after the drop.
fn followup_review_drop(ceiling: u32, rekey: bool) -> (u32, u8, u64) {
    let mut s = Sim::new(config());
    let (drop_at, start) = if rekey {
        fresh_large_then_rekey(&mut s);
        (s.now, s.now)
    } else {
        s.establish();
        s.active();
        s.advance(1472, 3000);
        assert_eq!(s.c.status().confirmed, Some(u(1472)));
        let raise = s.c.status().raise_deadline.unwrap().0;
        (s.now, raise)
    };
    let horizon = start + FOLLOWUP_ATTEMPTS * (16000 + 1000 + 100);
    let mut counted = 0;
    loop {
        s.advance(ceiling, s.now + 1);
        let st = s.c.status();
        let at = s.now;
        counted = counted.max(super::controller::test_contradictions(&s.c));
        assert_eq!(
            st.upward_suspended_until, None,
            "{ceiling}/{rekey}: at {at}"
        );
        assert_ne!(
            st.reason,
            Reason::ContradictorySizes,
            "{ceiling}/{rekey}: at {at}"
        );
        assert_eq!(st.hard_max, u(1472));
        if st.operational == Some(u(1472)) {
            assert!(at - drop_at <= 82000, "{}/{}: no clamp", ceiling, rekey);
        }
        // Finite completion inside the new grid interval from a post-drop lower confirmation.
        if let (State::Complete, Some(lower), Some(upper)) = (st.state, st.confirmed, st.upper) {
            if lower.get() <= ceiling && upper.get() - lower.get() < 8 {
                assert!(ceiling - lower.get() < 8);
                return (lower.get(), counted, at - drop_at);
            }
        }
        assert!(
            at <= horizon,
            "{}/{}: no completion by {}",
            ceiling,
            rekey,
            horizon
        );
    }
}
#[test]
fn followup_review_f1_single_decrease_to_1000_after_rekey_is_not_repeated() {
    // Coordinator reproduction: fresh U1472 at 2.1 s, rekey at 2.2 s, then one permanent U1000
    // path with timely ACKs, 1 s polls and required writes reported only once freshly confirmed.
    let mut s = Sim::new(config());
    let larger_expiry = fresh_large_then_rekey(&mut s);
    let drop_at = s.now;
    let horizon = drop_at + FOLLOWUP_ATTEMPTS * (16000 + 1000 + 100);
    let after = s.accepted.len();
    let mut counted = 0;
    while !(s.c.status().state == State::Complete && s.c.status().confirmed == Some(u(1000))) {
        s.advance(1000, s.now + 1);
        counted = counted.max(super::controller::test_contradictions(&s.c));
        let st = s.c.status();
        assert_eq!(st.upward_suspended_until, None, "suspension at {}", s.now);
        assert_ne!(st.reason, Reason::ContradictorySizes, "at {}", s.now);
        assert_eq!(st.hard_max, u(1472));
        assert!(s.now <= horizon, "no completion at U1000 by {}", horizon);
    }
    let st = s.c.status();
    assert!(st.upper.unwrap().get() - 1000 < 8);
    let probes: Vec<_> = s.accepted[after..]
        .iter()
        .filter(|(_, p)| p.kind == RequestKind::Probe)
        .map(|(t, p)| (*t, p.target.get()))
        .collect();
    let base: Vec<_> = probes.iter().filter(|(_, v)| *v == 1200).collect();
    assert_eq!(base.len(), 3);
    let u1032: Vec<_> = probes.iter().filter(|(_, v)| *v == 1032).collect();
    assert_eq!(u1032.len(), 3);
    // The only cycle completed inside the U1472 lease is base U1200; U1032 completes after it.
    assert!(base[2].0 + 16000 < larger_expiry && u1032[2].0 + 16000 > larger_expiry);
    assert_eq!(counted, 1);
    println!(
        "single decrease 1472->1000: u1472_expiry={larger_expiry} complete_at={} probes={probes:?}",
        s.now
    );
}
#[test]
fn followup_review_f1_permanent_drops_never_suspend() {
    // (ceiling, expected lower); immediate same-path rekey and ordinary lease-expiry recovery.
    for (ceiling, expected) in [
        (548, 548),
        (1000, 1000),
        (1252, 1248),
        (1336, 1336),
        (1392, 1392),
    ] {
        for rekey in [true, false] {
            let (lower, count, elapsed) = followup_review_drop(ceiling, rekey);
            println!("drop 1472->{ceiling} rekey={rekey}: lower={lower} counted={count} elapsed={elapsed}");
            assert_eq!(lower, expected, "{ceiling}/{rekey}");
            // Only base U1200 against U1472 right after a rekey completes inside that lease;
            // later smaller candidates complete after it even though maintenance renewed the
            // lower lease in between.
            let single = u8::from(rekey && ceiling < 1200);
            assert_eq!(count, single, "{ceiling}/{rekey}");
        }
    }
}
/// F1: fresh U1472 whose evidence expires at `expiry`; then smaller same-path evidence, rekeys and
/// a stale U1472 receipt. A base U1200 cycle loses three accepted attempts, the third sent late so
/// that its loss completes at `expiry + offset`. Returns the counted contradictions and status.
fn followup_review_third_loss(offset: i64) -> (u8, Status) {
    let mut s = Sim::new(config());
    s.establish();
    s.active();
    s.advance(1472, 3000);
    let old_large = s.accepted.last().unwrap().1;
    assert_eq!(old_large.target, u(1472));
    let expiry = s.c.status().evidence_expiry.unwrap().0;
    s.step(
        15000,
        Event::SessionChanged {
            session: Some(2),
            epoch_nonce: [3; 16],
        },
    );
    s.advance(1200, expiry - 60000);
    assert_eq!(s.c.status().confirmed, Some(u(1200)));
    // Smaller ACKs renewed the current lease beyond the larger evidence, not the comparator.
    assert!(s.c.status().evidence_expiry.unwrap().0 > expiry + 1000);
    let before = s.c.status();
    s.deliver(old_large, s.now);
    assert_eq!(s.c.status(), before);
    let w = s.now;
    s.step(
        w + 1,
        Event::SessionChanged {
            session: Some(3),
            epoch_nonce: [4; 16],
        },
    );
    // Required writes stay blocked (not accepted) until fresh confirmation.
    s.traffic(w + 1000);
    let cap = s.transmit();
    s.deliver(cap, w + 1100);
    for _ in 0..2 {
        let p = s.transmit();
        assert_eq!(p.target, u(1200));
        s.traffic(s.now + 16000);
    }
    let third = s.output.take().unwrap();
    assert_eq!(third.target, u(1200));
    let completes = expiry.checked_add_signed(offset).unwrap();
    let accepted = completes - 16000;
    assert!(accepted >= s.now && accepted < s.now + 16000);
    serialize(&mut s.c, third, s.now);
    s.step(
        accepted,
        Event::Sent {
            binding: third.binding,
            handle: third.handle,
            bytes: 1200,
            accepted_at: MonotonicMillis(accepted),
        },
    );
    s.accepted.push((accepted, third));
    let losses = s.c.status().network_timeouts;
    s.traffic(completes - 1);
    assert_eq!(s.c.status().network_timeouts, losses);
    s.traffic(completes);
    let st = s.c.status();
    // The accepted failure history stands whatever its support: base U1200 failed, floor next.
    assert_eq!(st.network_timeouts, losses + 1);
    assert_eq!(st.operational, Some(u(548)));
    assert_eq!(st.upward_suspended_until, None);
    (super::controller::test_contradictions(&s.c), st)
}
#[test]
fn followup_review_f1_support_is_evaluated_at_the_third_loss() {
    for (offset, counted) in [(-1, 1), (0, 0), (1, 0)] {
        let (count, st) = followup_review_third_loss(offset);
        assert_eq!(count, counted, "third loss at expiry{offset:+}");
        assert_eq!(st.state, State::Recovery);
    }
}
#[test]
fn followup_review_f1_changes_discard_an_untriggered_count() {
    // 0: no change (positive control); 1: profile change; 2: path change after the first count.
    for kind in 0..3 {
        let mut s = Sim::new(config());
        let (_, _, fresh_expiry) = contradiction_then_fresh_872(&mut s);
        if kind > 0 {
            let at = s.now + 1;
            let e = if kind == 1 {
                Event::ProfileChanged {
                    profile: 2,
                    config: config(),
                    epoch_nonce: [9; 16],
                }
            } else {
                Event::PathChanged {
                    path: 2,
                    config: config(),
                    epoch_nonce: [9; 16],
                }
            };
            s.step(at, e);
            // New-binding evidence larger than the next base.
            while s.c.status().confirmed.is_none() {
                s.advance(1472, s.now + 1);
                assert!(s.now < at + 5000);
            }
        }
        let fresh = s.c.status().confirmed.unwrap();
        assert!(fresh > u(800));
        let binding = s.c.status().binding;
        s.step(
            s.now + 1,
            Event::LocalBound {
                binding,
                maximum: u(800),
            },
        );
        let limit =
            s.c.status()
                .evidence_expiry
                .unwrap()
                .0
                .min(fresh_expiry + 5000);
        while s.c.status().operational != Some(u(548)) {
            s.advance(700, s.now + 1);
            assert!(s.now < limit, "kind {}: base U800 did not fail", kind);
        }
        let suspended = s.c.status().upward_suspended_until.is_some();
        assert_eq!(suspended, kind == 0, "kind {kind}");
        let count = super::controller::test_contradictions(&s.c);
        assert_eq!(count, if kind == 0 { 2 } else { 1 }, "kind {kind}");
    }
}
#[test]
fn followup_review_f1_activated_cooldown_survives_profile_change_only() {
    for path in [false, true] {
        let mut s = Sim::new(config());
        let (_, until) = followup_review_suspend(&mut s);
        let at = s.now + 1;
        let e = if path {
            Event::PathChanged {
                path: 2,
                config: config(),
                epoch_nonce: [9; 16],
            }
        } else {
            Event::ProfileChanged {
                profile: 2,
                config: config(),
                epoch_nonce: [9; 16],
            }
        };
        s.step(at, e);
        assert_eq!(super::controller::test_contradictions(&s.c), 0);
        let n = s.accepted.len();
        if path {
            // A new physical path resets the cooldown as before.
            assert_eq!(s.c.status().upward_suspended_until, None);
            s.advance(1472, at + 10000);
            assert!(s.accepted[n..].iter().any(|(_, p)| p.target == u(1472)));
        } else {
            // A same-path profile change keeps the activated cooldown conservatively.
            assert_eq!(
                s.c.status().upward_suspended_until,
                Some(MonotonicMillis(until))
            );
            while s.now + 1000 < until {
                s.advance(1472, s.now + 1);
            }
            assert!(s.accepted[n..]
                .iter()
                .all(|(_, p)| p.kind == RequestKind::Capability || p.target <= u(548)));
            s.advance(1472, until + 2000);
            assert!(s.accepted[n..].iter().any(|(_, p)| p.target > u(548)));
        }
    }
}

fn followup_review_policy(policy: Policy, tier: Tier, qualified: bool) -> Config {
    let mut cfg = Config {
        policy,
        tier,
        fallback: Some(u(1000)),
        ..config()
    };
    cfg.qualification.direct_udp = qualified;
    cfg
}
/// F10: an eligible E configuration for a later profile; returns the emitted CAP at `at`.
fn followup_review_enable_e(s: &mut Sim, at: u64, profile: u64, policy: Policy) -> Status {
    s.step(
        at,
        Event::ProfileChanged {
            profile,
            config: followup_review_policy(policy, Tier::E, true),
            epoch_nonce: [30 + profile as u8; 16],
        },
    );
    s.c.status()
}
#[test]
fn followup_review_f10_configured_l_rekeys_do_not_delay_e_discovery() {
    let mut s = Sim::new(followup_review_policy(Policy::Preferred, Tier::L, true));
    assert_eq!(s.c.status().retry_deadline, None);
    s.start();
    let held = |st: &Status| {
        assert_eq!(
            (st.state, st.tier, st.reason),
            (State::LocalFallback, Tier::L, Reason::Config)
        );
        assert_eq!(
            st.retry_deadline, None,
            "policy selection charged an outage"
        );
        assert_eq!(st.next_deadline, None);
        assert_eq!(st.network_timeouts, 0);
        assert_eq!(st.confirmed, None);
        assert_eq!(st.scope, Scope::None);
        assert_eq!(st.operational, Some(u(1000)));
    };
    held(&s.c.status());
    for serial in 2..=6u64 {
        s.step(
            serial * 1000,
            Event::SessionChanged {
                session: Some(serial),
                epoch_nonce: [serial as u8 + 10; 16],
            },
        );
        held(&s.c.status());
        assert!(s.output.is_none());
    }
    // Repeated timer, status, bound, traffic and explicit-restart inputs reapply only policy.
    let binding = s.c.status().binding;
    s.step(
        6100,
        Event::LocalBound {
            binding,
            maximum: u(1100),
        },
    );
    s.step(6200, Event::Tick);
    s.step(6300, Event::RealTraffic { accepted: false });
    s.step(
        6400,
        Event::Activate {
            epoch_nonce: [40; 16],
        },
    );
    s.step(6500, Event::Tick);
    held(&s.c.status());
    assert!(s.accepted.is_empty() && s.output.is_none());
    // Eligible E at 7000 ms: the first CAP is available at once with its own 9*T budget.
    let st = followup_review_enable_e(&mut s, 7000, 2, Policy::Preferred);
    let cap = s
        .output
        .expect("configured-L bookkeeping delayed the first E capability request");
    assert_eq!(cap.kind, RequestKind::Capability);
    assert_eq!(st.retry_deadline, None);
    assert_eq!(st.activation_deadline, Some(MonotonicMillis(7000 + 144000)));
    assert_eq!(st.state, State::Capability);
    assert_eq!(st.tier, Tier::E);
    assert_eq!(st.confirmed, None);
    assert!(st.operational.unwrap() <= u(1000), "same-path cap raised");
    assert_eq!(st.hard_max, u(1472));
}
#[test]
fn followup_review_f10_policy_outcomes_are_not_failed_cycles() {
    // (policy, configured tier, qualified, state, tier, reason, operational)
    let cases = [
        (
            Policy::Preferred,
            Tier::E,
            false,
            State::LocalFallback,
            Tier::L,
            Reason::TransportNotQualified,
            Some(u(1000)),
        ),
        (
            Policy::Required,
            Tier::E,
            false,
            State::Error,
            Tier::None,
            Reason::TransportNotQualified,
            None,
        ),
        (
            Policy::Required,
            Tier::L,
            true,
            State::Error,
            Tier::None,
            Reason::Config,
            None,
        ),
        (
            Policy::Preferred,
            Tier::L,
            true,
            State::LocalFallback,
            Tier::L,
            Reason::Config,
            Some(u(1000)),
        ),
    ];
    for (policy, tier, qualified, state, out_tier, reason, op) in cases {
        let mut s = Sim::new(followup_review_policy(policy, tier, qualified));
        s.start();
        for serial in 2..=4u64 {
            let at = serial * 1000;
            s.step(
                at,
                Event::SessionChanged {
                    session: Some(serial),
                    epoch_nonce: [serial as u8 + 10; 16],
                },
            );
            s.step(at + 100, Event::Tick);
            s.step(at + 200, Event::RealTraffic { accepted: false });
            let st = s.c.status();
            assert_eq!((st.state, st.tier, st.reason), (state, out_tier, reason));
            assert_eq!(st.operational, op);
            assert_eq!(
                st.retry_deadline, None,
                "{policy:?}/{reason:?} charged an outage"
            );
            assert_eq!(st.network_timeouts, 0);
            assert_eq!(st.confirmed, None);
            assert_eq!(st.capability, CapabilityOutcome::Pending);
            assert!(s.output.is_none());
        }
        // Enabling qualification or E later begins discovery at once.
        let st = followup_review_enable_e(&mut s, 5000, 2, policy);
        let cap = s.output.expect("policy outcome delayed discovery");
        assert_eq!(cap.kind, RequestKind::Capability);
        assert_eq!(st.activation_deadline, Some(MonotonicMillis(5000 + 144000)));
        assert_eq!(st.retry_deadline, None);
    }
}
/// F10/F11: a genuine terminal unsuccessful cycle of preferred E with finite fallback U1000:
/// 0 capability silence, 1 unsupported version, 2 activation expiry, 3 floor failure.
fn followup_review_real_failure(kind: usize) -> Sim {
    let preferred = followup_review_policy(Policy::Preferred, Tier::E, true);
    let s = match kind {
        0 | 1 => {
            let mut s = Sim::new(preferred);
            s.start();
            if kind == 0 {
                for attempt in 0..3 {
                    if attempt > 0 {
                        s.step(s.now + 16000, Event::Tick);
                    }
                    s.transmit();
                }
                s.step(48000, Event::Tick);
            } else {
                let p = s.transmit();
                s.step(
                    100,
                    Event::Capability(CapabilityConfirmed::new(rec(p, 100), [2; 16], 0, u(1472))),
                );
            }
            s
        }
        2 => external_review_floor_timeline(preferred, [5000; 6]).0,
        _ => external_review_floor_timeline(preferred, [0; 6]).0,
    };
    let reason = [
        Reason::CapabilityUnconfirmed,
        Reason::UnsupportedVersion,
        Reason::ActivationExpired,
        Reason::NoReturnEvidence,
    ][kind];
    let st = s.c.status();
    assert_eq!(st.reason, reason);
    assert!(matches!(st.state, State::LocalFallback | State::Error));
    assert!(st.retry_deadline.is_some());
    s
}
#[test]
fn followup_review_f10_real_failure_backoff_survives_policy_events() {
    for kind in 0..4 {
        let mut s = followup_review_real_failure(kind);
        let retry = s.c.status().retry_deadline.unwrap().0;
        let timeouts = s.c.status().network_timeouts;
        let t = s.now;
        // Policy-only reselection, rekeys, a bound and timers keep the real backoff.
        s.step(
            t + 1000,
            Event::ProfileChanged {
                profile: 2,
                config: followup_review_policy(Policy::Preferred, Tier::L, true),
                epoch_nonce: [20; 16],
            },
        );
        for serial in 2..=3u64 {
            s.step(
                t + 1000 * serial,
                Event::SessionChanged {
                    session: Some(serial),
                    epoch_nonce: [serial as u8 + 20; 16],
                },
            );
        }
        let binding = s.c.status().binding;
        s.step(
            t + 4000,
            Event::LocalBound {
                binding,
                maximum: u(1100),
            },
        );
        s.step(t + 4500, Event::Tick);
        let st = s.c.status();
        assert_eq!(
            (st.state, st.reason),
            (State::LocalFallback, Reason::Config),
            "kind {kind}"
        );
        assert_eq!(
            st.retry_deadline,
            Some(MonotonicMillis(retry)),
            "kind {kind}"
        );
        assert_eq!(st.network_timeouts, timeouts);
        assert!(st.operational.unwrap() <= u(1000));
        assert!(s.output.is_none());
        // Eligible E again: the queued demand is anchored once at the real retry.
        let enable = t + 5000;
        let st = followup_review_enable_e(&mut s, enable, 3, Policy::Preferred);
        let anchor = retry.max(enable);
        assert_eq!(
            st.activation_deadline,
            Some(MonotonicMillis(anchor + 144000)),
            "kind {kind}"
        );
        if enable < retry {
            assert!(s.output.is_none());
            s.step(retry - 1, Event::Tick);
            assert!(s.output.is_none());
            s.step(retry, Event::Tick);
        }
        assert_eq!(s.output.unwrap().kind, RequestKind::Capability);
        // Only this genuinely failed new cycle charges the next step, exactly once.
        let start = s.now;
        for attempt in 0..3 {
            if attempt > 0 {
                s.step(start + attempt * 16000, Event::Tick);
            }
            s.transmit();
        }
        s.step(start + 48000, Event::Tick);
        let st = s.c.status();
        assert_eq!(st.reason, Reason::CapabilityUnconfirmed);
        assert_eq!(
            st.retry_deadline,
            Some(MonotonicMillis(start + 48000 + 32000)),
            "kind {kind}"
        );
    }
}
#[test]
fn followup_review_f11_idle_preserves_local_fallback() {
    for kind in 0..4 {
        let (mut s, reason) = match kind {
            0 => {
                let mut s = Sim::new(followup_review_policy(Policy::Preferred, Tier::L, true));
                s.start();
                (s, Reason::Config)
            }
            1 => {
                let mut s = Sim::new(followup_review_policy(Policy::Preferred, Tier::E, false));
                s.start();
                (s, Reason::TransportNotQualified)
            }
            2 => (
                followup_review_real_failure(0),
                Reason::CapabilityUnconfirmed,
            ),
            _ => (followup_review_real_failure(2), Reason::ActivationExpired),
        };
        let before = s.c.status();
        assert_eq!(
            (before.state, before.tier, before.reason),
            (State::LocalFallback, Tier::L, reason)
        );
        let held = |st: &Status| {
            (
                st.state,
                st.tier,
                st.reason,
                st.operational,
                st.operational_provenance,
                st.confirmed,
                st.retry_deadline,
                st.network_timeouts,
                st.capability,
                st.hard_max,
            )
        };
        let t0 = s.now + 1000;
        s.step(t0, Event::RealTraffic { accepted: true });
        assert_eq!(
            s.c.status().idle_deadline,
            Some(MonotonicMillis(t0 + 30000))
        );
        for (at, pending) in [
            (t0 + 29999, true),
            (t0 + 30000, false),
            (t0 + 30001, false),
            (t0 + 30001, false),
            (t0 + 45000, false),
        ] {
            s.step(at, Event::Tick);
            let st = s.c.status();
            assert_eq!(held(&st), held(&before), "kind {kind} at {at}");
            assert_eq!(st.idle_deadline.is_some(), pending, "kind {kind} at {at}");
            assert!(st.next_deadline.map_or(true, |d| d.0 > at));
            assert_eq!(st.activation_deadline, None);
            assert!(s.output.is_none(), "kind {}: probe at {}", kind, at);
        }
        // Resumed application traffic keeps the same fallback and starts nothing.
        s.step(t0 + 50000, Event::RealTraffic { accepted: true });
        assert_eq!(held(&s.c.status()), held(&before));
        assert!(s.output.is_none());
        assert_eq!(s.c.status().activation_deadline, None);
        // A later explicit restart may still change the outcome.
        let at = (t0 + 60000).max(before.retry_deadline.map_or(0, |d| d.0));
        s.step(
            at,
            Event::Activate {
                epoch_nonce: [50 + kind as u8; 16],
            },
        );
        let st = s.c.status();
        if kind < 2 {
            assert_eq!((st.state, st.reason), (State::LocalFallback, reason));
            assert_eq!(st.retry_deadline, before.retry_deadline);
            assert!(s.output.is_none());
        } else {
            assert_eq!(st.state, State::Capability);
            assert_eq!(st.tier, Tier::E);
            assert_eq!(s.output.unwrap().kind, RequestKind::Capability);
            assert!(st.operational.unwrap() <= before.operational.unwrap());
        }
    }
}

// Task 6 repair (T6-F2): the capability request is the exact CAP_REQ U.

#[test]
fn t6_f2_capability_request_targets_exact_cap_req_not_mandatory_maximum() {
    // S1=13 / S4=0: the initiation (161) is the largest mandatory datagram;
    // the CAP_REQ is 160 and must stay 160 through emission, Serialized,
    // Sent and the matching confirmation.
    let mut s = Sim::new(Config {
        mandatory_control: u(161),
        capability_request: u(160),
        ..config()
    });
    s.start();
    let p = s.transmit();
    assert_eq!(p.kind, RequestKind::Capability);
    assert_eq!(p.target, u(160));
    s.deliver(p, 100);
    assert_eq!(s.c.status().capability, CapabilityOutcome::Confirmed);
    s.step(1000, Event::Tick);
    let base = s.transmit();
    assert_eq!(base.kind, RequestKind::Probe);
    assert_eq!(
        base.target,
        u(1200),
        "base follows the confirmed capability"
    );
}

#[test]
fn t6_f2_capability_request_larger_than_mandatory_maximum_is_invalid() {
    let bad = Config {
        mandatory_control: u(160),
        capability_request: u(161),
        ..config()
    };
    assert_eq!(
        Controller::new(bad, [1; 16]).err(),
        Some(ConfigError::InvalidSize)
    );
}

#[test]
fn t6_f2_mandatory_maximum_above_bootstrap_is_still_unsupportable() {
    // Exact CAP_REQ sizing does not make an unfit profile eligible: the
    // mandatory maximum (initiation 348) above the bootstrap cap still
    // stops activation before any request.
    let mut s = Sim::new(Config {
        mandatory_control: u(348),
        capability_request: u(224),
        bootstrap: u(300),
        ..config()
    });
    s.start();
    assert!(s.output.is_none(), "no request from an unfit profile");
    assert_eq!(s.c.status().reason, Reason::BootstrapProfileTooLarge);
}

// Task 6 repair (T6-F1): handoff expiry applies the ordinary idle rule.

/// Preferred, an accepted real write at t=0 (idle deadline t=30000),
/// capability at t=100, base sent at t=1000 and ACKed at `base_ack`.
fn t6_f1_confirmed_base(accepted_write: bool, base_ack: u64) -> Sim {
    let mut s = Sim::new(Config {
        policy: Policy::Preferred,
        ..config()
    });
    s.start();
    s.step(
        0,
        Event::RealTraffic {
            accepted: accepted_write,
        },
    );
    if !accepted_write {
        s.step(
            0,
            Event::Activate {
                epoch_nonce: [3; 16],
            },
        );
    }
    let cap = s.transmit();
    assert_eq!(cap.kind, RequestKind::Capability);
    s.deliver(cap, 100);
    s.step(1000, Event::Tick);
    let base = s.transmit();
    assert_eq!(base.target, u(1200));
    s.deliver(base, base_ack);
    assert_eq!(s.c.status().confirmed, Some(u(1200)));
    assert_eq!(
        s.c.status().readiness_deadline,
        Some(MonotonicMillis(base_ack + 16000))
    );
    s
}

#[test]
fn t6_f1_handoff_expiry_keeps_live_accepted_activity() {
    let mut s = t6_f1_confirmed_base(true, 1100);
    // No upward work merely to fill the handoff.
    for t in (2000..=17000).step_by(1000) {
        s.step(t, Event::Tick);
        assert!(
            s.output.is_none(),
            "upward work during the handoff at {}",
            t
        );
    }
    // The grace ends at 17100; activity accepted at t=0 lives until 30000.
    s.step(17100, Event::Tick);
    let st = s.c.status();
    assert_eq!(st.readiness_deadline, None, "the handoff is cleared");
    assert_eq!(
        st.reason,
        Reason::ReadinessHandoffExpired,
        "its expiry is reported"
    );
    assert_eq!(st.confirmed, Some(u(1200)), "safe evidence is kept");
    assert_ne!(st.state, State::Recovery);
    let up = s.output.expect("ordinary active scheduling resumes");
    assert!(
        up.target > u(1200),
        "an upward candidate, got {:?}",
        up.target
    );
}

#[test]
fn t6_f1_idle_deadline_equal_to_handoff_expiry_recovers() {
    // Base ACK at 14000: the handoff ends at 30000, exactly the idle
    // deadline of the write at t=0. Deadlines precede events: idle.
    let mut s = t6_f1_confirmed_base(true, 14000);
    s.step(30000, Event::Tick);
    let st = s.c.status();
    assert_eq!(st.readiness_deadline, None);
    assert_eq!(st.confirmed, None, "idle at equality ends the evidence");
    assert_eq!(st.state, State::Recovery);
    assert!(s.output.is_none());
}

#[test]
fn t6_f1_no_or_blocked_writes_keep_handoff_recovery() {
    for blocked in [false, true] {
        let mut s = t6_f1_confirmed_base(false, 1100);
        if blocked {
            // A blocked write is demand, never accepted activity.
            s.step(5000, Event::RealTraffic { accepted: false });
        }
        s.step(17100, Event::Tick);
        let st = s.c.status();
        assert_eq!(
            st.reason,
            Reason::ReadinessHandoffExpired,
            "blocked={}",
            blocked
        );
        assert_eq!(st.confirmed, None, "blocked={}", blocked);
        assert!(s.output.is_none(), "blocked={}", blocked);
    }
}

#[test]
fn e_only_rekey_capability_behavior_unchanged() {
    let (mut controller, base) = capable();
    serialize(&mut controller, base, 1000);
    send(&mut controller, base, 1000);
    ack(&mut controller, base, 1040);
    let before = controller.status();
    assert_eq!(before.state, State::Search);
    assert_eq!(before.confirmed, Some(u(1200)));
    assert_eq!(before.activation_deadline, None);
    assert!(before.readiness_deadline.is_some());

    let actions = session(&mut controller, 2000, 2);
    let cap = actions.probe.expect("rekey reopens E capability");
    let after = controller.status();
    assert_eq!(cap.kind, RequestKind::Capability);
    assert_eq!(cap.target, u(160));
    assert_eq!(cap.handle, SendHandle(base.handle.0 + 1));
    assert_eq!(cap.binding.session, 2);
    assert_eq!(cap.binding.evidence, base.binding.evidence + 1);
    assert_eq!(after.tier, Tier::E);
    assert_eq!(after.state, State::Capability);
    assert_eq!(after.reason, Reason::SessionChanged);
    assert_eq!(after.capability, CapabilityOutcome::Pending);
    assert_eq!(after.confirmed, None);
    assert_eq!(after.historical, Some(u(1200)));
    assert_eq!(after.operational, Some(u(1200)));
    assert_eq!(after.evidence_expiry, before.evidence_expiry);
    assert_eq!(after.activation_deadline, Some(MonotonicMillis(146000)));
    assert_eq!(after.readiness_deadline, None);
}

fn secondary_config(tier: Tier, target: u64) -> SecondaryConfig {
    SecondaryConfig {
        tier,
        inner_family: Family::Ipv4,
        scope: SecondaryScope::BeyondPeer,
        target,
        credential: (tier == Tier::R).then_some(7),
    }
}

fn secondary_profile(tier: Tier) -> Config {
    Config {
        policy: Policy::Preferred,
        secondary: Some(secondary_config(tier, 11)),
        ..Config::default()
    }
}

fn tier_controller(config: Config, jitter: u64) -> Controller {
    let nonce = first_jitter_nonce(jitter);
    Controller::new_for_tier_tests(config, nonce, super::controller::TEST_ONLY_TIERS).unwrap()
}

fn first_jitter_nonce(jitter: u64) -> [u8; 16] {
    (1u64..)
        .map(|n| {
            let mut nonce = [0; 16];
            nonce[..8].copy_from_slice(&n.to_le_bytes());
            nonce
        })
        .find(|nonce| {
            let mut c = Controller::new(Config::default(), *nonce).unwrap();
            super::controller::test_uniform(&mut c, 3000) == jitter
        })
        .unwrap()
}

fn full_sent(c: &mut Controller, p: ProbeRequest, at: u64) {
    assert_eq!(serialize(c, p, at).error, None);
    assert_eq!(send(c, p, at).error, None);
}

fn start_with_nonce(c: &mut Controller, at: u64, nonce: [u8; 16]) -> ProbeRequest {
    event(
        c,
        at,
        Event::SessionChanged {
            session: Some(1),
            epoch_nonce: nonce,
        },
    )
    .probe
    .expect("capability offer")
}

fn silent_attempts(c: &mut Controller, p: ProbeRequest, at: u64) -> Actions {
    let mut request = p;
    for t in [at, at + 16000, at + 32000] {
        full_sent(c, request, t);
        if t != at + 32000 {
            let next = event(c, t + 16000, Event::Tick)
                .probe
                .expect("next attempt");
            assert_eq!((next.kind, next.target), (request.kind, request.target));
            request = next;
        }
    }
    event(c, at + 48000, Event::Tick)
}

fn select_secondary(tier: Tier, fallback: Option<UdpPayloadBytes>) -> (Controller, ProbeRequest) {
    let mut c = tier_controller(
        Config {
            fallback,
            ..secondary_profile(tier)
        },
        1200,
    );
    let cap = start_with_nonce(&mut c, 52000, [1; 16]);
    let selected = silent_attempts(&mut c, cap, 52000);
    assert_eq!(c.status().tier, tier);
    assert_eq!(c.status().state, State::Readiness);
    assert_eq!(c.status().secondary, SecondaryOutcome::Pending);
    assert_eq!(
        c.status().activation_deadline,
        Some(MonotonicMillis(244000))
    );
    assert_eq!(c.status().network_timeouts, 3);
    assert_eq!(c.status().retry_deadline, None);
    let p = selected
        .probe
        .expect("readiness is scheduled in the current slot");
    assert_eq!(p.kind, RequestKind::SecondaryReadiness);
    assert_eq!(p.target, if tier == Tier::I { u(96) } else { u(208) });
    assert_eq!(p.local_deadline, MonotonicMillis(116000));
    assert_eq!(p.binding.evidence, cap.binding.evidence + 1);
    (c, p)
}

fn secondary_receipt(
    tier: Tier,
    p: ProbeRequest,
    at: u64,
    target: TargetId,
    purpose: SecondaryPurpose,
    mapped: UdpPayloadBytes,
) -> Event {
    let receipt = rec(p, at);
    match tier {
        Tier::I => Event::EchoReply(VerifiedEchoReply::new(receipt, mapped, purpose, target)),
        Tier::R => Event::ResponderReply(VerifiedResponderReply::new(
            receipt, mapped, purpose, target,
        )),
        _ => panic!("not a secondary tier"),
    }
}

fn secondary_reply(c: &mut Controller, p: ProbeRequest, at: u64) -> Actions {
    let purpose = if p.kind == RequestKind::SecondaryReadiness {
        SecondaryPurpose::Readiness
    } else {
        SecondaryPurpose::Probe
    };
    let tier = c.status().tier;
    let target = TargetId {
        id: 11,
        generation: c.status().secondary_generation,
    };
    let e = secondary_receipt(tier, p, at, target, purpose, p.target);
    event(c, at, e)
}

fn secondary_base(tier: Tier) -> (Controller, ProbeRequest) {
    let (mut c, h1) = select_secondary(tier, None);
    full_sent(&mut c, h1, 100010);
    let reply = secondary_reply(&mut c, h1, 100050);
    assert!(reply.probe.is_none());
    let status = c.status();
    assert_eq!(status.state, State::Base);
    assert_eq!(status.secondary, SecondaryOutcome::Ready);
    assert_eq!(status.srtt_ms, Some(40));
    assert_eq!(status.operational, Some(u(1200)));
    assert_eq!(status.confirmed, None);
    assert_eq!(status.observed, None);
    assert_eq!(status.pending_count, 0);
    assert!(event(&mut c, 101009, Event::Tick).probe.is_none());
    let h2 = event(&mut c, 101010, Event::Tick)
        .probe
        .expect("secondary Base");
    assert_eq!(h2.kind, RequestKind::SecondaryProbe);
    assert_eq!(h2.target, u(1200));
    assert_eq!(h2.local_deadline, MonotonicMillis(117010));
    assert_eq!(h2.handle.0, h1.handle.0 + 1);
    (c, h2)
}

fn secondary_trace(tier: Tier, scope: Scope) {
    let (mut c, p) = secondary_base(tier);
    full_sent(&mut c, p, 101015);
    assert_eq!(c.next_deadline(), Some(MonotonicMillis(117015)));
    secondary_reply(&mut c, p, 101060);
    let s = c.status();
    assert_eq!((s.tier, s.state, s.scope), (tier, State::Search, scope));
    assert_eq!(
        (s.confirmed, s.operational, s.observed),
        (Some(u(1200)), Some(u(1200)), None)
    );
    assert_ne!(
        s.operational_provenance.0 & Provenance::SECONDARY_RECEIPT,
        0
    );
    assert_eq!(s.confirmation_due, Some(MonotonicMillis(132260)));
    assert_eq!(s.evidence_expiry, Some(MonotonicMillis(180260)));
    assert_eq!(s.readiness_deadline, Some(MonotonicMillis(117060)));
    assert_eq!(s.activation_deadline, None);
}

#[test]
fn secondary_tr1_i_readiness_to_base() {
    secondary_trace(Tier::I, Scope::EchoTunnelPlusPath);
}

#[test]
fn secondary_tr1r_r_readiness_to_base() {
    secondary_trace(Tier::R, Scope::ResponderTunnelPlusPath);
}

#[test]
fn secondary_tr2_readiness_timeout_falls_back() {
    for fallback in [None, Some(u(1100))] {
        let (mut c, mut h) = select_secondary(Tier::I, fallback);
        for at in [100010, 116020, 132030] {
            full_sent(&mut c, h, at);
            assert_eq!(c.next_deadline(), Some(MonotonicMillis(at + 16000)));
            let a = event(&mut c, at + 16000, Event::Tick);
            if at != 132030 {
                h = a.probe.expect("retry readiness");
                assert_eq!(h.kind, RequestKind::SecondaryReadiness);
            } else {
                assert!(a.probe.is_none());
            }
            assert_eq!(c.status().confirmed, None);
        }
        let s = c.status();
        assert_eq!(s.reason, Reason::SecondaryUnreachable);
        assert_eq!(s.secondary, SecondaryOutcome::Unreachable);
        assert_eq!(s.operational, fallback);
        assert_eq!(
            s.tier,
            if fallback.is_some() {
                Tier::L
            } else {
                Tier::None
            }
        );
        assert_eq!(s.retry_deadline, Some(MonotonicMillis(164030)));
        assert_eq!(s.network_timeouts, 6);
    }
}

#[test]
fn secondary_size_domain_table() {
    for (s4, tier, inner, raw, ready, ipv4, ipv6) in [
        (0, Tier::I, Family::Ipv4, 92, 96, true, true),
        (0, Tier::I, Family::Ipv6, 112, 112, true, true),
        (0, Tier::R, Family::Ipv4, 204, 208, true, true),
        (0, Tier::R, Family::Ipv6, 224, 224, true, true),
        (64, Tier::I, Family::Ipv4, 156, 160, true, true),
        (64, Tier::I, Family::Ipv6, 176, 176, true, true),
        (64, Tier::R, Family::Ipv4, 268, 272, true, true),
        (64, Tier::R, Family::Ipv6, 288, 288, true, true),
        (1064, Tier::I, Family::Ipv4, 1156, 1160, false, true),
        (1064, Tier::I, Family::Ipv6, 1176, 1176, false, true),
        (1064, Tier::R, Family::Ipv4, 1268, 1272, false, false),
        (1064, Tier::R, Family::Ipv6, 1288, 1288, false, false),
    ] {
        let cfg = SecondaryConfig {
            inner_family: inner,
            ..secondary_config(tier, 11)
        };
        assert_eq!(cfg.sizes(s4), Some((u(raw), u(ready))));
        for (family, headers, floor, base, accepted) in [
            (Family::Ipv4, 20, 548, 1200, ipv4),
            (Family::Ipv6, 40, 1232, 1232, ipv6),
        ] {
            let cap_req = u(160 + s4);
            let config = Config {
                family,
                actual_ip_headers: headers,
                floor: u(floor),
                initial: u(base),
                bootstrap: u(floor),
                capability_request: cap_req,
                mandatory_control: cap_req,
                secondary: Some(cfg),
                ..secondary_profile(tier)
            };
            let result =
                Controller::new_for_tier_tests(config, [1; 16], super::controller::TEST_ONLY_TIERS);
            assert_eq!(
                result.err(),
                if accepted {
                    None
                } else {
                    Some(ConfigError::UnsupportedAdapter)
                },
                "{:?} {:?} {:?} S4={}",
                tier,
                inner,
                family,
                s4
            );
        }
    }
}

fn public_refuses(tier: Tier, policy: Policy) {
    assert!(matches!(
        Controller::new(
            Config {
                policy,
                ..secondary_profile(tier)
            },
            [1; 16]
        ),
        Err(ConfigError::UnsupportedAdapter),
    ));
}

#[test]
fn public_constructor_refuses_i() {
    public_refuses(Tier::I, Policy::Preferred);
}

#[test]
fn public_constructor_refuses_r() {
    public_refuses(Tier::R, Policy::Preferred);
}

#[test]
fn public_constructor_refuses_disabled_secondary_before_stage() {
    for tier in [Tier::I, Tier::R] {
        public_refuses(tier, Policy::Disabled);
    }
}

#[test]
fn required_mode_rejects_secondary() {
    for tier in [Tier::I, Tier::R] {
        public_refuses(tier, Policy::Required);
    }
}

#[test]
fn test_only_tiers_is_i_and_r() {
    assert_eq!(super::controller::TEST_ONLY_TIERS.0, &[Tier::I, Tier::R]);
}
