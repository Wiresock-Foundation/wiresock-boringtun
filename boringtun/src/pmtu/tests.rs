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
#[test]
fn below_base_recovery_never_raises_limit() {
    let cfg = Config {
        configured_max: u(1000),
        ..config()
    };
    let mut s = Sim::new(cfg);
    s.establish();
    assert_eq!(s.c.status().confirmed, Some(u(1000)));
    s.active();
    s.step(
        20000,
        Event::SessionChanged {
            session: Some(2),
            epoch_nonce: [3; 16],
        },
    );
    assert!(s.c.status().operational.unwrap() <= u(1000));
    s.step(30000, Event::Tick);
    s.step(90000, Event::Tick);
    assert!(s.c.status().operational.map_or(true, |v| v <= u(1000)));
    s.step(90001, Event::RealTraffic { accepted: false });
    assert!(s.c.status().operational.map_or(true, |v| v <= u(1000)));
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
    let mut s = Sim::new(config());
    s.establish();
    s.active();
    s.advance(1472, 3000);
    s.step(
        5000,
        Event::SessionChanged {
            session: Some(2),
            epoch_nonce: [3; 16],
        },
    );
    let cap = s.transmit();
    s.deliver(cap, 5100);
    s.advance(0, 150000);
    assert_eq!(s.c.status().reason, Reason::ContradictorySizes);
    let suspend = s.c.status().upward_suspended_until.unwrap().0;
    assert!(suspend >= 698000);
    s.step(
        150001,
        Event::Activate {
            epoch_nonce: [4; 16],
        },
    );
    s.advance(548, 200000);
    s.active();
    assert_eq!(s.c.status().confirmed, Some(u(548)));
    let count = s.accepted.len();
    s.advance(1472, suspend - 1000);
    assert!(!s.accepted[count..]
        .iter()
        .any(|(_, p)| p.kind == RequestKind::Probe && p.target > u(548)));
    s.advance(1472, suspend + 2000);
    assert!(s.accepted[count..].iter().any(|(_, p)| p.target > u(548)));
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
    let mut s = Sim::new(config());
    s.establish();
    s.active();
    s.step(2000, Event::RealTraffic { accepted: true });
    let large = s.transmit();
    s.deliver(large, 2100);
    s.step(
        2200,
        Event::SessionChanged {
            session: Some(2),
            epoch_nonce: [3; 16],
        },
    );
    s.step(3000, Event::RealTraffic { accepted: true });
    let cap = s.transmit();
    s.deliver(cap, 3100);
    s.step(4000, Event::RealTraffic { accepted: true });
    let base = s.transmit();
    s.deliver(base, 4100);
    s.step(5000, Event::RealTraffic { accepted: true });
    s.transmit();
    s.step(21000, Event::RealTraffic { accepted: true });
    assert_eq!(s.c.status().candidate_failures, 1);
    s.step(
        22000,
        Event::SessionChanged {
            session: Some(3),
            epoch_nonce: [4; 16],
        },
    );
    let cap = s.transmit();
    s.deliver(cap, 22100);
    s.advance(0, 160000);
    assert!(s.c.status().upward_suspended_until.is_some());
    s.step(
        160001,
        Event::Activate {
            epoch_nonce: [5; 16],
        },
    );
    s.advance(548, 200000);
    let first = s
        .accepted
        .iter()
        .position(|(at, p)| *at > 160001 && p.kind == RequestKind::Probe && p.target == u(548))
        .unwrap();
    assert!(s.accepted[first..]
        .iter()
        .all(|(_, p)| p.kind == RequestKind::Capability || p.target == u(548)));
}
#[test]
fn repeated_contradictions_recover_to_base() {
    let mut s = Sim::new(config());
    s.establish();
    s.active();
    s.step(2000, Event::RealTraffic { accepted: true });
    let large = s.transmit();
    s.deliver(large, 2100);
    s.step(
        2200,
        Event::SessionChanged {
            session: Some(2),
            epoch_nonce: [3; 16],
        },
    );
    s.step(3000, Event::RealTraffic { accepted: true });
    let cap = s.transmit();
    s.deliver(cap, 3100);
    s.step(4000, Event::RealTraffic { accepted: true });
    let base = s.transmit();
    s.deliver(base, 4100);
    s.advance(1336, 300000);
    assert!(s.c.status().upward_suspended_until.is_some());
    assert!(s.c.status().operational.unwrap() <= u(1200));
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
