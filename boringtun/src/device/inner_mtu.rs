//! Thin injection of locally generated inner feedback (ICMP fragmentation
//! needed / ICMPv6 Packet Too Big from `pmtu::inner`) into the TUN toward
//! the original source, through the existing `write4`/`write6` methods.
//!
//! This is callable plumbing only. No Device path calls it yet: installing
//! per-peer classification, feedback and fragmentation on the TUN read path
//! belongs to the Task 4 owner, so existing Device behavior is unchanged.
//! An injection result is a local TUN write outcome, never delivery or path
//! evidence.

#![cfg_attr(not(test), allow(dead_code))]

use super::tun::TunSocket;
use crate::pmtu::Family;

/// Bytes a TUN write reports beyond the IP packet: Linux `write` counts the
/// packet, Darwin `sendmsg` also counts its 4-byte address-family prefix.
#[cfg(target_os = "linux")]
const TUN_WRITE_PREFIX: usize = 0;
#[cfg(any(target_os = "macos", target_os = "ios", target_os = "tvos"))]
const TUN_WRITE_PREFIX: usize = 4;

/// Where feedback is written. `TunSocket` is the production sink; tests use
/// a recording fake.
pub(crate) trait FeedbackSink {
    /// Bytes the write count includes in front of the IP packet.
    fn reported_prefix(&self) -> usize;
    fn write4(&self, packet: &[u8]) -> usize;
    fn write6(&self, packet: &[u8]) -> usize;
}

impl FeedbackSink for TunSocket {
    fn reported_prefix(&self) -> usize {
        TUN_WRITE_PREFIX
    }

    fn write4(&self, packet: &[u8]) -> usize {
        TunSocket::write4(self, packet)
    }

    fn write6(&self, packet: &[u8]) -> usize {
        TunSocket::write6(self, packet)
    }
}

/// The outcome of one write attempt. Only an exact, complete count is
/// `Injected`; a zero, short or inconsistent count is `Incomplete` and is
/// not retried here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Injection {
    Injected {
        family: Family,
        len: usize,
    },
    Incomplete {
        family: Family,
        len: usize,
        /// IP bytes the sink reported, after removing its prefix.
        written: usize,
        /// The raw count the sink returned.
        reported: usize,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum InjectError {
    /// Empty, or neither IPv4 nor IPv6: nothing was written.
    NotIpPacket,
}

/// Write one generated feedback packet to the sink of its IP family, once.
pub(crate) fn inject_feedback<S: FeedbackSink + ?Sized>(
    sink: &S,
    packet: &[u8],
) -> Result<Injection, InjectError> {
    let family = match packet.first().map(|b| b >> 4) {
        Some(4) => Family::Ipv4,
        Some(6) => Family::Ipv6,
        _ => return Err(InjectError::NotIpPacket),
    };
    let reported = match family {
        Family::Ipv4 => sink.write4(packet),
        Family::Ipv6 => sink.write6(packet),
    };
    let len = packet.len();
    let prefix = sink.reported_prefix();
    if prefix.checked_add(len) == Some(reported) {
        Ok(Injection::Injected { family, len })
    } else {
        Ok(Injection::Incomplete {
            family,
            len,
            written: reported.saturating_sub(prefix).min(len),
            reported,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::noise::{Tunn, TunnResult};
    use crate::pmtu::inner::{
        classify_inner, make_feedback, FeedbackContext, FeedbackLimiter, FeedbackOutcome,
        InnerDisposition, LinkLayer, SharedFeedbackLimiter,
    };
    use crate::pmtu::{InnerIpBytes, MonotonicMillis};
    use crate::x25519;
    use rand_core::OsRng;
    use std::cell::RefCell;
    use std::net::{Ipv4Addr, Ipv6Addr};

    /// Records every write and returns a scripted count.
    struct Recording {
        prefix: usize,
        /// `None` reports a complete write for the configured prefix.
        count: Option<usize>,
        writes: RefCell<Vec<(Family, Vec<u8>)>>,
    }

    impl Recording {
        fn new(prefix: usize, count: Option<usize>) -> Self {
            Self {
                prefix,
                count,
                writes: RefCell::new(Vec::new()),
            }
        }

        fn record(&self, family: Family, packet: &[u8]) -> usize {
            self.writes.borrow_mut().push((family, packet.to_vec()));
            self.count.unwrap_or(self.prefix + packet.len())
        }
    }

    impl FeedbackSink for Recording {
        fn reported_prefix(&self) -> usize {
            self.prefix
        }

        fn write4(&self, packet: &[u8]) -> usize {
            self.record(Family::Ipv4, packet)
        }

        fn write6(&self, packet: &[u8]) -> usize {
            self.record(Family::Ipv6, packet)
        }
    }

    const SRC4: [u8; 4] = [192, 168, 7, 10];
    const SRC6: [u8; 16] = [0xfd, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10];

    fn ipv4_df(len: usize) -> Vec<u8> {
        let mut p = vec![0u8; len];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(len as u16).to_be_bytes());
        p[6] = 0x40;
        p[8] = 64;
        p[9] = 17;
        p[12..16].copy_from_slice(&SRC4);
        p[16..20].copy_from_slice(&[198, 51, 100, 20]);
        let mut sum: u32 = 0;
        for w in p[..20].chunks(2) {
            sum += u32::from(u16::from_be_bytes([w[0], w[1]]));
        }
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        p[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
        p
    }

    fn ipv6(len: usize) -> Vec<u8> {
        let mut p = vec![0u8; len];
        p[0] = 0x60;
        p[4..6].copy_from_slice(&((len - 40) as u16).to_be_bytes());
        p[6] = 17;
        p[7] = 64;
        p[8..24].copy_from_slice(&SRC6);
        p[24] = 0x20;
        p[25] = 0x01;
        p[39] = 0x20;
        p
    }

    fn context() -> FeedbackContext {
        FeedbackContext {
            local_ipv4: Some(Ipv4Addr::new(10, 9, 0, 1)),
            local_ipv6: Some("fd00:9::1".parse::<Ipv6Addr>().unwrap()),
            link_layer: Some(LinkLayer::Unicast),
            ipv4_directed_broadcast_destination: Some(false),
            source_not_unique: Some(false),
        }
    }

    /// Generated feedback for an oversized packet, through the real helper.
    fn feedback_for(packet: &[u8]) -> Vec<u8> {
        let mut peer = FeedbackLimiter::new();
        let mut shared = SharedFeedbackLimiter::new();
        let mut dst = vec![0u8; 1500];
        match make_feedback(
            packet,
            InnerIpBytes(1280),
            &context(),
            MonotonicMillis(1),
            &mut peer,
            &mut shared,
            &mut dst,
        ) {
            Ok(FeedbackOutcome::Generated { len, .. }) => dst[..len].to_vec(),
            other => panic!("expected feedback, got {:?}", other),
        }
    }

    #[test]
    fn feedback_injection_routes_ip_family() {
        let v4 = feedback_for(&ipv4_df(1400));
        let v6 = feedback_for(&ipv6(1400));
        for (packet, family) in [(&v4, Family::Ipv4), (&v6, Family::Ipv6)] {
            let sink = Recording::new(0, None);
            assert_eq!(
                inject_feedback(&sink, packet),
                Ok(Injection::Injected {
                    family,
                    len: packet.len()
                })
            );
            let writes = sink.writes.borrow();
            assert_eq!(writes.len(), 1, "exactly one write");
            assert_eq!(writes[0].0, family, "family-specific TUN write");
            assert_eq!(&writes[0].1, packet, "bytes unchanged");
        }
        // The injected packets are addressed to the original sources.
        assert_eq!(&v4[16..20], &SRC4);
        assert_eq!(&v6[24..40], &SRC6);
        // Anything else is refused before a write.
        for bad in [&[][..], &[0x50, 0, 0, 0][..], &[0x00][..]] {
            let sink = Recording::new(0, None);
            assert_eq!(inject_feedback(&sink, bad), Err(InjectError::NotIpPacket));
            assert!(sink.writes.borrow().is_empty());
        }
    }

    #[test]
    fn feedback_injection_reports_zero_and_short_writes() {
        let packet = feedback_for(&ipv4_df(1400));
        let len = packet.len();
        for count in [0usize, 1, len - 1] {
            let sink = Recording::new(0, Some(count));
            assert_eq!(
                inject_feedback(&sink, &packet),
                Ok(Injection::Incomplete {
                    family: Family::Ipv4,
                    len,
                    written: count,
                    reported: count
                })
            );
            assert_eq!(sink.writes.borrow().len(), 1, "no automatic second write");
        }
        let packet = feedback_for(&ipv6(1400));
        let sink = Recording::new(0, Some(0));
        assert!(matches!(
            inject_feedback(&sink, &packet),
            Ok(Injection::Incomplete { written: 0, .. })
        ));
        assert_eq!(sink.writes.borrow().len(), 1);
    }

    #[test]
    fn feedback_injection_normalizes_platform_counts() {
        let packet = feedback_for(&ipv4_df(1400));
        let len = packet.len();
        // Linux: the count is the IP packet.
        let linux = Recording::new(0, Some(len));
        assert!(matches!(
            inject_feedback(&linux, &packet),
            Ok(Injection::Injected { .. })
        ));
        // Darwin: the count includes the 4-byte family prefix.
        let darwin = Recording::new(4, Some(len + 4));
        assert_eq!(
            inject_feedback(&darwin, &packet),
            Ok(Injection::Injected {
                family: Family::Ipv4,
                len
            })
        );
        let cases = [
            // Prefix only partly written.
            (3usize, 0usize),
            // Prefix written, no packet bytes.
            (4, 0),
            // Prefix and a short packet.
            (len, len - 4),
            (len + 3, len - 1),
            // More than was offered: inconsistent, not success.
            (len + 5, len),
        ];
        for (reported, written) in cases {
            let sink = Recording::new(4, Some(reported));
            assert_eq!(
                inject_feedback(&sink, &packet),
                Ok(Injection::Incomplete {
                    family: Family::Ipv4,
                    len,
                    written,
                    reported
                }),
                "reported {}",
                reported
            );
        }
        // A Linux count that happens to equal packet + 4 is not success.
        let linux = Recording::new(0, Some(len + 4));
        assert!(matches!(
            inject_feedback(&linux, &packet),
            Ok(Injection::Incomplete { .. })
        ));
        #[cfg(target_os = "linux")]
        assert_eq!(TUN_WRITE_PREFIX, 0);
    }

    fn handshaken() -> (Tunn, Tunn) {
        let a_secret = x25519::StaticSecret::random_from_rng(OsRng);
        let b_secret = x25519::StaticSecret::random_from_rng(OsRng);
        let a_public = x25519::PublicKey::from(&a_secret);
        let b_public = x25519::PublicKey::from(&b_secret);
        let mut a = Tunn::new(
            a_secret, b_public, None, None, 1, None, 0, 0, 0, 0, 0, 0, 0, 0,
        )
        .unwrap();
        let mut b = Tunn::new(
            b_secret, a_public, None, None, 2, None, 0, 0, 0, 0, 0, 0, 0, 0,
        )
        .unwrap();
        let mut buf = vec![0u8; 2048];
        let init = match a.format_handshake_initiation(&mut buf, false) {
            TunnResult::WriteToNetwork(p) => p.to_vec(),
            other => panic!("initiation: {:?}", other),
        };
        let mut buf = vec![0u8; 2048];
        let response = match b.decapsulate(None, &init, &mut buf) {
            TunnResult::WriteToNetwork(p) => p.to_vec(),
            other => panic!("response: {:?}", other),
        };
        let mut buf = vec![0u8; 2048];
        let keepalive = match a.decapsulate(None, &response, &mut buf) {
            TunnResult::WriteToNetwork(p) => p.to_vec(),
            other => panic!("keepalive: {:?}", other),
        };
        let mut buf = vec![0u8; 2048];
        assert!(matches!(
            b.decapsulate(None, &keepalive, &mut buf),
            TunnResult::Done
        ));
        (a, b)
    }

    /// The legacy Device TUN path encapsulates with `Tunn::encapsulate`
    /// (`register_iface_handler`). With no Task 4 owner, an inner packet the
    /// helper would classify as oversized still takes that path unchanged:
    /// encrypted whole, delivered whole, no feedback produced.
    #[test]
    fn inner_helper_is_not_installed_on_legacy_paths() {
        let (mut a, mut b) = handshaken();
        let v4 = ipv4_df(1400);
        let v6 = ipv6(1400);
        assert!(matches!(
            classify_inner(&v4, InnerIpBytes(1280)),
            Ok(InnerDisposition::Ipv4DfDenied { .. })
        ));
        assert!(matches!(
            classify_inner(&v6, InnerIpBytes(1280)),
            Ok(InnerDisposition::Ipv6TooBig { .. })
        ));
        for packet in [&v4, &v6] {
            let mut wire = vec![0u8; 2048];
            let ciphertext = match a.encapsulate(packet, &mut wire) {
                TunnResult::WriteToNetwork(c) => c.to_vec(),
                other => panic!("legacy encapsulate changed: {:?}", other),
            };
            assert!(
                ciphertext.len() > packet.len(),
                "the whole packet is sealed"
            );
            let mut plain = vec![0u8; 2048];
            match b.decapsulate(None, &ciphertext, &mut plain) {
                TunnResult::WriteToTunnelV4(p, _) | TunnResult::WriteToTunnelV6(p, _) => {
                    assert_eq!(&p[..], &packet[..], "delivered unchanged")
                }
                other => panic!("legacy decapsulate changed: {:?}", other),
            }
            // Nothing else is queued: no feedback, no fragments.
            assert!(matches!(
                a.decapsulate(None, &[], &mut wire),
                TunnResult::Done
            ));
        }
    }
}
