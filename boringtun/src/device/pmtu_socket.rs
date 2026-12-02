// Copyright (c) 2026 Vadim Smirnov (doing business as WireSock). All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

//! Linux qualified direct-UDP sockets for the DPLPMTUD Device owner.
//!
//! A qualified socket has a fixed, read-back egress policy for its whole
//! lifetime: IPv4 `IP_MTU_DISCOVER = IP_PMTUDISC_PROBE` (DF set, the cached
//! path MTU ignored, no local fragmentation), IPv6 `IPV6_MTU_DISCOVER =
//! IPV6_PMTUDISC_PROBE` plus `IPV6_DONTFRAG = 1` (no source fragment), and no
//! UDP segmentation or receive coalescing. Nothing toggles these around a
//! send; a legacy socket is never changed. A setting that cannot be read
//! back exactly leaves the socket unqualified, and nothing is published.
//!
//! The socket options alone are not the qualification evidence: the
//! namespace smoke (`tests/pmtu/task4_socket_smoke.sh`) observes the wire.
//!
//! Exact receive: every Device receive into a qualified or legacy socket
//! uses a `MAX_UDP_SIZE` (65535) buffer, which is at least the largest UDP
//! payload a datagram without an IPv6 jumbogram can carry (65527), and
//! `UDP_GRO` is verified off, so the kernel cannot truncate or coalesce a
//! received datagram and the received length is the original U.
//!
//! The `unsafe` here is confined to `setsockopt`/`getsockopt`/`ioctl`/
//! `getifaddrs` calls on descriptors and buffers this module owns, each
//! checked and with sizes from `size_of`.

use std::convert::TryFrom;
use std::io;
use std::mem::{size_of, MaybeUninit};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::unix::io::AsRawFd;

use socket2::{Domain, Protocol, SockAddr, Socket, Type};

/// Never-reused semantic identities of the qualified egress sockets a
/// DPLPMTUD owner pins its outputs to: shared sockets and connected
/// sockets alike. Separate from the diagnostic generations on purpose:
/// those fall back to `Untracked` once spent, which is fine for logging and
/// unsound for correctness. These hand out `1..=u64::MAX` once each, then
/// nothing: an exhausted allocator fails closed (no identity, no egress).
pub(crate) struct SemanticIds {
    next: std::sync::atomic::AtomicU64,
}

impl SemanticIds {
    const fn new() -> Self {
        Self {
            next: std::sync::atomic::AtomicU64::new(1),
        }
    }

    #[cfg(test)]
    pub(crate) const fn starting_at(next: u64) -> Self {
        Self {
            next: std::sync::atomic::AtomicU64::new(next),
        }
    }

    pub(crate) fn allocate(&self) -> Option<u64> {
        use std::sync::atomic::Ordering;
        self.next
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
}

static SEMANTIC: SemanticIds = SemanticIds::new();

/// A semantic identity for a socket that now exists, or `None` once spent.
pub(crate) fn semantic_id() -> Option<u64> {
    SEMANTIC.allocate()
}

/// The largest UDP payload a non-jumbogram datagram carries: IPv6 65535 - 8.
pub(crate) const MAX_NON_JUMBO_UDP_PAYLOAD: usize = 65527;
const _: () = assert!(super::MAX_UDP_SIZE >= MAX_NON_JUMBO_UDP_PAYLOAD);

/// Outer header bytes a qualified socket emits: a plain IPv4 header with no
/// options (nothing sets `IP_OPTIONS`) or a plain IPv6 header with no
/// extension headers (nothing sets sticky ancillary options).
pub(crate) const IPV4_HEADER: u32 = 20;
pub(crate) const IPV6_HEADER: u32 = 40;
pub(crate) const UDP_HEADER: u32 = 8;

/// What the read-back found on one socket. Each flag is a fact observed on
/// this socket, never a default.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Readback {
    /// The PMTU-discovery mode is PROBE: DF set and the cache ignored.
    pub(crate) probe: bool,
    /// IPv6 only: DONTFRAG is on; IPv4 PROBE never fragments locally.
    pub(crate) dont_fragment: bool,
    /// UDP segmentation offload is off (0).
    pub(crate) no_segment: bool,
    /// UDP receive coalescing is off.
    pub(crate) no_gro: bool,
}

impl Readback {
    pub(crate) fn qualified(self) -> bool {
        self.probe && self.dont_fragment && self.no_segment && self.no_gro
    }
}

fn setsockopt_int(
    sock: &Socket,
    level: libc::c_int,
    name: libc::c_int,
    value: libc::c_int,
) -> io::Result<()> {
    // Safety: a valid descriptor, a pointer to a live c_int and its size.
    let rc = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            level,
            name,
            &value as *const libc::c_int as *const libc::c_void,
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn getsockopt_int(sock: &Socket, level: libc::c_int, name: libc::c_int) -> io::Result<libc::c_int> {
    let mut value: libc::c_int = 0;
    let mut len = size_of::<libc::c_int>() as libc::socklen_t;
    // Safety: a valid descriptor, a pointer to a live c_int and its size,
    // which the kernel may only shrink.
    let rc = unsafe {
        libc::getsockopt(
            sock.as_raw_fd(),
            level,
            name,
            &mut value as *mut libc::c_int as *mut libc::c_void,
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if len as usize != size_of::<libc::c_int>() {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }
    Ok(value)
}

/// Apply the qualified egress policy to `sock` and read every setting back.
/// An error from a set is returned; a read-back that differs is reported in
/// the `Readback` so the caller can refuse to publish the socket.
pub(crate) fn qualify(sock: &Socket, ipv6: bool) -> io::Result<Readback> {
    if ipv6 {
        setsockopt_int(
            sock,
            libc::IPPROTO_IPV6,
            libc::IPV6_MTU_DISCOVER,
            libc::IPV6_PMTUDISC_PROBE,
        )?;
        setsockopt_int(sock, libc::IPPROTO_IPV6, libc::IPV6_DONTFRAG, 1)?;
    } else {
        setsockopt_int(
            sock,
            libc::IPPROTO_IP,
            libc::IP_MTU_DISCOVER,
            libc::IP_PMTUDISC_PROBE,
        )?;
    }
    readback(sock, ipv6)
}

/// Read the egress policy of `sock` without changing it.
pub(crate) fn readback(sock: &Socket, ipv6: bool) -> io::Result<Readback> {
    let (probe, dont_fragment) = if ipv6 {
        (
            getsockopt_int(sock, libc::IPPROTO_IPV6, libc::IPV6_MTU_DISCOVER)?
                == libc::IPV6_PMTUDISC_PROBE,
            getsockopt_int(sock, libc::IPPROTO_IPV6, libc::IPV6_DONTFRAG)? == 1,
        )
    } else {
        (
            getsockopt_int(sock, libc::IPPROTO_IP, libc::IP_MTU_DISCOVER)?
                == libc::IP_PMTUDISC_PROBE,
            // DF is set by PROBE itself; the kernel then refuses rather than
            // fragments a datagram above the device MTU.
            true,
        )
    };
    let no_segment = getsockopt_int(sock, libc::SOL_UDP, libc::UDP_SEGMENT)? == 0;
    let no_gro = getsockopt_int(sock, libc::SOL_UDP, libc::UDP_GRO)? == 0;
    Ok(Readback {
        probe,
        dont_fragment,
        no_segment,
        no_gro,
    })
}

/// A new qualified, unconnected socket bound to `port` in the listener's
/// reuse-port group, with `fwmark` applied before the bind. Not published
/// unless every read-back holds.
pub(crate) fn new_shared(ipv6: bool, port: u16, fwmark: Option<u32>) -> io::Result<Socket> {
    let domain = if ipv6 { Domain::IPV6 } else { Domain::IPV4 };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    super::configure_udp_sharing(&sock)?;
    if ipv6 {
        sock.set_only_v6(true)?;
    }
    if let Some(mark) = fwmark {
        sock.set_mark(mark)?;
    }
    let readback = qualify(&sock, ipv6)?;
    if !readback.qualified() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("qualified socket read-back failed: {:?}", readback),
        ));
    }
    let bind: SockAddr = if ipv6 {
        SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, port, 0, 0).into()
    } else {
        SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port).into()
    };
    sock.bind(&bind)?;
    sock.set_nonblocking(true)?;
    Ok(sock)
}

/// The local facts of the route toward one endpoint: the source address the
/// kernel selects, the interface that owns it and that interface's MTU. A
/// UDP `connect` on a throwaway socket is a route lookup only; nothing is
/// sent. The interface MTU is the local physical ceiling (L), never the
/// kernel's cached path-MTU estimate and never the TUN MTU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RouteFacts {
    pub(crate) local: IpAddr,
    pub(crate) ifindex: u32,
    pub(crate) if_mtu: u32,
}

pub(crate) fn route_facts(remote: SocketAddr, fwmark: Option<u32>) -> io::Result<RouteFacts> {
    let sock = Socket::new(
        Domain::for_address(remote),
        Type::DGRAM,
        Some(Protocol::UDP),
    )?;
    if let Some(mark) = fwmark {
        sock.set_mark(mark)?;
    }
    sock.connect(&remote.into())?;
    let local = sock
        .local_addr()?
        .as_socket()
        .ok_or_else(|| io::Error::from_raw_os_error(libc::EAFNOSUPPORT))?
        .ip();
    let (ifindex, name) = interface_of(local)?;
    let if_mtu = interface_mtu(&sock, &name)?;
    Ok(RouteFacts {
        local,
        ifindex,
        if_mtu,
    })
}

/// The interface that has `local` assigned, by walking `getifaddrs`.
fn interface_of(local: IpAddr) -> io::Result<(u32, [libc::c_char; libc::IFNAMSIZ])> {
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // Safety: getifaddrs writes a list head we free below exactly once.
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut found = None;
    let mut cur = head;
    while !cur.is_null() {
        // Safety: `cur` is a node of the list getifaddrs returned, unfreed.
        let ifa = unsafe { &*cur };
        cur = ifa.ifa_next;
        if ifa.ifa_addr.is_null() || ifa.ifa_name.is_null() {
            continue;
        }
        // Safety: a non-null sockaddr from getifaddrs of the family it names.
        let family = unsafe { (*ifa.ifa_addr).sa_family } as libc::c_int;
        let addr = match family {
            libc::AF_INET => {
                let sin = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
                IpAddr::V4(Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr)))
            }
            libc::AF_INET6 => {
                let sin6 = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in6) };
                IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.s6_addr))
            }
            _ => continue,
        };
        if addr == local {
            let mut name = [0 as libc::c_char; libc::IFNAMSIZ];
            // Safety: ifa_name is a NUL-terminated string of at most IFNAMSIZ.
            let src = unsafe { std::ffi::CStr::from_ptr(ifa.ifa_name) }.to_bytes();
            if src.len() >= libc::IFNAMSIZ {
                continue;
            }
            for (d, s) in name.iter_mut().zip(src) {
                *d = *s as libc::c_char;
            }
            // Safety: `name` is NUL-terminated (zero-filled, shorter than IFNAMSIZ).
            let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
            if index != 0 {
                found = Some((index, name));
                break;
            }
        }
    }
    // Safety: the head getifaddrs returned, freed once.
    unsafe { libc::freeifaddrs(head) };
    found.ok_or_else(|| io::Error::from_raw_os_error(libc::EADDRNOTAVAIL))
}

fn interface_mtu(sock: &Socket, name: &[libc::c_char; libc::IFNAMSIZ]) -> io::Result<u32> {
    let mut req = MaybeUninit::<libc::ifreq>::zeroed();
    // Safety: a zeroed ifreq is valid; the name fits ifr_name exactly.
    let req = unsafe {
        let r = req.as_mut_ptr();
        (*r).ifr_name.copy_from_slice(name);
        if libc::ioctl(sock.as_raw_fd(), libc::SIOCGIFMTU as _, r) != 0 {
            return Err(io::Error::last_os_error());
        }
        req.assume_init()
    };
    // Safety: SIOCGIFMTU filled the ifru_mtu member of the union.
    let mtu = unsafe { req.ifr_ifru.ifru_mtu };
    u32::try_from(mtu).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ipv6_available() -> bool {
        Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))
            .and_then(|s| s.bind(&SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0).into()))
            .is_ok()
    }

    /// A fresh qualified socket reads back PROBE, no local fragmentation and
    /// no offload in both families; a legacy socket does not.
    #[test]
    fn pmtu_socket_qualification_reads_back() {
        let legacy = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).unwrap();
        assert!(!readback(&legacy, false).unwrap().probe, "legacy default");
        let shared = new_shared(false, 0, None).unwrap();
        let r = readback(&shared, false).unwrap();
        assert!(r.qualified(), "{:?}", r);
        if ipv6_available() {
            let shared6 = new_shared(true, 0, None).unwrap();
            let r = readback(&shared6, true).unwrap();
            assert!(r.qualified(), "{:?}", r);
            let legacy6 = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP)).unwrap();
            assert!(!readback(&legacy6, true).unwrap().qualified());
        }
    }

    /// The largest IPv4 UDP payload arrives whole into the Device's receive
    /// buffer size, with its exact length: the exact-receive argument.
    #[test]
    fn pmtu_socket_full_buffer_receive_is_exact() {
        let rx = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).unwrap();
        rx.bind(&SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0).into())
            .unwrap();
        rx.set_recv_buffer_size(1 << 20).ok();
        let to = rx.local_addr().unwrap();
        let tx = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).unwrap();
        tx.set_send_buffer_size(1 << 20).ok();
        let payload = vec![0x5a; 65507];
        assert_eq!(tx.send_to(&payload, &to).unwrap(), 65507);
        let mut buf = vec![MaybeUninit::<u8>::uninit(); super::super::MAX_UDP_SIZE];
        let (n, _) = rx.recv_from(&mut buf).unwrap();
        assert_eq!(n, 65507);
        assert_eq!(
            getsockopt_int(&rx, libc::SOL_UDP, libc::UDP_GRO).unwrap(),
            0
        );
    }

    /// Route facts name the interface owning the selected source and its MTU.
    #[test]
    fn pmtu_socket_route_facts_loopback() {
        let facts = route_facts("127.0.0.1:9".parse().unwrap(), None).unwrap();
        assert_eq!(facts.local, IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert!(facts.ifindex > 0);
        assert!(facts.if_mtu >= 1280, "{:?}", facts);
    }

    /// The one privileged, namespace-only qualification smoke. Outside the
    /// harness, which sets the marker only inside its own dedicated
    /// namespaces (`tests/pmtu/task4_socket_smoke.sh`), it does nothing, so
    /// `cargo test -- --ignored` stays green. It then prints no result line,
    /// and the harness verifier requires one, so a skip never qualifies.
    #[test]
    #[ignore]
    fn pmtu_socket_namespace_smoke() {
        super::smoke::run();
    }
}

/// The namespace smoke body, driven by `tests/pmtu/task4_socket_smoke.sh`.
/// It uses the production factory (`new_shared`, `qualify`) and the
/// production single-attempt send boundary, never a reimplementation.
#[cfg(test)]
pub(crate) mod smoke {
    use super::*;
    use crate::device::udp_diagnostics::{
        diag_lock, single_send_attempt, single_send_to_attempt, AttemptMeta, DeviceUdpDiagnostics,
        DiagGen, Family as DiagFamily, ListenerId, Site, SocketRef,
    };
    use std::io::Write;

    pub(crate) const MARKER: &str = "BORINGTUN_PMTU_SMOKE_NETNS";

    fn env(name: &str) -> String {
        std::env::var(name).unwrap_or_else(|_| panic!("smoke: {} is not set", name))
    }

    /// Run one scenario named by the harness environment and print one JSON
    /// result line. Panics (test failure) on any unmet expectation.
    /// Without the marker (an ordinary `--ignored` run) it returns at once
    /// and touches no socket. A marker set to anything but the harness's
    /// namespace tag is a misconfigured harness and fails.
    pub(crate) fn run() {
        let Some(marker) = std::env::var_os(MARKER) else {
            println!(
                "pmtu_socket_namespace_smoke: skipped, {} unset (not inside the harness's \
                 network namespace; use tests/pmtu/task4_socket_smoke.sh)",
                MARKER
            );
            return;
        };
        assert!(
            marker.to_string_lossy().starts_with("dplpmtud-task4-"),
            "pmtu_socket_namespace_smoke runs only inside the harness's dedicated network \
             namespace ({} is {:?}); use tests/pmtu/task4_socket_smoke.sh",
            MARKER,
            marker
        );
        let mode = env("PMTU_SMOKE_MODE"); // shared | connected
        let remote: SocketAddr = env("PMTU_SMOKE_REMOTE").parse().expect("remote");
        let sizes: Vec<usize> = env("PMTU_SMOKE_SIZES")
            .split(',')
            .map(|s| s.parse().expect("size"))
            .collect();
        let expect: Vec<String> = env("PMTU_SMOKE_EXPECT")
            .split(',')
            .map(str::to_owned)
            .collect();
        assert_eq!(sizes.len(), expect.len());
        let ipv6 = remote.is_ipv6();
        let sock = match mode.as_str() {
            "shared" => new_shared(ipv6, 0, None).expect("qualified shared socket"),
            "connected" => {
                let s = new_shared(ipv6, 0, None).expect("qualified socket");
                s.connect(&remote.into()).expect("connect");
                s
            }
            "legacy" => {
                let domain = if ipv6 { Domain::IPV6 } else { Domain::IPV4 };
                Socket::new(domain, Type::DGRAM, Some(Protocol::UDP)).unwrap()
            }
            other => panic!("unknown mode {}", other),
        };
        let readback = readback(&sock, ipv6).expect("readback");
        let facts = route_facts(remote, None).ok();
        let g = diag_lock();
        let diag = DeviceUdpDiagnostics::for_tests(&g);
        let mut results = Vec::new();
        for (size, want) in sizes.iter().zip(&expect) {
            let payload = vec![0xa5u8; *size];
            let id = ListenerId {
                family: if ipv6 { DiagFamily::V6 } else { DiagFamily::V4 },
                gen: DiagGen::Untracked,
            };
            let meta = AttemptMeta {
                site: Site::PmtuShared,
                socket: SocketRef::Listener(id),
                dest: Some(remote),
            };
            let attempt = if mode == "connected" {
                single_send_attempt(&diag, &sock, meta, &payload)
            } else {
                single_send_to_attempt(&diag, &sock, meta, &payload, &remote.into())
            };
            let got = match &attempt.result {
                Ok(n) if *n == *size => "sent".to_owned(),
                Ok(n) => format!("short:{}", n),
                Err(e) if e.raw_os_error() == Some(libc::EMSGSIZE) => "emsgsize".to_owned(),
                Err(e) => format!("error:{}", e.raw_os_error().unwrap_or(-1)),
            };
            results.push(format!(
                "{{\"size\":{},\"expect\":\"{}\",\"result\":\"{}\"}}",
                size, want, got
            ));
            assert_eq!(&got, want, "size {} in mode {}", size, mode);
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        let line = format!(
            "PMTU_SMOKE_RESULT {{\"mode\":\"{}\",\"remote\":\"{}\",\"readback\":\"{:?}\",\
             \"route\":\"{:?}\",\"sends\":[{}]}}",
            mode,
            remote,
            readback,
            facts,
            results.join(",")
        );
        println!("{}", line);
        std::io::stdout().flush().ok();
    }
}
