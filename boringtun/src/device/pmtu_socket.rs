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
//! The `unsafe` here is confined to `setsockopt`/`getsockopt`/`ioctl`, the
//! one rtnetlink route query (`socket`/`sendto`/`recv`) and
//! `if_indextoname` calls on descriptors and buffers this module owns, each
//! checked and with sizes from `size_of`.

use std::convert::TryFrom;
use std::io;
use std::mem::{size_of, MaybeUninit};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::unix::io::{AsRawFd, FromRawFd};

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

/// The family's extended-error option (`IP_RECVERR` / `IPV6_RECVERR`).
fn recverr_option(ipv6: bool) -> (libc::c_int, libc::c_int) {
    if ipv6 {
        (libc::IPPROTO_IPV6, libc::IPV6_RECVERR)
    } else {
        (libc::IPPROTO_IP, libc::IP_RECVERR)
    }
}

/// Turn on the family's extended-error queue on a qualified socket that is
/// about to be bound and connected for one peer (stage 7.L OS hints), and
/// read it back. Only at creation: nothing toggles it later, and a shared
/// or wildcard socket never gets it (Q-L8: a reuse-port group delivers an
/// ICMP error by the quoted tuple, not to the sender). An error, or a
/// read-back that differs, fails the creation like any other qualification
/// option. Lab Q-L6: the option changes no qualification read-back.
pub(crate) fn enable_recverr(sock: &Socket, ipv6: bool) -> io::Result<()> {
    let (level, name) = recverr_option(ipv6);
    setsockopt_int(sock, level, name, 1)?;
    if !recverr_enabled(sock, ipv6)? {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "extended-error option read-back failed",
        ));
    }
    Ok(())
}

/// Whether `sock` carries the family's extended-error option.
pub(crate) fn recverr_enabled(sock: &Socket, ipv6: bool) -> io::Result<bool> {
    let (level, name) = recverr_option(ipv6);
    Ok(getsockopt_int(sock, level, name)? == 1)
}

/// The kernel's cached path MTU of a connected socket (`IP_MTU` /
/// `IPV6_MTU`): a diagnostic only. Nothing sizes a datagram from it -- it
/// has no age, a PTB updates it without validation, and a PROBE socket
/// ignores it (lab Q-L7).
pub(crate) fn cached_path_mtu(sock: &Socket, ipv6: bool) -> io::Result<u32> {
    let v = if ipv6 {
        getsockopt_int(sock, libc::IPPROTO_IPV6, libc::IPV6_MTU)?
    } else {
        getsockopt_int(sock, libc::IPPROTO_IP, libc::IP_MTU)?
    };
    u32::try_from(v).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))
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

/// The local facts of the route one UDP flow toward an endpoint takes: the
/// interface the kernel's route actually sends it out of (not the interface
/// the selected source address is assigned to -- a route may leave through
/// another link), the source the route selects, and the egress link's MTU.
/// The lookup is the kernel's own (`RTM_GETROUTE`, as `ip route get`), with
/// the inputs that select the route for this flow: destination and family,
/// fwmark, UDP and its ports, the caller's uid and an IPv6 scope's
/// interface. Nothing is sent. The link MTU is the local physical ceiling
/// (L), never the kernel's cached path-MTU estimate (a route's MTU metric is
/// not read) and never the TUN MTU. A failed lookup is an error: the caller
/// must not treat an unknown route as unlimited.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RouteFacts {
    pub(crate) local: IpAddr,
    pub(crate) ifindex: u32,
    pub(crate) if_mtu: u32,
}

/// The routing inputs that come from the socket a flow leaves from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct FlowSource {
    /// The socket's concrete source address: a connected socket's (its
    /// route was chosen for that source, which a source-address rule can
    /// send through another link). `None` for a wildcard-bound socket,
    /// whose unconnected sends the kernel routes without a source.
    pub(crate) addr: Option<IpAddr>,
    pub(crate) port: Option<u16>,
    /// The uid the kernel routes the socket's flows as (`sk_uid`, which
    /// `fstat` on the socket reports): the uid that created it or a later
    /// `fchown`, not necessarily the process's current uid.
    pub(crate) uid: Option<u32>,
}

impl FlowSource {
    /// The routing inputs of `sock`: its local address (a wildcard address
    /// is no source) and port, and its owner uid. Unreadable parts are
    /// `None`.
    pub(crate) fn of(sock: &Socket) -> Self {
        let local = sock.local_addr().ok().and_then(|a| a.as_socket());
        let mut st = MaybeUninit::<libc::stat>::uninit();
        // Safety: fstat writes a whole `stat` for an open descriptor.
        let uid = (unsafe { libc::fstat(sock.as_raw_fd(), st.as_mut_ptr()) } == 0)
            // Safety: initialized by the successful fstat above.
            .then(|| unsafe { st.assume_init() }.st_uid);
        FlowSource {
            addr: local.map(|a| a.ip()).filter(|ip| !ip.is_unspecified()),
            port: local.map(|a| a.port()),
            uid,
        }
    }
}

/// [`route_facts_from`] with no socket (tests).
#[cfg(test)]
pub(crate) fn route_facts(remote: SocketAddr, fwmark: Option<u32>) -> io::Result<RouteFacts> {
    route_facts_from(remote, fwmark, FlowSource::default())
}

/// The route facts of the flow from the socket described by `from` to
/// `remote` under `fwmark`.
///
/// A concrete source (a connected socket) is part of the lookup. IPv4
/// routes a connected socket for the source it selected (the connect looks
/// the route up again with it), so a source-address rule decides its link:
/// that lookup is the socket's route. IPv6 picks the source after the route
/// and does not look up again, so a wildcard-bound connected socket keeps
/// the destination's route; which of the two applies is the kernel's
/// choice, not something to bet on. For IPv6 both are looked up and the
/// smaller link MTU is the ceiling: never above either route's link, and
/// both must succeed.
pub(crate) fn route_facts_from(
    remote: SocketAddr,
    fwmark: Option<u32>,
    from: FlowSource,
) -> io::Result<RouteFacts> {
    let facts = route_facts_once(remote, fwmark, from)?;
    match (remote, from.addr) {
        (SocketAddr::V6(_), Some(_)) => {
            let unsourced = FlowSource { addr: None, ..from };
            let other = route_facts_once(remote, fwmark, unsourced)?;
            Ok(if other.if_mtu < facts.if_mtu {
                RouteFacts {
                    local: facts.local,
                    ..other
                }
            } else {
                facts
            })
        }
        _ => Ok(facts),
    }
}

/// One route lookup for `from` and that link's MTU.
fn route_facts_once(
    remote: SocketAddr,
    fwmark: Option<u32>,
    from: FlowSource,
) -> io::Result<RouteFacts> {
    let egress = route_get(remote, fwmark, from)?;
    // A connected socket's own source; else the route's preferred source;
    // else the one source selection gives.
    let local = match (from.addr, egress.prefsrc) {
        (Some(src), _) | (None, Some(src)) => src,
        (None, None) => selected_source(remote, fwmark)?,
    };
    let mut name = [0 as libc::c_char; libc::IFNAMSIZ];
    // Safety: if_indextoname writes at most IFNAMSIZ bytes, NUL-terminated.
    if unsafe { libc::if_indextoname(egress.oif, name.as_mut_ptr()) }.is_null() {
        return Err(io::Error::last_os_error());
    }
    let sock = Socket::new(
        Domain::for_address(remote),
        Type::DGRAM,
        Some(Protocol::UDP),
    )?;
    let if_mtu = interface_mtu(&sock, &name)?;
    Ok(RouteFacts {
        local,
        ifindex: egress.oif,
        if_mtu,
    })
}

/// The source a UDP `connect` selects (a route lookup only; nothing is
/// sent), for a route reply that names no preferred source.
fn selected_source(remote: SocketAddr, fwmark: Option<u32>) -> io::Result<IpAddr> {
    let sock = Socket::new(
        Domain::for_address(remote),
        Type::DGRAM,
        Some(Protocol::UDP),
    )?;
    if let Some(mark) = fwmark {
        sock.set_mark(mark)?;
    }
    sock.connect(&remote.into())?;
    Ok(sock
        .local_addr()?
        .as_socket()
        .ok_or_else(|| io::Error::from_raw_os_error(libc::EAFNOSUPPORT))?
        .ip())
}

// rtnetlink, as linux/netlink.h and linux/rtnetlink.h define it.
const NLMSG_HDRLEN: usize = 16;
const RTMSG_LEN: usize = 12;
const NLMSG_ERROR: u16 = 2;
const NLM_F_REQUEST: u16 = 1;
const RTM_NEWROUTE: u16 = 24;
const RTM_GETROUTE: u16 = 26;
const RTA_DST: u16 = 1;
const RTA_SRC: u16 = 2;
const RTA_OIF: u16 = 4;
const RTA_PREFSRC: u16 = 7;
const RTA_MARK: u16 = 16;
const RTA_UID: u16 = 25;
const RTA_IP_PROTO: u16 = 27;
const RTA_SPORT: u16 = 28;
const RTA_DPORT: u16 = 29;
const NLA_TYPE_MASK: u16 = 0x3fff;

/// What one route lookup answered.
#[derive(Debug)]
struct Egress {
    oif: u32,
    prefsrc: Option<IpAddr>,
}

fn put_attr(msg: &mut Vec<u8>, kind: u16, data: &[u8]) {
    msg.extend_from_slice(&((4 + data.len()) as u16).to_ne_bytes());
    msg.extend_from_slice(&kind.to_ne_bytes());
    msg.extend_from_slice(data);
    while msg.len() % 4 != 0 {
        msg.push(0);
    }
}

/// One `RTM_GETROUTE` for the flow, answered by the kernel's route lookup.
fn route_get(remote: SocketAddr, fwmark: Option<u32>, from: FlowSource) -> io::Result<Egress> {
    let (family, dst, scope) = match remote {
        SocketAddr::V4(a) => (libc::AF_INET, a.ip().octets().to_vec(), 0),
        SocketAddr::V6(a) => (libc::AF_INET6, a.ip().octets().to_vec(), a.scope_id()),
    };
    // A concrete source of the destination's family, as a full-length
    // prefix (`ip route get ... from SRC`); a wildcard socket gives none.
    let src = match (from.addr, remote) {
        (Some(IpAddr::V4(s)), SocketAddr::V4(_)) => Some(s.octets().to_vec()),
        (Some(IpAddr::V6(s)), SocketAddr::V6(_)) => Some(s.octets().to_vec()),
        _ => None,
    };
    let mut msg = vec![0u8; NLMSG_HDRLEN];
    // rtmsg: family, destination and source prefix lengths, the rest zero.
    msg.push(family as u8);
    msg.push((dst.len() * 8) as u8);
    msg.push(src.as_ref().map_or(0, |s| (s.len() * 8) as u8));
    msg.extend_from_slice(&[0u8; RTMSG_LEN - 3]);
    put_attr(&mut msg, RTA_DST, &dst);
    if let Some(src) = &src {
        put_attr(&mut msg, RTA_SRC, src);
    }
    if scope != 0 {
        put_attr(&mut msg, RTA_OIF, &scope.to_ne_bytes());
    }
    if let Some(mark) = fwmark {
        put_attr(&mut msg, RTA_MARK, &mark.to_ne_bytes());
    }
    // The socket's own uid; the process's only when no socket is given.
    // Safety: getuid has no preconditions.
    let uid = from.uid.unwrap_or_else(|| unsafe { libc::getuid() });
    put_attr(&mut msg, RTA_UID, &uid.to_ne_bytes());
    put_attr(&mut msg, RTA_IP_PROTO, &[libc::IPPROTO_UDP as u8]);
    if let Some(port) = from.port {
        put_attr(&mut msg, RTA_SPORT, &port.to_be_bytes());
    }
    put_attr(&mut msg, RTA_DPORT, &remote.port().to_be_bytes());
    let len = msg.len() as u32;
    msg[0..4].copy_from_slice(&len.to_ne_bytes());
    msg[4..6].copy_from_slice(&RTM_GETROUTE.to_ne_bytes());
    msg[6..8].copy_from_slice(&NLM_F_REQUEST.to_ne_bytes());
    msg[8..12].copy_from_slice(&1u32.to_ne_bytes());

    // Safety: plain socket creation; the descriptor is owned below.
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // Safety: `fd` is a fresh descriptor owned by nothing else.
    let fd = unsafe { std::os::unix::io::OwnedFd::from_raw_fd(fd) };
    let timeout = libc::timeval {
        tv_sec: 2,
        tv_usec: 0,
    };
    // Safety: a valid timeval for SO_RCVTIMEO on an open socket.
    unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &timeout as *const libc::timeval as *const libc::c_void,
            size_of::<libc::timeval>() as libc::socklen_t,
        );
    }
    // Safety: a zeroed sockaddr_nl names the kernel.
    let mut kernel: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    kernel.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    // Safety: `msg` and `kernel` are valid for the lengths given.
    let sent = unsafe {
        libc::sendto(
            fd.as_raw_fd(),
            msg.as_ptr() as *const libc::c_void,
            msg.len(),
            0,
            &kernel as *const libc::sockaddr_nl as *const libc::sockaddr,
            size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut buf = vec![0u8; 8192];
    // Safety: `buf` is writable for its length.
    let n = unsafe {
        libc::recv(
            fd.as_raw_fd(),
            buf.as_mut_ptr() as *mut libc::c_void,
            buf.len(),
            0,
        )
    };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    parse_route_reply(&buf[..n as usize])
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_ne_bytes(
        <[u8; 2]>::try_from(b.get(at..at + 2)?).ok()?,
    ))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(
        <[u8; 4]>::try_from(b.get(at..at + 4)?).ok()?,
    ))
}

/// The output interface and preferred source of a route reply; the
/// kernel's error, or EPROTO for a reply without an output interface.
fn parse_route_reply(reply: &[u8]) -> io::Result<Egress> {
    let bad = || io::Error::from_raw_os_error(libc::EPROTO);
    let mut at = 0;
    while at + NLMSG_HDRLEN <= reply.len() {
        let len = u32_at(reply, at).ok_or_else(bad)? as usize;
        let kind = u16_at(reply, at + 4).ok_or_else(bad)?;
        if len < NLMSG_HDRLEN || at + len > reply.len() {
            return Err(bad());
        }
        let body = &reply[at + NLMSG_HDRLEN..at + len];
        match kind {
            NLMSG_ERROR => {
                let errno = u32_at(body, 0).ok_or_else(bad)? as i32;
                if errno != 0 {
                    return Err(io::Error::from_raw_os_error(-errno));
                }
            }
            RTM_NEWROUTE => {
                let family = i32::from(*body.first().ok_or_else(bad)?);
                let mut oif = None;
                let mut prefsrc = None;
                let mut a = RTMSG_LEN;
                while a + 4 <= body.len() {
                    let alen = usize::from(u16_at(body, a).ok_or_else(bad)?);
                    let akind = u16_at(body, a + 2).ok_or_else(bad)? & NLA_TYPE_MASK;
                    if alen < 4 || a + alen > body.len() {
                        return Err(bad());
                    }
                    let data = &body[a + 4..a + alen];
                    match (akind, family, data.len()) {
                        (RTA_OIF, _, 4) => oif = u32_at(data, 0),
                        (RTA_PREFSRC, libc::AF_INET, 4) => {
                            prefsrc = Some(IpAddr::V4(Ipv4Addr::new(
                                data[0], data[1], data[2], data[3],
                            )))
                        }
                        (RTA_PREFSRC, libc::AF_INET6, 16) => {
                            let mut o = [0u8; 16];
                            o.copy_from_slice(data);
                            prefsrc = Some(IpAddr::V6(Ipv6Addr::from(o)));
                        }
                        _ => {}
                    }
                    a += (alen + 3) & !3;
                }
                return match oif {
                    Some(oif) if oif != 0 => Ok(Egress { oif, prefsrc }),
                    _ => Err(bad()),
                };
            }
            _ => {}
        }
        at += (len + 3) & !3;
    }
    Err(bad())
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

    /// Route facts name the route's egress interface, its source and its MTU.
    #[test]
    fn pmtu_socket_route_facts_loopback() {
        let facts = route_facts("127.0.0.1:9".parse().unwrap(), None).unwrap();
        assert_eq!(facts.local, IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert!(facts.ifindex > 0);
        assert!(facts.if_mtu >= 1280, "{:?}", facts);
    }

    fn nl(kind: u16, body: &[u8]) -> Vec<u8> {
        let mut m = Vec::new();
        m.extend_from_slice(&((NLMSG_HDRLEN + body.len()) as u32).to_ne_bytes());
        m.extend_from_slice(&kind.to_ne_bytes());
        m.extend_from_slice(&[0u8; 10]);
        m.extend_from_slice(body);
        m
    }

    /// A route reply yields its output interface and preferred source; a
    /// kernel error, a reply without an output interface and a truncated
    /// reply are errors, never a default interface.
    #[test]
    fn pmtu_socket_route_reply_parse() {
        let mut body = vec![libc::AF_INET as u8, 32];
        body.extend_from_slice(&[0u8; RTMSG_LEN - 2]);
        let mut with_src = body.clone();
        put_attr(&mut with_src, RTA_PREFSRC, &[10, 70, 1, 1]);
        put_attr(&mut with_src, RTA_OIF, &3u32.to_ne_bytes());
        let e = parse_route_reply(&nl(RTM_NEWROUTE, &with_src)).unwrap();
        assert_eq!((e.oif, e.prefsrc), (3, Some("10.70.1.1".parse().unwrap())));
        let mut no_oif = body.clone();
        put_attr(&mut no_oif, RTA_PREFSRC, &[10, 70, 1, 1]);
        let err = parse_route_reply(&nl(RTM_NEWROUTE, &no_oif)).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EPROTO));
        let mut nack = (-libc::ENETUNREACH).to_ne_bytes().to_vec();
        nack.extend_from_slice(&[0u8; 16]);
        let err = parse_route_reply(&nl(NLMSG_ERROR, &nack)).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::ENETUNREACH));
        let whole = nl(RTM_NEWROUTE, &with_src);
        let err = parse_route_reply(&whole[..whole.len() - 2]).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EPROTO));
        assert!(parse_route_reply(&[]).is_err());
    }

    fn ifindex_of(name: &str) -> u32 {
        let c = std::ffi::CString::new(name).unwrap();
        // Safety: a NUL-terminated name.
        unsafe { libc::if_nametoindex(c.as_ptr()) }
    }

    /// The first global IPv4 address assigned to a link other than `lo`,
    /// with that link's name.
    fn assigned_ipv4() -> Option<(Ipv4Addr, String)> {
        let out = std::process::Command::new("ip")
            .args(["-o", "-4", "addr", "show", "scope", "global"])
            .output()
            .ok()?;
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .find_map(|line| {
                let f: Vec<&str> = line.split_whitespace().collect();
                let link = f.get(1)?.to_string();
                let addr = f.get(3)?.split('/').next()?.parse().ok()?;
                (link != "lo").then_some((addr, link))
            })
    }

    /// The egress is the interface the kernel's route uses, not the one the
    /// selected source is assigned to: a host's own address is routed
    /// through `lo` though it is assigned to another link, whose MTU then
    /// differs. Unprivileged; skipped when no such address exists.
    #[test]
    fn pmtu_socket_route_facts_use_the_route_egress() {
        let Some((addr, assigned)) = assigned_ipv4() else {
            println!("skipped: no non-loopback IPv4 address here");
            return;
        };
        let facts = route_facts(SocketAddr::new(IpAddr::V4(addr), 9), None).unwrap();
        assert_eq!(facts.local, IpAddr::V4(addr));
        assert_ne!(ifindex_of(&assigned), ifindex_of("lo"));
        assert_eq!(
            facts.ifindex,
            ifindex_of("lo"),
            "{} is assigned to {} but routed through lo: {:?}",
            addr,
            assigned,
            facts
        );
        let lo = route_facts("127.0.0.1:9".parse().unwrap(), None).unwrap();
        assert_eq!(facts.if_mtu, lo.if_mtu, "the egress link's MTU");
    }

    /// The source on one link and the route out of another with a different
    /// MTU, in IPv4 and IPv6, an IPv6 link-local scope, an fwmark policy
    /// route, a source-address rule for a connected socket and a uid rule
    /// for a socket owned by another uid, against same-route and
    /// destination-only controls; the egress link's MTU caps a
    /// complete UDP payload. Privileged: it builds its own network namespace
    /// (unshared by this test's thread, gone when the thread ends) and runs
    /// only with `BORINGTUN_PMTU_EGRESS_NETNS=1` in the disposable lab.
    #[test]
    #[ignore]
    fn pmtu_socket_egress_namespace() {
        if std::env::var_os("BORINGTUN_PMTU_EGRESS_NETNS").is_none() {
            println!("pmtu_socket_egress_namespace: skipped, BORINGTUN_PMTU_EGRESS_NETNS unset");
            return;
        }
        // Safety: unshare affects only this thread's network namespace.
        assert_eq!(
            unsafe { libc::unshare(libc::CLONE_NEWNET) },
            0,
            "unshare: {}",
            io::Error::last_os_error()
        );
        let ip = |args: &str| {
            let s = std::process::Command::new("ip")
                .args(args.split_whitespace())
                .status()
                .unwrap();
            assert!(s.success(), "ip {}", args);
        };
        ip("link set lo up");
        for (name, mtu, v4, v6) in [
            ("d1", 1500, "10.70.1.1/24", "fd70:1::1/64"),
            ("d2", 1280, "10.70.2.1/24", "fd70:2::1/64"),
            ("d3", 1400, "10.70.3.1/24", "fd70:3::1/64"),
        ] {
            ip(&format!("link add {} type dummy", name));
            ip(&format!("link set {} mtu {} up", name, mtu));
            ip(&format!("addr add {} dev {}", v4, name));
            ip(&format!("-6 addr add {} dev {} nodad", v6, name));
        }
        ip("-6 addr add fe80::3/64 dev d3 nodad");
        // Routes whose egress is not the source's link.
        ip("route add 10.70.9.0/24 dev d2 src 10.70.1.1");
        ip("-6 route add fd70:9::/64 dev d2 src fd70:1::1");
        ip("rule add fwmark 7 table 70");
        ip("route add 10.70.9.0/24 dev d3 src 10.70.1.1 table 70");
        let (d1, d2, d3) = (ifindex_of("d1"), ifindex_of("d2"), ifindex_of("d3"));
        let check = |remote: &str, mark: Option<u32>, oif: u32, mtu: u32| {
            let remote: SocketAddr = remote.parse().unwrap();
            let f = route_facts(remote, mark).unwrap();
            assert_eq!(
                (f.ifindex, f.if_mtu),
                (oif, mtu),
                "{} mark {:?}: {:?}",
                remote,
                mark,
                f
            );
            f
        };
        let v4 = check("10.70.9.9:9", None, d2, 1280);
        assert_eq!(
            v4.local,
            "10.70.1.1".parse::<IpAddr>().unwrap(),
            "the source stays on d1"
        );
        check("10.70.1.9:9", None, d1, 1500);
        let v6 = check("[fd70:9::9]:9", None, d2, 1280);
        assert_eq!(v6.local, "fd70:1::1".parse::<IpAddr>().unwrap());
        check("[fd70:1::9]:9", None, d1, 1500);
        check(&format!("[fe80::9%{}]:9", d3), None, d3, 1400);
        check("10.70.9.9:9", Some(7), d3, 1400);
        // A connected socket is routed for its concrete source: the main
        // route to 10.70.8.0/24 leaves d1, a rule for d1's source address
        // sends that source's traffic out of d2. A destination-only lookup
        // finds d1; the socket's own inputs find d2, as the kernel does.
        ip("route add 10.70.8.0/24 dev d1");
        ip("rule add from 10.70.1.1 lookup 90 pref 100");
        ip("route add 10.70.8.0/24 dev d2 table 90");
        let route_mtu = |sock: &Socket| {
            let mut mtu: libc::c_int = 0;
            let mut len = size_of::<libc::c_int>() as libc::socklen_t;
            // Safety: an int option into an int buffer of the given length.
            let rc = unsafe {
                libc::getsockopt(
                    sock.as_raw_fd(),
                    libc::IPPROTO_IP,
                    libc::IP_MTU,
                    &mut mtu as *mut libc::c_int as *mut libc::c_void,
                    &mut len,
                )
            };
            assert_eq!(rc, 0, "IP_MTU");
            mtu as u32
        };
        let connected = |to: &str, uid: Option<u32>| {
            let to: SocketAddr = to.parse().unwrap();
            let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).unwrap();
            if let Some(uid) = uid {
                // Safety: fchown on an open socket descriptor.
                let rc = unsafe { libc::fchown(sock.as_raw_fd(), uid, u32::MAX) };
                assert_eq!(rc, 0, "fchown: {}", io::Error::last_os_error());
            }
            sock.bind(&SocketAddr::from(([0, 0, 0, 0], 0)).into())
                .unwrap();
            sock.connect(&to.into()).unwrap();
            (to, sock)
        };
        let (to8, s8) = connected("10.70.8.8:9", None);
        check("10.70.8.8:9", None, d1, 1500);
        let from = FlowSource::of(&s8);
        assert_eq!(from.addr, Some("10.70.1.1".parse().unwrap()), "{:?}", from);
        let f = route_facts_from(to8, None, from).unwrap();
        assert_eq!((f.ifindex, f.if_mtu), (d2, 1280), "{:?} {:?}", from, f);
        assert_eq!(route_mtu(&s8), 1280, "the kernel's connected route");
        // The socket's uid, not the process's: a socket handed to another
        // owner is routed as that owner (`sk_uid`).
        ip("route add 10.70.7.0/24 dev d1");
        ip("rule add uidrange 4242-4242 lookup 91 pref 90");
        ip("route add 10.70.7.0/24 dev d3 table 91");
        let (to7, s7) = connected("10.70.7.7:9", Some(4242));
        check("10.70.7.7:9", None, d1, 1500);
        let from = FlowSource::of(&s7);
        assert_eq!(from.uid, Some(4242), "{:?}", from);
        let f = route_facts_from(to7, None, from).unwrap();
        assert_eq!((f.ifindex, f.if_mtu), (d3, 1400), "{:?} {:?}", from, f);
        assert_eq!(
            route_mtu(&s7),
            1400,
            "the kernel routes the socket as its owner"
        );
        // No route: the lookup fails instead of naming some interface.
        let none = route_facts("10.99.0.1:9".parse().unwrap(), None).unwrap_err();
        assert_eq!(none.raw_os_error(), Some(libc::ENETUNREACH), "{}", none);
        // The egress MTU caps a complete UDP payload on a qualified socket.
        let sock = new_shared(false, 0, None).unwrap();
        let to: SockAddr = "10.70.9.9:9".parse::<SocketAddr>().unwrap().into();
        let cap = (1280 - IPV4_HEADER - UDP_HEADER) as usize;
        assert_eq!(sock.send_to(&vec![0u8; cap], &to).unwrap(), cap);
        let over = sock.send_to(&vec![0u8; cap + 1], &to).unwrap_err();
        assert_eq!(over.raw_os_error(), Some(libc::EMSGSIZE), "{}", over);
        println!("pmtu_socket_egress_namespace: ok, IPv4 cap {} on d2", cap);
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
