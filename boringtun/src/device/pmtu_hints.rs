// Copyright (c) 2026 Vadim Smirnov (doing business as WireSock). All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

//! Linux error-queue acquisition for the DPLPMTUD Device owner (stage 7.L).
//!
//! Only a qualified connected socket of a hints-on peer carries the
//! extended-error option (set once, at creation). Its readiness handler
//! drains at most [`DRAIN_LIMIT`] entries with `MSG_ERRQUEUE` before any
//! ordinary receive, so a queued error can neither fill the queue nor keep
//! the level-triggered poller busy. Each entry is read into a plain
//! [`ErrRecord`] and adapted to the value-only [`HintReport`] of the pure
//! classifier (`crate::pmtu::hints`); nothing here grades, counts or
//! remembers a report, and nothing here can construct a validated hint.
//!
//! What the adapter relies on was measured on the lab kernel
//! (`tests/pmtu/task7_errqueue_probe.py`, Q-L1..Q-L8):
//! * Q-L1: `msg_name` is the original destination (address and port);
//! * Q-L2: the normal data is the quoted UDP payload from its first byte,
//!   with no IP or UDP header; a Linux router quotes up to 520 bytes over
//!   IPv4 and 1184 over IPv6;
//! * Q-L3: an IPv6 PTB arrives as `IPPROTO_IPV6`/`IPV6_RECVERR` with origin
//!   ICMP6, type 2, code 0 and the MTU in `ee_info` (IPv6 hints still stay
//!   rejected by the classifier until a 7.0 amendment qualifies them);
//! * Q-L5: a local `EMSGSIZE` under PROBE queues a LOCAL-origin entry.
//!
//! Extents are checked, never assumed: a control truncation, a missing or
//! short extended-error message, a message of the other family, an unknown
//! origin or a missing destination makes no report at all (`Malformed`).
//! A data truncation (`MSG_TRUNC`) still leaves a prefix measured from the
//! UDP payload start, which is all a quote is.
//!
//! The `unsafe` is confined to the one `recvmsg` call and the reads of the
//! buffers it filled, with sizes from `size_of` and the kernel's lengths.

use std::io;
use std::mem::{size_of, MaybeUninit};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::unix::io::AsRawFd;

use socket2::Socket;

use crate::pmtu::hints::{HintOrigin, HintReport};
use crate::pmtu::MonotonicMillis;

/// Error-queue entries one readiness event may drain.
pub(in crate::device) const DRAIN_LIMIT: usize = 16;
/// Quote bytes read per entry. An IPv6 error quotes at most 1184 UDP
/// payload bytes and an IPv4 router 520 (lab Q-L2); a longer quote is read
/// as its prefix, which is all correlation compares.
pub(in crate::device) const QUOTE_BYTES: usize = 1280;
/// Ancillary bytes per entry: one extended error with its offender address
/// is 60 bytes on IPv6 (16 + 28 + header), so this leaves room for more.
const CONTROL_WORDS: usize = 64;

const SO_EE_ORIGIN_LOCAL: u8 = 1;
const SO_EE_ORIGIN_ICMP: u8 = 2;
const SO_EE_ORIGIN_ICMP6: u8 = 3;

/// The fields of one `sock_extended_err` as the kernel wrote them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::device) struct ExtendedError {
    pub(in crate::device) errno: u32,
    pub(in crate::device) origin: u8,
    pub(in crate::device) icmp_type: u8,
    pub(in crate::device) icmp_code: u8,
    pub(in crate::device) info: u32,
}

/// One error-queue entry, every field as received.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::device) struct ErrRecord {
    /// The family of the socket it was read from.
    pub(in crate::device) ipv6: bool,
    /// `msg_name`: the original destination (Q-L1), if the kernel gave one.
    pub(in crate::device) name: Option<SocketAddr>,
    /// The socket family's own extended-error message, complete.
    pub(in crate::device) error: Option<ExtendedError>,
    /// An ancillary message of another level or type, or a short one.
    pub(in crate::device) foreign: bool,
    /// The normal data: the quote, from the UDP payload start (Q-L2).
    pub(in crate::device) data: Vec<u8>,
    pub(in crate::device) data_truncated: bool,
    pub(in crate::device) control_truncated: bool,
}

/// Why a record makes no report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::device) enum Malformed {
    ControlTruncated,
    NoExtendedError,
    WrongFamily,
    UnknownOrigin,
    NoDestination,
}

/// The plain report of `rec`, as received on the socket whose semantic
/// identity is `socket` (0: a retired socket) at `received_at`. The quote
/// borrows the record. No grade, no counter, no time but the drain time.
pub(in crate::device) fn adapt(
    rec: &ErrRecord,
    socket: u64,
    received_at: MonotonicMillis,
) -> Result<HintReport<'_>, Malformed> {
    if rec.control_truncated {
        return Err(Malformed::ControlTruncated);
    }
    if rec.foreign {
        return Err(Malformed::WrongFamily);
    }
    let error = rec.error.ok_or(Malformed::NoExtendedError)?;
    let origin = match (error.origin, rec.ipv6) {
        (SO_EE_ORIGIN_LOCAL, _) => HintOrigin::Local,
        (SO_EE_ORIGIN_ICMP, false) => HintOrigin::Icmp,
        (SO_EE_ORIGIN_ICMP6, true) => HintOrigin::Icmp6,
        (SO_EE_ORIGIN_ICMP | SO_EE_ORIGIN_ICMP6, _) => return Err(Malformed::WrongFamily),
        _ => return Err(Malformed::UnknownOrigin),
    };
    let destination = rec.name.ok_or(Malformed::NoDestination)?;
    if destination.is_ipv6() != rec.ipv6 {
        return Err(Malformed::WrongFamily);
    }
    Ok(HintReport {
        socket,
        destination,
        message_too_large: error.errno == libc::EMSGSIZE as u32,
        origin,
        icmp_type: error.icmp_type,
        icmp_code: error.icmp_code,
        mtu: (error.info != 0).then_some(error.info),
        received_at,
        quote: &rec.data,
    })
}

/// Whether `rec` reports a remote error (ICMP or ICMPv6), as opposed to a
/// local refusal or an unreadable entry: what makes a failed send one that
/// a queued asynchronous error preempted (D-H6).
pub(in crate::device) fn is_remote(rec: &ErrRecord) -> bool {
    rec.error
        .is_some_and(|e| e.origin == SO_EE_ORIGIN_ICMP || e.origin == SO_EE_ORIGIN_ICMP6)
}

/// Read up to `limit` entries of `sock`'s error queue, without blocking.
/// An empty queue (or a socket without the option) ends the read at once.
pub(in crate::device) fn read_errqueue(sock: &Socket, ipv6: bool, limit: usize) -> Vec<ErrRecord> {
    #[cfg(test)]
    if let Some(records) = injected(sock, limit) {
        return records;
    }
    let mut out = Vec::new();
    while out.len() < limit {
        match read_one(sock, ipv6) {
            Ok(Some(rec)) => out.push(rec),
            Ok(None) | Err(_) => break,
        }
    }
    out
}

fn read_one(sock: &Socket, ipv6: bool) -> io::Result<Option<ErrRecord>> {
    let mut data = vec![0u8; QUOTE_BYTES];
    let mut name = MaybeUninit::<libc::sockaddr_storage>::zeroed();
    let mut control = [0u64; CONTROL_WORDS];
    let mut iov = libc::iovec {
        iov_base: data.as_mut_ptr() as *mut libc::c_void,
        iov_len: data.len(),
    };
    // Safety: an all-zero msghdr is valid; every pointer set below refers
    // to a live buffer of the stated size for the duration of the call.
    let mut msg: libc::msghdr = unsafe { MaybeUninit::zeroed().assume_init() };
    msg.msg_name = name.as_mut_ptr() as *mut libc::c_void;
    msg.msg_namelen = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = (CONTROL_WORDS * size_of::<u64>()) as _;
    // Safety: a valid descriptor and the msghdr above.
    let n = unsafe {
        libc::recvmsg(
            sock.as_raw_fd(),
            &mut msg,
            libc::MSG_ERRQUEUE | libc::MSG_DONTWAIT,
        )
    };
    if n < 0 {
        let e = io::Error::last_os_error();
        return match e.kind() {
            io::ErrorKind::WouldBlock => Ok(None),
            io::ErrorKind::Interrupted => Ok(None),
            _ => Err(e),
        };
    }
    data.truncate((n as usize).min(QUOTE_BYTES));
    let (level, kind) = if ipv6 {
        (libc::IPPROTO_IPV6, libc::IPV6_RECVERR)
    } else {
        (libc::IPPROTO_IP, libc::IP_RECVERR)
    };
    let mut error = None;
    let mut foreign = false;
    // Safety: the kernel filled `msg_controllen` bytes of `control`; the
    // CMSG macros walk only within them, and each data read below is
    // bounded by that message's own length.
    unsafe {
        let mut c = libc::CMSG_FIRSTHDR(&msg);
        while !c.is_null() {
            let hdr = std::ptr::read_unaligned(c);
            let need = libc::CMSG_LEN(size_of::<libc::sock_extended_err>() as u32) as usize;
            if hdr.cmsg_level == level && hdr.cmsg_type == kind && hdr.cmsg_len as usize >= need {
                let ee =
                    std::ptr::read_unaligned(libc::CMSG_DATA(c) as *const libc::sock_extended_err);
                if error.is_none() {
                    error = Some(ExtendedError {
                        errno: ee.ee_errno,
                        origin: ee.ee_origin,
                        icmp_type: ee.ee_type,
                        icmp_code: ee.ee_code,
                        info: ee.ee_info,
                    });
                } else {
                    foreign = true;
                }
            } else {
                foreign = true;
            }
            c = libc::CMSG_NXTHDR(&msg, c);
        }
    }
    // Safety: the kernel wrote `msg_namelen` bytes of a sockaddr of the
    // family it names; each arm reads only a complete sockaddr of it.
    let name = unsafe { sockaddr(name.as_ptr(), msg.msg_namelen as usize) };
    Ok(Some(ErrRecord {
        ipv6,
        name,
        error,
        foreign,
        data,
        data_truncated: msg.msg_flags & libc::MSG_TRUNC != 0,
        control_truncated: msg.msg_flags & libc::MSG_CTRUNC != 0,
    }))
}

/// # Safety
/// `ptr` points at `len` initialized bytes of a sockaddr.
unsafe fn sockaddr(ptr: *const libc::sockaddr_storage, len: usize) -> Option<SocketAddr> {
    if len < size_of::<libc::sa_family_t>() {
        return None;
    }
    match (*ptr).ss_family as libc::c_int {
        libc::AF_INET if len >= size_of::<libc::sockaddr_in>() => {
            let a = std::ptr::read_unaligned(ptr as *const libc::sockaddr_in);
            Some(SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::from(u32::from_be(a.sin_addr.s_addr)),
                u16::from_be(a.sin_port),
            )))
        }
        libc::AF_INET6 if len >= size_of::<libc::sockaddr_in6>() => {
            let a = std::ptr::read_unaligned(ptr as *const libc::sockaddr_in6);
            // The flow label is not part of a flow's identity.
            Some(SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::from(a.sin6_addr.s6_addr),
                u16::from_be(a.sin6_port),
                0,
                a.sin6_scope_id,
            )))
        }
        _ => None,
    }
}

// ---------------------------------------------------------------- test seam

#[cfg(test)]
thread_local! {
    /// Fault-injected records, keyed by the socket's descriptor: what the
    /// next drain of that socket returns instead of the kernel's queue.
    static INJECTED: std::cell::RefCell<std::collections::HashMap<i32, Vec<ErrRecord>>> =
        std::cell::RefCell::new(std::collections::HashMap::new());
}

/// Queue `records` for the next drains of the socket `fd` on this thread.
#[cfg(test)]
pub(in crate::device) fn inject(fd: i32, records: Vec<ErrRecord>) {
    INJECTED.with(|m| m.borrow_mut().entry(fd).or_default().extend(records));
}

/// Take back whatever is still queued for `fd` (nothing drained it).
#[cfg(test)]
pub(in crate::device) fn take_injected(fd: i32) -> Vec<ErrRecord> {
    INJECTED.with(|m| m.borrow_mut().remove(&fd).unwrap_or_default())
}

#[cfg(test)]
fn injected(sock: &Socket, limit: usize) -> Option<Vec<ErrRecord>> {
    INJECTED.with(|m| {
        let mut m = m.borrow_mut();
        let queue = m.get_mut(&sock.as_raw_fd())?;
        let n = queue.len().min(limit);
        let out: Vec<ErrRecord> = queue.drain(..n).collect();
        if queue.is_empty() {
            m.remove(&sock.as_raw_fd());
        }
        Some(out)
    })
}

/// A fault-injected ICMPv4 3/4 (or ICMPv6 2/0) record with MTU `mtu` for
/// `destination`, quoting `quote`.
#[cfg(test)]
pub(in crate::device) fn ptb_record(destination: SocketAddr, mtu: u32, quote: &[u8]) -> ErrRecord {
    let ipv6 = destination.is_ipv6();
    ErrRecord {
        ipv6,
        name: Some(destination),
        error: Some(ExtendedError {
            errno: libc::EMSGSIZE as u32,
            origin: if ipv6 {
                SO_EE_ORIGIN_ICMP6
            } else {
                SO_EE_ORIGIN_ICMP
            },
            icmp_type: if ipv6 { 2 } else { 3 },
            icmp_code: if ipv6 { 0 } else { 4 },
            info: mtu,
        }),
        foreign: false,
        data: quote.to_vec(),
        data_truncated: false,
        control_truncated: false,
    }
}

/// A fault-injected LOCAL-origin `EMSGSIZE` record (lab Q-L5).
#[cfg(test)]
pub(in crate::device) fn local_record(destination: SocketAddr, mtu: u32) -> ErrRecord {
    ErrRecord {
        ipv6: destination.is_ipv6(),
        name: Some(destination),
        error: Some(ExtendedError {
            errno: libc::EMSGSIZE as u32,
            origin: SO_EE_ORIGIN_LOCAL,
            icmp_type: 0,
            icmp_code: 0,
            info: mtu,
        }),
        foreign: false,
        data: Vec::new(),
        data_truncated: false,
        control_truncated: false,
    }
}
