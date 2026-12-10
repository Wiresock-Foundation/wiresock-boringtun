// Copyright (c) 2019 Cloudflare, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

pub mod allowed_ips;
pub mod api;
mod dev_lock;
pub mod drop_privileges;
mod imitation_auto;
mod inner_mtu;
#[cfg(test)]
mod integration_tests;
pub mod peer;
#[cfg(target_os = "linux")]
mod pmtu;
#[cfg(target_os = "linux")]
mod pmtu_socket;
#[cfg(all(test, target_os = "linux"))]
mod pmtu_tests;
mod probe_budget;
mod probe_reply;
mod reply_policy;
#[cfg(all(test, target_os = "linux"))]
mod socket_isolation_tests;
mod udp_diagnostics;

#[cfg(any(target_os = "macos", target_os = "ios", target_os = "tvos"))]
#[path = "kqueue.rs"]
pub mod poll;

#[cfg(target_os = "linux")]
#[path = "epoll.rs"]
pub mod poll;

#[cfg(any(target_os = "macos", target_os = "ios", target_os = "tvos"))]
#[path = "tun_darwin.rs"]
pub mod tun;

#[cfg(target_os = "linux")]
#[path = "tun_linux.rs"]
pub mod tun;

use std::collections::HashMap;
use std::io;
use std::mem::MaybeUninit;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::unix::io::{AsRawFd, RawFd};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::thread::JoinHandle;

use crate::noise::amnezia::{reply_amplifies, AmneziaConfig, TrailerRoom};
use crate::noise::errors::WireGuardError;
use crate::noise::handshake::parse_handshake_anon;
use crate::noise::handshake::ObfuscationRanges;
use crate::noise::inbound;
use crate::noise::rate_limiter::RateLimiter;
use crate::noise::{Authenticated, Packet, Tunn, TunnResult};
use crate::x25519;
use allowed_ips::AllowedIps;
use parking_lot::{Mutex, MutexGuard};
use peer::{AllowedIP, Peer};
use poll::{EventPoll, EventRef, WaitResult};
use probe_reply::ProbeResponder;
use rand_chacha::ChaCha8Rng;
use rand_core::{OsRng, RngCore, SeedableRng};
use socket2::{Domain, Protocol, Type};
use tun::TunSocket;
use udp_diagnostics::{DeviceUdpDiagnostics, DiagGen, Family, ListenerId, RecvStep, Site};

use dev_lock::{Lock, LockReadGuard};

const HANDSHAKE_RATE_LIMIT: u64 = 100; // The number of handshakes per second we can tolerate before using cookies

const MAX_UDP_SIZE: usize = (1 << 16) - 1;
const MAX_ITR: usize = 100; // Number of packets to handle per handler call

fn configure_udp_sharing(socket: &socket2::Socket) -> io::Result<()> {
    // REUSEADDR permits another UID to share UDP ports on Linux. REUSEPORT
    // alone preserves listener/connected-socket sharing with a UID check.
    #[cfg(target_os = "linux")]
    socket.set_reuse_port(true)?;
    // Other kernels have different sharing rules; preserve their behavior.
    #[cfg(not(target_os = "linux"))]
    socket.set_reuse_address(true)?;
    Ok(())
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("i/o error: {0}")]
    IoError(#[from] io::Error),
    #[error("{0}")]
    Socket(io::Error),
    #[error("{0}")]
    Bind(String),
    #[error("{0}")]
    FCntl(io::Error),
    #[error("{0}")]
    EventQueue(io::Error),
    #[error("{0}")]
    IOCtl(io::Error),
    #[error("{0}")]
    Connect(String),
    #[error("{0}")]
    SetSockOpt(String),
    #[error("Invalid tunnel name")]
    InvalidTunnelName,
    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "tvos"))]
    #[error("{0}")]
    GetSockOpt(io::Error),
    #[error("{0}")]
    GetSockName(String),
    #[cfg(target_os = "linux")]
    #[error("{0}")]
    Timer(io::Error),
    #[error("iface read: {0}")]
    IfaceRead(io::Error),
    #[error("{0}")]
    DropPrivileges(String),
    #[error("API socket error: {0}")]
    ApiSocket(io::Error),
    #[error("failed to set up peer: {0}")]
    PeerSetup(String),
}

impl Error {
    /// The OS errno this error carries, if it wraps an `io::Error` that has
    /// one. Exhaustive on purpose: a new variant has to say whether it does.
    pub(crate) fn raw_os_error(&self) -> Option<i32> {
        match self {
            Error::IoError(e)
            | Error::Socket(e)
            | Error::FCntl(e)
            | Error::EventQueue(e)
            | Error::IOCtl(e)
            | Error::IfaceRead(e)
            | Error::ApiSocket(e) => e.raw_os_error(),
            #[cfg(any(target_os = "macos", target_os = "ios", target_os = "tvos"))]
            Error::GetSockOpt(e) => e.raw_os_error(),
            #[cfg(target_os = "linux")]
            Error::Timer(e) => e.raw_os_error(),
            Error::Bind(_)
            | Error::Connect(_)
            | Error::SetSockOpt(_)
            | Error::InvalidTunnelName
            | Error::GetSockName(_)
            | Error::DropPrivileges(_)
            | Error::PeerSetup(_) => None,
        }
    }
}

/// Whether a `Peer::connect_endpoint` failure says anything about *this
/// listener's* capacity, or only about one peer's endpoint address.
///
/// Every fallible call in `connect_endpoint` -- `socket`, `setsockopt`, `dup`,
/// `bind`, `connect`, `fcntl` -- reports through the same `Error::IoError`, so
/// the call site cannot recover the distinction from the type. Only the errno
/// separates "this process is out of descriptors", which every peer on the
/// listener shares, from "the route to this one endpoint is `unreachable`",
/// which none of them do.
///
/// Measured on Linux 6.6 with a UDP socket bound to `0.0.0.0:51820`: an
/// `unreachable` route gives EHOSTUNREACH, a `prohibit` route EACCES, a
/// `blackhole` route EINVAL, a scopeless IPv6 link-local destination EINVAL,
/// an fwmark whose policy table holds `unreachable default` EHOSTUNREACH, and
/// a missing default route -- a WAN flap, a DHCP renew -- ENETUNREACH. All
/// six are per-destination, and the last is transient: latching the listener
/// on it would cost every peer its connected socket over a one-second blip.
///
/// Deliberately a small allowlist rather than a denylist of those six: an
/// errno nobody anticipated is far more likely to be destination-specific than
/// process-wide, and the per-peer path is the safe default -- it still bounds
/// the retry to one attempt per peer per endpoint address. That direction is
/// kept even for `set_mark`'s EPERM, which genuinely is process-wide: EPERM=1
/// and `connect`'s per-destination EACCES=13 are only an errno apart, and
/// guessing wrong the other way costs every peer. The price is bounded -- a
/// marked-but-unprivileged device pays one futile socket/setsockopt/close per
/// peer per roam, with no `connect(2)`, so no half-built socket ever outranks
/// the listener.
fn is_upgrade_exhaustion(e: &Error) -> bool {
    let raw = match e {
        Error::IoError(e) => e.raw_os_error(),
        _ => None,
    };
    matches!(
        raw,
        // socket(2)/dup(2): per-process and system-wide descriptor limits.
        Some(libc::EMFILE) | Some(libc::ENFILE)
        // socket(2)/bind(2)/connect(2): kernel memory and socket buffers.
        | Some(libc::ENOMEM) | Some(libc::ENOBUFS)
    )
}

// What the event loop should do after a handler returns
enum Action {
    Continue, // Continue the loop
    Yield,    // Yield the read lock and acquire it again
    Exit,     // Stop the loop
    WaitForRead,
    WaitForWrite,
    Close,
}

// Event handler function
type Handler = Box<dyn Fn(&mut LockReadGuard<Device>, &mut ThreadData) -> Action + Send + Sync>;

/// What a shared-port receive handler's socket is: a legacy listener, or a
/// DPLPMTUD qualified shared socket in the same reuse-port group, which
/// receives its share of the port but sends only enabled peers' outputs.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum ListenerRole {
    Legacy,
    #[cfg(target_os = "linux")]
    Qualified,
}

pub struct DeviceHandle {
    device: Arc<Lock<Device>>, // The interface this handle owns
    threads: Vec<JoinHandle<()>>,
}

// Not `Copy`: `amnezia` owns an optional imitation domain.
#[derive(Debug, Clone)]
pub struct DeviceConfig {
    pub n_threads: usize,
    pub use_connected_socket: bool,
    #[cfg(target_os = "linux")]
    pub use_multi_queue: bool,
    #[cfg(target_os = "linux")]
    pub uapi_fd: i32,
    /// Interface-wide AmneziaWG H1-H4 message-type tag ranges.
    ///
    /// These are device-scoped rather than per-peer because ingress must
    /// classify a datagram *before* it knows which peer sent it: the tag is
    /// what the parse keys on, and the parse result is what finds the peer.
    /// The default is the vanilla WireGuard message types.
    pub obf: ObfuscationRanges,
    /// Interface-wide AmneziaWG S1-S4 junk sizes, Jc pre-handshake junk, and
    /// imitation settings. Applied to every peer verbatim, matching the kernel
    /// module: junk is emitted by whichever side initiates a handshake.
    pub amnezia: AmneziaConfig,
    /// Bytes per second of replies to *unauthenticated* probe traffic, or
    /// `None` to answer nothing.
    ///
    /// **Defaults to `None`.** Answering an unverified source is the one thing
    /// this daemon otherwise never does — `verify_packet` computes mac1 from the
    /// server's static public key before a single byte is written — so it is
    /// opt-in rather than something an embedder acquires by upgrading. A reply
    /// also requires `amnezia.imitation` to name a protocol, but that is a
    /// second condition, not a substitute for this one: `Ip = dns` is what
    /// AmneziaWG installers write on *clients*, and a client that answers scans
    /// is more identifiable than one that stays silent, not less.
    ///
    /// `boringtun-cli` turns it on when `--imitate-protocol` is given, which is
    /// where the operator has actually asked for a service to be imitated.
    ///
    /// Read **once**, at [`Device::new`]. There is no UAPI key and nothing
    /// re-reads the copy retained in the device's config, so changing it after
    /// construction has no effect; a future key would need to rebuild the
    /// responder rather than assign this.
    ///
    /// The ceiling is aggregate and byte-based rather than per-source: a
    /// per-source limiter is defeated by spoofing, since every forged address
    /// gets a fresh allowance, and amplification is a byte ratio rather than a
    /// packet count. The reasoning is in full in `device::probe_budget`, named
    /// rather than linked because it is a private module.
    pub probe_reply_bytes_per_sec: Option<u32>,
}

/// The rate `boringtun-cli` uses when `--imitate-protocol` names a service.
///
/// Far more than any legitimate probing draws, and low enough that the port is
/// worthless as an amplifier: a reflector contributing 16 KiB/s is not worth an
/// attacker's spoofed packets. No reply-per-second figure is quoted here — it
/// depends on which protocol is configured and on the request, and a number in
/// a comment is the kind of thing that goes stale without anything failing.
///
/// One number rather than a knob per protocol. The replies are small and, more
/// to the point, *bounded*: a DNS SERVFAIL is never larger than its query, a
/// STUN Binding Success is capped by `MAX_SOFTWARE_LEN`, and a QUIC Version
/// Negotiation by `version_negotiation::MAX_LEN`. Each of those bounds is
/// asserted by a test in the module that owns it, rather than restated here as
/// a number that would go stale.
pub const DEFAULT_PROBE_REPLY_BYTES_PER_SEC: u32 = 16 * 1024;

impl Default for DeviceConfig {
    fn default() -> Self {
        DeviceConfig {
            n_threads: 4,
            use_connected_socket: true,
            #[cfg(target_os = "linux")]
            use_multi_queue: true,
            #[cfg(target_os = "linux")]
            uapi_fd: -1,
            // Vanilla WireGuard: no obfuscation, no junk. Exactly the behaviour
            // before AmneziaWG support existed.
            obf: ObfuscationRanges::default(),
            amnezia: AmneziaConfig::default(),
            // Silent to unauthenticated sources, which is what the sentence
            // above promises and what the daemon did before this existed.
            probe_reply_bytes_per_sec: None,
        }
    }
}

pub struct Device {
    key_pair: Option<(x25519::StaticSecret, x25519::PublicKey)>,
    queue: Arc<EventPoll<Handler>>,

    listen_port: u16,
    fwmark: Option<u32>,

    iface: Arc<TunSocket>,
    udp4: Option<socket2::Socket>,
    udp6: Option<socket2::Socket>,
    /// The descriptors the listening sockets' events are registered under:
    /// the `try_clone` each `register_udp_handler` call owns, not `udp4` or
    /// `udp6` themselves. `open_listen_socket` removes exactly these.
    udp_listener_fds: Vec<RawFd>,
    /// The diagnostic generations of `udp4` and `udp6`: `Untracked` until the
    /// first bind, then a fresh one with every listener pair committed.
    udp4_gen: DiagGen,
    udp6_gen: DiagGen,
    /// What the device's UDP sends and connected receives reported, bounded.
    /// See `udp_diagnostics`.
    udp_diag: DeviceUdpDiagnostics,

    yield_notice: Option<EventRef>,
    exit_notice: Option<EventRef>,

    peers: HashMap<x25519::PublicKey, Arc<Mutex<Peer>>>,
    peers_by_ip: AllowedIps<Arc<Mutex<Peer>>>,
    peers_by_idx: HashMap<u32, Arc<Mutex<Peer>>>,
    next_index: IndexLfsr,

    config: DeviceConfig,

    cleanup_paths: Vec<String>,

    mtu: AtomicUsize,

    rate_limiter: Option<Arc<RateLimiter>>,

    /// State for answering unauthenticated probes, or `None` when that is off
    /// — which is the default.
    ///
    /// One per device, not one per worker thread. Its byte ceiling is aggregate,
    /// so a per-thread copy would multiply the allowance the operator configured
    /// by `n_threads`; sharing it is also what made the clock handling in
    /// `ProbeBudget::try_consume` load-bearing (see the comment there). Its
    /// STUN SOFTWARE value goes the other way and is wider still — one draw per
    /// *process*, via `stun::host_software`, because a single ICE agent
    /// announces one stack and the outbound Binding Requests read the same
    /// value; it must not vary per worker, per reply, or per device.
    probe_responder: Option<ProbeResponder>,
    imitation_hints: imitation_auto::ImitationHints,
    /// The opt-in DPLPMTUD state: no socket, owner or scheduling until a peer
    /// opts in.
    #[cfg(target_os = "linux")]
    pmtu: pmtu::DevicePmtu,
    /// Lets a test stop a connected-socket callback between its receive and
    /// the peer lock, the window a roam can retire the socket in.
    #[cfg(test)]
    conn_recv_hook: Mutex<Option<ConnRecvHook>>,

    #[cfg(target_os = "linux")]
    uapi_fd: i32,

    /// Test-only: planned failures of this device's SO_MARK reads and
    /// writes, by call index. See `MarkFaults`.
    #[cfg(all(
        test,
        any(target_os = "android", target_os = "fuchsia", target_os = "linux")
    ))]
    mark_faults: Mutex<MarkFaults>,

    /// Test-only: while set, the MTU monitor leaves `mtu` and the padding
    /// clamps as they are, so a test can keep the cached MTU apart from the
    /// interface's for as long as it needs -- the gap a real MTU change opens
    /// for up to a second. See `register_mtu_monitor`.
    #[cfg(test)]
    hold_mtu: AtomicBool,

    /// Test-only: while set, the next listener bind finds the IPv6 family
    /// refused (`EAFNOSUPPORT`), as on a host without IPv6, so the IPv4-only
    /// paths run on dual-stack hosts too. See `bind_listen_pair`.
    #[cfg(test)]
    refuse_ipv6: AtomicBool,
}

/// A socket `set_fwmark` marks: one of the listeners, or a peer's connected
/// socket, reached through the peer's lock each time rather than held.
#[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
#[derive(Clone, Copy)]
enum MarkTarget<'a> {
    Udp4,
    Udp6,
    /// A DPLPMTUD qualified shared socket, by family.
    #[cfg(target_os = "linux")]
    Pmtu4,
    #[cfg(target_os = "linux")]
    Pmtu6,
    Peer(&'a Mutex<Peer>),
}

#[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
impl MarkTarget<'_> {
    fn kind(self) -> &'static str {
        match self {
            MarkTarget::Udp4 => "IPv4 listener",
            MarkTarget::Udp6 => "IPv6 listener",
            #[cfg(target_os = "linux")]
            MarkTarget::Pmtu4 => "IPv4 qualified socket",
            #[cfg(target_os = "linux")]
            MarkTarget::Pmtu6 => "IPv6 qualified socket",
            MarkTarget::Peer(_) => "peer connected socket",
        }
    }
}

/// Test-only: which of a device's SO_MARK reads (`read_mark`) and writes
/// (`apply_mark`) fail, and with what errno. Calls are counted from when the
/// plan is set, in the order they run -- a rebind's IPv4 then IPv6
/// candidate; `set_fwmark`'s snapshot reads, then its IPv4 listener, IPv6
/// listener and peers, then its restores in reverse -- so any stage can be
/// made to fail, once each, independently of which peer is which.
#[cfg(all(
    test,
    any(target_os = "android", target_os = "fuchsia", target_os = "linux")
))]
#[derive(Default)]
struct MarkFaults {
    reads: usize,
    writes: usize,
    fail_reads: Vec<(usize, i32)>,
    fail_writes: Vec<(usize, i32)>,
}

#[cfg(all(
    test,
    any(target_os = "android", target_os = "fuchsia", target_os = "linux")
))]
impl MarkFaults {
    fn next(count: &mut usize, plan: &mut Vec<(usize, i32)>) -> Option<io::Error> {
        let index = *count;
        *count += 1;
        let at = plan.iter().position(|&(i, _)| i == index)?;
        Some(io::Error::from_raw_os_error(plan.remove(at).1))
    }
}

/// Where a connected-socket callback calls [`Device::conn_recv_hook`]: once a
/// datagram has been received (before the peer lock), and once it has been
/// handled or dropped (before the next receive). With the endpoint the
/// callback's socket is connected to.
#[cfg(test)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum ConnRecvPoint {
    Received,
    Handled,
}

#[cfg(test)]
type ConnRecvHook = Arc<dyn Fn(ConnRecvPoint, SocketAddr) + Send + Sync>;

struct ThreadData {
    iface: Arc<TunSocket>,
    src_buf: [u8; MAX_UDP_SIZE],
    dst_buf: [u8; MAX_UDP_SIZE],
    /// Per-thread CSPRNG for AmneziaWG junk bytes.
    ///
    /// The junk fillers write byte-by-byte from `next_u32`, so handing them
    /// `OsRng` costs a syscall per few bytes. That is on the cookie-reply path,
    /// which runs *before* any peer is authenticated, so an unauthenticated
    /// flood would turn into a syscall storm. `Tunn` already uses a seeded
    /// ChaCha8 for exactly these bytes (`noise/handshake.rs`), so this matches
    /// the per-peer path rather than weakening it.
    junk_rng: ChaCha8Rng,
    /// Per-thread CSPRNG for probe replies, deliberately **not** `junk_rng`.
    ///
    /// A QUIC Version Negotiation puts six bits of its draw straight on the wire
    /// (RFC 9000 §17.2.1 has a server randomise the Unused bits), and an
    /// unauthenticated prober chooses when and how often that happens. Sharing
    /// one stream would let a stranger both step and partially observe the
    /// generator that fills AmneziaWG cover junk on the cookie-reply path —
    /// which is the one thing about that junk that has to be unguessable.
    ///
    /// ChaCha8 makes neither of those exploitable today. The point is that the
    /// obfuscation's unpredictability should not rest on the responder's choice
    /// of RNG, because nothing would flag it if that choice later changed.
    probe_rng: ChaCha8Rng,
}

/// Does `addr` route to `owner` in this index?
///
/// Free and generic so the rule can be tested without a `Device`, which needs
/// a TUN device and root to construct. An untestable ownership check is how
/// the divergence this replaces went unnoticed.
fn index_owns<D>(index: &AllowedIps<Arc<D>>, owner: &Arc<D>, addr: IpAddr) -> bool {
    index
        .find(addr)
        .is_some_and(|found| Arc::ptr_eq(found, owner))
}

/// Every prefix in `index` that routes to `owner`.
fn index_prefixes<D>(index: &AllowedIps<Arc<D>>, owner: &Arc<D>) -> Vec<(IpAddr, u8)> {
    index
        .iter()
        .filter(|(found, _, _)| Arc::ptr_eq(found, owner))
        .map(|(_, addr, cidr)| (addr, cidr))
        .collect()
}

/// A reading `authenticate_anonymous` accepted: the peer it belongs to, that
/// peer held locked, and the packet waiting to be committed.
type AcceptedFromPeer<'m> = (&'m Arc<Mutex<Peer>>, MutexGuard<'m, Peer>, Authenticated);

/// An anonymous reading's source and, on Linux, the egress facts of the
/// qualified shared sockets (see [`authenticate_anonymous`]).
#[cfg(target_os = "linux")]
type Arrival<'a> = Option<(SocketAddr, pmtu::PathFacts<'a>)>;
#[cfg(not(target_os = "linux"))]
type Arrival<'a> = Option<(SocketAddr, std::marker::PhantomData<&'a ()>)>;

/// One candidate reading's trial on the anonymous socket: find the peer the
/// packet names, and have that peer's tunnel authenticate it.
///
/// An initiation names its peer by the static key inside it, which costs the
/// Diffie-Hellman `parse_handshake_anon` has always cost here; every other kind
/// names it by receiver index, which is a routing hint and nothing more -- the
/// tunnel's `authenticate` is what decides. On success the peer stays locked,
/// so nothing can move its state between this and the commit. On failure the
/// lock is released and nothing has changed, which is what lets
/// `inbound::receive` go on to the datagram's next reading.
///
/// A free function over the two peer maps rather than inline in the handler,
/// so the device tests run the lookup production runs.
///
/// `arrival` is the reading's source with the egress facts an enabled peer's
/// admission previews the path of a move with (`pmtu::authenticate`); the
/// production handler always passes it.
fn authenticate_anonymous<'m>(
    peers: &'m HashMap<x25519::PublicKey, Arc<Mutex<Peer>>>,
    peers_by_idx: &'m HashMap<u32, Arc<Mutex<Peer>>>,
    private_key: &x25519::StaticSecret,
    public_key: &x25519::PublicKey,
    packet: Packet,
    dst: &mut [u8],
    arrival: Arrival<'_>,
) -> Result<AcceptedFromPeer<'m>, WireGuardError> {
    let peer = match &packet {
        Packet::HandshakeInit(p) => parse_handshake_anon(private_key, public_key, p)
            .ok()
            .and_then(|hh| peers.get(&x25519::PublicKey::from(hh.peer_static_public)))
            .ok_or(WireGuardError::WrongKey)?,
        Packet::HandshakeResponse(p) => peers_by_idx
            .get(&(p.receiver_idx >> 8))
            .ok_or(WireGuardError::WrongIndex)?,
        Packet::PacketCookieReply(p) => peers_by_idx
            .get(&(p.receiver_idx >> 8))
            .ok_or(WireGuardError::WrongIndex)?,
        Packet::PacketData(p) => peers_by_idx
            .get(&(p.receiver_idx >> 8))
            .ok_or(WireGuardError::WrongIndex)?,
    };
    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
    let mut guard = peer.lock();
    // An enabled peer authenticates once, under its owner's finite limits,
    // with Noise key age refreshed and mandatory response storage
    // preflighted before any state moves.
    #[cfg(target_os = "linux")]
    let packet = pmtu::authenticate(&mut guard, packet, dst, arrival)?;
    #[cfg(not(target_os = "linux"))]
    let packet = {
        let _ = arrival;
        guard.tunnel.authenticate(packet, dst)?
    };
    Ok((peer, guard, packet))
}

/// Commit a reading `authenticate_anonymous` accepted from `from`.
///
/// A new source address is a new path, so the peer's UDP window starts afresh
/// first: after authentication, so nothing unauthenticated can touch it, and
/// before the commit, so a response or keepalive drawn now is sized for the
/// path it goes out on, and an accepted transport frame's size counts toward
/// the fresh window. amneziawg-go orders it the same way
/// (`SetEndpointFromPacket` before the response is sent or the frame
/// observed).
///
/// The fresh window is only provisional. The endpoint moves to `from` only if
/// the commit succeeds -- this records it with `Peer::adopt_endpoint`, which
/// keeps the window as it is -- and if the commit fails the endpoint stays
/// where it was, so the window it replaced is put
/// back and goes on describing that path. A failure can come after the
/// window has been touched: an authenticated transport frame is observed and
/// then refused for its inner packet, and an authenticated initiation or
/// response can fail to format its reply. Leaving the fresh window behind
/// would have it describe a path nothing uses, and the next packet from
/// `from` would find it already "fresh" and skip the reset.
///
/// Unverified imitation evidence the tunnel holds follows the same rule, but
/// is dropped only once the commit has succeeded: it is bound to a source IP
/// alone and arrived on the endpoint being left, so kept across the move it
/// would shape a later rekey on another port of the same host. A failed
/// commit leaves the endpoint, and so the evidence, where they were. A learned
/// mode is authenticated peer state and moves with the peer.
///
/// The peer's lock is held from here to the endpoint update, so nothing else
/// sees the window and the endpoint disagree.
///
/// A packet that does not move the endpoint
/// ([`Authenticated::moves_endpoint`]: a cookie reply) is no new path: the
/// window, the evidence and the endpoint are all left alone. Deciding that
/// here, rather than in each caller, is what lets the device tests exercise
/// the rule production runs.
fn commit_anonymous<'a>(
    peer: &mut Peer,
    packet: Authenticated,
    from: SocketAddr,
    datagram: &[u8],
    hint: Option<crate::noise::amnezia::AmneziaImitationProtocol>,
    dst: &'a mut [u8],
) -> TunnResult<'a> {
    let moves_endpoint = packet.moves_endpoint();
    let replaced = (moves_endpoint && peer.endpoint().addr != Some(from))
        .then(|| peer.tunnel.begin_new_path());
    let result = peer
        .tunnel
        .commit_with_imitation(packet, datagram, hint, dst);
    let committed = !matches!(result, TunnResult::Err(_));
    if let Some(window) = replaced {
        if committed {
            peer.tunnel.discard_imitation_hint();
        } else {
            peer.tunnel.restore_udp_window(window);
        }
    }
    if moves_endpoint && committed {
        peer.adopt_endpoint(from);
    }
    result
}

/// What a peer's connected socket makes of one received datagram.
///
/// An empty one is nothing. `Tunn::decapsulate` reads an empty datagram as
/// its caller asking to drain what the tunnel already holds -- send a queued
/// packet, move a pending Jc or imitation burst on, start the handshake the
/// queue waits for -- and a datagram off the network, which anyone who knows
/// the 4-tuple can forge, must not make that request. The device drains with
/// its own `decapsulate(None, &[])` calls, after output that calls for it.
/// The shared listener needs no such check: an empty datagram fits no packet
/// shape there and is dropped before any tunnel sees it.
fn receive_on_connection<'a>(
    tunnel: &mut Tunn,
    from: SocketAddr,
    datagram: &[u8],
    dst: &'a mut [u8],
) -> TunnResult<'a> {
    if datagram.is_empty() {
        return TunnResult::Done;
    }
    tunnel.decapsulate_from(Some(from), datagram, dst)
}

/// Whether creating an IPv6 socket failed because the host has no IPv6, as
/// opposed to anything that should stop the device.
fn ipv6_is_unavailable(e: &io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::EAFNOSUPPORT) | Some(libc::EPROTONOSUPPORT)
    )
}

#[cfg(test)]
impl Device {
    pub(crate) fn refuse_ipv6(&self, refuse: bool) {
        self.refuse_ipv6.store(refuse, Ordering::SeqCst);
    }
}

/// Read and discard up to `MAX_ITR` queued datagrams.
///
/// Required for correctness, not tidiness. `EventPoll::new_event` documents
/// that the event "will keep triggering until a Read operation is no longer
/// possible on the trigger", and it registers socket events with
/// `needs_read: false`, so `EventGuard::Drop` re-arms the fd without reading
/// it. A handler that returns without consuming the datagram therefore leaves
/// the socket readable and is re-dispatched immediately -- on the *same*
/// queued datagram. No further traffic is needed: one datagram spins a worker
/// at 100% CPU indefinitely, and a daemon that is started but never given a
/// private key never leaves that state on its own.
///
/// Bounded by `MAX_ITR` so a flood yields between batches instead of being
/// drained inside one dispatch -- the same budget the keyed path uses.
fn drain_datagrams(udp: &socket2::Socket, buf: &mut [u8]) {
    // Safety: as in the keyed path below -- `recv_from` promises not to write
    // uninitialised bytes to the buffer.
    let uninit = unsafe { &mut *(buf as *mut [u8] as *mut [MaybeUninit<u8>]) };
    for _ in 0..MAX_ITR {
        if udp.recv_from(uninit).is_err() {
            break;
        }
    }
}

/// The device's key pair, or an error naming what is missing.
///
/// Extracted from `update_peer` so the guard sits behind a name that a test can
/// call. A free function rather than a method because constructing a `Device`
/// needs a TUN device and root, which would put this out of reach of ordinary
/// tests -- and an untestable guard is how it silently regresses to a panic.
fn require_key_pair(
    key_pair: &Option<(x25519::StaticSecret, x25519::PublicKey)>,
) -> Result<&(x25519::StaticSecret, x25519::PublicKey), Error> {
    key_pair
        .as_ref()
        .ok_or_else(|| Error::PeerSetup("private key must be set first".to_owned()))
}

impl DeviceHandle {
    /// Start without changing credentials. Keep the socket-creating UID for
    /// the lifetime of the device, including listener rebinds and peer upgrades.
    pub fn new(name: &str, config: DeviceConfig) -> Result<DeviceHandle, Error> {
        Self::new_with_startup(name, config, |_, _| Ok(()))
    }

    /// Prepare TUN queues and UAPI, drop privileges, then create UDP sockets
    /// and start workers. All Linux UDP sockets consequently share the final UID.
    ///
    /// This changes process-wide credentials irreversibly, even if a later
    /// startup step fails. Call before starting other devices or application
    /// threads. Uses the same identity selection as `drop_privileges`.
    pub fn new_with_privilege_drop(
        name: &str,
        config: DeviceConfig,
    ) -> Result<DeviceHandle, Error> {
        Self::new_with_startup(name, config, |_, _| drop_privileges::drop_privileges())
    }

    fn new_with_startup(
        name: &str,
        config: DeviceConfig,
        before_sockets: impl FnOnce(&Device, &[Arc<TunSocket>]) -> Result<(), Error>,
    ) -> Result<DeviceHandle, Error> {
        Self::start_device(Device::new(name, config)?, before_sockets)
    }

    fn start_device(
        mut wg_interface: Device,
        before_sockets: impl FnOnce(&Device, &[Arc<TunSocket>]) -> Result<(), Error>,
    ) -> Result<DeviceHandle, Error> {
        let n_threads = wg_interface.config.n_threads;
        let prepared = (|| {
            let mut ifaces = Vec::with_capacity(n_threads);
            for _i in 0..n_threads {
                #[cfg(target_os = "linux")]
                let iface = if _i > 0
                    && wg_interface.config.use_multi_queue
                    && wg_interface.iface.can_add_queue()
                {
                    let iface =
                        Arc::new(TunSocket::new(&wg_interface.iface.name()?)?.set_non_blocking()?);
                    wg_interface.register_iface_handler(Arc::clone(&iface))?;
                    iface
                } else {
                    // An inherited decimal fd is one owned descriptor, not a
                    // TUN name that can be reopened for an additional queue.
                    Arc::clone(&wg_interface.iface)
                };
                #[cfg(not(target_os = "linux"))]
                let iface = Arc::clone(&wg_interface.iface);
                ifaces.push(iface);
            }
            before_sockets(&wg_interface, &ifaces)?;
            wg_interface.open_listen_socket(0)?;
            Ok::<_, Error>(ifaces)
        })();
        let ifaces = match prepared {
            Ok(ifaces) => ifaces,
            Err(error) => {
                // The UAPI may already be published. Cleanup is best-effort:
                // a completed privilege drop can remove directory access.
                for path in &wg_interface.cleanup_paths {
                    let _ = std::fs::remove_file(path);
                }
                return Err(error);
            }
        };

        Self::start_workers(wg_interface, ifaces, |work| {
            thread::Builder::new().spawn(work)
        })
    }

    fn start_workers(
        wg_interface: Device,
        ifaces: Vec<Arc<TunSocket>>,
        mut spawn: impl FnMut(Box<dyn FnOnce() + Send>) -> io::Result<JoinHandle<()>>,
    ) -> Result<DeviceHandle, Error> {
        let mut handle = DeviceHandle {
            device: Arc::new(Lock::new(wg_interface)),
            threads: Vec::with_capacity(ifaces.len()),
        };
        let mut starts = Vec::with_capacity(ifaces.len());
        for iface in ifaces {
            let dev = Arc::clone(&handle.device);
            let (start, ready) = std::sync::mpsc::channel();
            match spawn(Box::new(move || {
                // No event handler runs until every worker exists. In
                // particular, UAPI input cannot block partial-startup cleanup.
                if ready.recv().is_ok() {
                    DeviceHandle::event_loop(iface, &dev);
                }
            })) {
                Ok(thread) => {
                    handle.threads.push(thread);
                    starts.push(start);
                }
                Err(error) => {
                    // Disconnect the gates: started threads exit without
                    // entering the event loop or acquiring a device guard.
                    drop(starts);
                    handle.wait();
                    return Err(error.into());
                }
            }
        }
        for start in starts {
            let _ = start.send(());
        }
        Ok(handle)
    }

    pub fn wait(&mut self) {
        while let Some(thread) = self.threads.pop() {
            thread.join().unwrap();
        }
    }

    pub fn clean(&mut self) {
        for path in &self.device.read().cleanup_paths {
            // attempt to remove any file we created in the work dir
            let _ = std::fs::remove_file(path);
        }
    }

    fn event_loop(iface: Arc<TunSocket>, device: &Lock<Device>) {
        let mut thread_local = ThreadData {
            src_buf: [0u8; MAX_UDP_SIZE],
            dst_buf: [0u8; MAX_UDP_SIZE],
            junk_rng: ChaCha8Rng::from_rng(OsRng).expect("OsRng must seed ChaCha8"),
            probe_rng: ChaCha8Rng::from_rng(OsRng).expect("OsRng must seed ChaCha8"),
            iface,
        };

        #[cfg(not(target_os = "linux"))]
        let uapi_fd = -1;
        #[cfg(target_os = "linux")]
        let uapi_fd = device.read().uapi_fd;

        loop {
            // The event loop keeps a read lock on the device, because we assume write access is rarely needed
            let mut device_lock = device.read();
            let queue = Arc::clone(&device_lock.queue);

            loop {
                match dispatch_one(&queue, &mut device_lock, &mut thread_local, uapi_fd) {
                    Flow::Continue => {}
                    Flow::Yield => break,
                    Flow::Exit => return,
                }
            }
        }
    }
}

/// What the event loop does after one dispatched event.
enum Flow {
    Continue,
    Yield,
    Exit,
}

/// Wait for one event and run its handler, acting on the result exactly as
/// the event loop does: the one dispatch body, also driven by tests.
fn dispatch_one(
    queue: &EventPoll<Handler>,
    device_lock: &mut LockReadGuard<Device>,
    thread_local: &mut ThreadData,
    uapi_fd: i32,
) -> Flow {
    match queue.wait() {
        WaitResult::Ok(mut handler) => {
            let action = (*handler)(device_lock, thread_local);
            match action {
                Action::Continue => {}
                Action::WaitForRead => handler.notify_writable(false),
                Action::WaitForWrite => handler.notify_writable(true),
                Action::Close => handler.cancel(),
                Action::Yield => return Flow::Yield,
                Action::Exit => {
                    device_lock.trigger_exit();
                    return Flow::Exit;
                }
            }
        }
        WaitResult::EoF(handler) => {
            if uapi_fd >= 0 && uapi_fd == handler.fd() {
                device_lock.trigger_exit();
                return Flow::Exit;
            }
            handler.cancel();
        }
        WaitResult::Error(e) => tracing::error!(message = "Poll error", error = ?e),
    }
    Flow::Continue
}

impl Drop for DeviceHandle {
    fn drop(&mut self) {
        self.device.read().trigger_exit();
        self.clean();
    }
}

impl Device {
    fn next_index(&mut self) -> u32 {
        self.next_index.next()
    }

    fn remove_peer(&mut self, pub_key: &x25519::PublicKey) {
        if let Some(peer) = self.peers.remove(pub_key) {
            // Found a peer to remove, now purge all references to it:
            {
                let mut p = peer.lock();
                // An enabled peer's owned outputs, retained input and
                // qualified socket go first, exactly once.
                #[cfg(target_os = "linux")]
                if let Some(id) = p.pmtu.as_ref().map(|o| o.id()) {
                    self.pmtu.owners.remove(&id);
                    self.pmtu.forget(id);
                    pmtu::disable(&mut p, self.pmtu.process.now());
                }
                // The whole cache, not just the current endpoint's hint: the
                // peer may have left evidence at endpoints it roamed away
                // from, and a replacement on one of them must not inherit it.
                // Tracking each peer's past endpoints is not worth it for a
                // bounded 30-second cache. This also discards other peers'
                // unverified hints -- at worst their next handshake stays
                // random until another prelude -- but never a learned mode,
                // which is per-tunnel state.
                self.imitation_hints.clear();
                p.shutdown_endpoint(); // close open udp socket and free the closure
                self.peers_by_idx.remove(&p.index());
            }
            self.peers_by_ip
                .remove(&|p: &Arc<Mutex<Peer>>| Arc::ptr_eq(&peer, p));
            // Its writable waits go with it, under this write lock.
            #[cfg(target_os = "linux")]
            self.reap_pmtu_waits();

            tracing::info!("Peer removed");
        }
    }

    /// Apply an update to a peer that already exists, in place.
    ///
    /// Each field is only touched when the caller supplied it, so a reload that
    /// re-sends unchanged values is inert. That matters because the underlying
    /// setters are not all free: changing the pre-shared key discards live
    /// sessions.
    /// Does `addr` route to this peer?
    ///
    /// `peers_by_ip` is the single authority for which peer owns a prefix.
    /// `Peer` used to keep its own copy for this check, which meant moving a
    /// prefix between peers updated the global index but left the old owner's
    /// copy intact -- so the previous owner could still source-spoof an address
    /// it no longer held. One index cannot disagree with itself.
    fn peer_owns(&self, peer: &Arc<Mutex<Peer>>, addr: IpAddr) -> bool {
        index_owns(&self.peers_by_ip, peer, addr)
    }

    /// The prefixes currently routed to this peer, for reporting and for the
    /// additive form of a peer update.
    ///
    /// Derived rather than stored: a cached copy is what allowed the two to
    /// drift. This walks the whole trie, which is fine for `get=1` and for a
    /// peer update, neither of which is on the data path.
    fn peer_allowed_ips(&self, peer: &Arc<Mutex<Peer>>) -> Vec<(IpAddr, u8)> {
        index_prefixes(&self.peers_by_ip, peer)
    }

    fn merge_peer(
        &mut self,
        peer: &Arc<Mutex<Peer>>,
        replace_ips: bool,
        endpoint: Option<SocketAddr>,
        allowed_ips: &[AllowedIP],
        keepalive: Option<(u16, u16)>,
        preshared_key: Option<[u8; 32]>,
    ) {
        {
            let mut p = peer.lock();

            if let Some(addr) = endpoint {
                let addr = peer::canonical_endpoint(addr);
                if p.endpoint().addr != Some(addr) {
                    // As for a roam in `commit_anonymous`: the tunnel's
                    // unverified evidence describes the endpoint being left.
                    p.tunnel.discard_imitation_hint();
                }
                p.set_endpoint(addr);
            }
            if let Some(range) = keepalive {
                p.set_persistent_keepalive_range(range);
            }
            if preshared_key.is_some() {
                p.set_preshared_key(preshared_key);
            }
            // A changed keepalive or key is a same-path profile change for an
            // enabled peer, but not one made here: the section's PMTU plan,
            // prepared against the section's final settings before anything
            // changed (`pmtu_prepare`, from `api::commit_peer`), carries the
            // one profile transition and is applied after this merge.
        }

        // `replace_allowed_ips=true` means "these prefixes are now the whole
        // set"; without it the new prefixes are additive. Either way the stale
        // global index entries have to go first, or a prefix that was just
        // dropped keeps routing here.
        if replace_ips || !allowed_ips.is_empty() {
            // Additive updates keep what the trie already routes here; a
            // replace starts from nothing. Either way the peer's existing
            // entries come out first, or a dropped prefix keeps routing here.
            let mut prefixes: Vec<(IpAddr, u8)> = if replace_ips {
                Vec::new()
            } else {
                self.peer_allowed_ips(peer)
            };
            prefixes.extend(allowed_ips.iter().map(|ip| (ip.addr, ip.cidr)));

            self.peers_by_ip
                .remove(&|p: &Arc<Mutex<Peer>>| Arc::ptr_eq(peer, p));
            for (addr, cidr) in prefixes {
                self.peers_by_ip.insert(addr, cidr as _, Arc::clone(peer));
            }
        }

        tracing::info!("Peer updated");
    }

    #[allow(clippy::too_many_arguments)]
    fn update_peer(
        &mut self,
        pub_key: x25519::PublicKey,
        remove: bool,
        replace_ips: bool,
        endpoint: Option<SocketAddr>,
        allowed_ips: &[AllowedIP],
        keepalive: Option<(u16, u16)>,
        preshared_key: Option<[u8; 32]>,
    ) -> Result<(), Error> {
        if remove {
            // Completely remove a peer
            self.remove_peer(&pub_key);
            return Ok(());
        }

        // Merge into an existing peer rather than rejecting the update.
        //
        // This path is not exotic: `awg syncconf` re-sends every peer's full
        // block on each configuration reload, so the installer hits it on every
        // client add and revoke. Aborting here would take the daemon down during
        // routine peer management.
        if let Some(peer) = self.peers.get(&pub_key).cloned() {
            self.merge_peer(
                &peer,
                replace_ips,
                endpoint,
                allowed_ips,
                keepalive,
                preshared_key,
            );
            return Ok(());
        }

        let next_index = self.next_index();
        // Reachable from the control plane, not an invariant: a `set=1`
        // transaction that names a peer before `private_key=` arrives here with
        // no key pair. `awg setconf` always sends the key first, so this is
        // malformed input rather than normal use -- which is exactly why it
        // should be an error the caller sees rather than a dead daemon.
        let device_key_pair = require_key_pair(&self.key_pair)?;

        // Read the obfuscation settings from the device rather than taking them
        // as parameters: that is what guarantees every peer's copy stays
        // byte-identical to the device's, which matters because the connected-
        // socket path strips with the *per-peer* config while the anonymous
        // path strips with the device's.
        // Pass the validated ranges straight through rather than decomposing
        // them into eight integers for `new_with_amnezia` to re-validate. That
        // round trip could only fail on values this device has already
        // accepted, so its error was unreachable -- and asserting an
        // unreachable error with `expect` turns any future gap in that
        // reasoning into a dead daemon.
        let tunn = Tunn::new_with_obfuscation(
            device_key_pair.0.clone(),
            pub_key,
            preshared_key,
            // The low bound turns a configured keepalive on (and owes the
            // first one) exactly as before; the range, if any, follows.
            keepalive.map(|(lo, _)| lo).filter(|&lo| lo > 0),
            next_index,
            // The device's limiter, as `set_key` gives every peer it already
            // has. `None` gave a peer added later a private limiter -- its own
            // budget and its own cookie secret -- so its connected socket
            // rated and cookied it apart from the listener, and a cookie the
            // listener issued failed mac2 there.
            self.rate_limiter.clone(),
            self.config.obf,
            // Not `as_responder()`: the kernel module emits Jc junk from
            // `wg_packet_send_handshake_initiation` (src/send.c:58-75), i.e.
            // from whichever side initiates, with no role distinction. Since
            // this device layer is also what backs boringtun-cli as
            // `wg-quick`'s userspace implementation -- a client -- suppressing
            // it here would silently drop configured junk for the common case.
            // Embedders that genuinely want responder-only suppression can
            // still opt in via `AmneziaConfig::as_responder`.
            self.config.amnezia.clone(),
        )
        .map_err(Error::PeerSetup)?;

        let mut peer = Peer::new(tunn, next_index, endpoint, preshared_key);
        if let Some(range) = keepalive {
            peer.set_persistent_keepalive_range(range);
        }

        let peer = Arc::new(Mutex::new(peer));
        self.peers.insert(pub_key, Arc::clone(&peer));
        self.peers_by_idx.insert(next_index, Arc::clone(&peer));

        for AllowedIP { addr, cidr } in allowed_ips {
            self.peers_by_ip
                .insert(*addr, *cidr as _, Arc::clone(&peer));
        }

        tracing::info!("Peer added");
        Ok(())
    }

    pub fn new(name: &str, mut config: DeviceConfig) -> Result<Device, Error> {
        let poll = EventPoll::<Handler>::new()?;

        // Create a tunnel device
        let iface = Arc::new(TunSocket::new(name)?.set_non_blocking()?);
        let mtu = iface.mtu()?;

        // The content-padding clamp is runtime link state: a `DeviceConfig` is
        // built before the TUN exists, so an embedder cannot know the interface
        // MTU. Write it here, exactly as `AwgParams::apply` does on `set=1` --
        // this is what keeps the field's contract ("the device sets it from the
        // interface MTU") true for configurations that never see a UAPI
        // transaction. Peers snapshot `config.amnezia` when they are created,
        // so setting it before any peer exists covers all of them. Saturated,
        // not truncated: `65536 as u16` is 0, which `content_padding` reads as
        // "no clamp at all".
        config.amnezia.content_padding_mtu = mtu.min(u16::MAX as usize) as u16;

        #[cfg(not(target_os = "linux"))]
        let uapi_fd = -1;
        #[cfg(target_os = "linux")]
        let uapi_fd = config.uapi_fd;

        // Before `config` is moved into the device.
        // `filter(> 0)` so `Some(0)` and `None` cannot mean different things:
        // a zero-byte allowance already refuses every reply, so leaving both
        // spellings live would be two encodings of one state.
        let probe_responder = config
            .probe_reply_bytes_per_sec
            .filter(|&rate| rate > 0)
            .map(ProbeResponder::new);

        let mut device = Device {
            queue: Arc::new(poll),
            iface,
            config,
            exit_notice: Default::default(),
            yield_notice: Default::default(),
            fwmark: Default::default(),
            key_pair: Default::default(),
            listen_port: Default::default(),
            next_index: Default::default(),
            peers: Default::default(),
            peers_by_idx: Default::default(),
            peers_by_ip: AllowedIps::new(),
            udp4: Default::default(),
            udp6: Default::default(),
            udp_listener_fds: Vec::new(),
            udp4_gen: DiagGen::Untracked,
            udp6_gen: DiagGen::Untracked,
            udp_diag: DeviceUdpDiagnostics::new(),
            cleanup_paths: Default::default(),
            mtu: AtomicUsize::new(mtu),
            rate_limiter: None,
            probe_responder,
            imitation_hints: Default::default(),
            #[cfg(target_os = "linux")]
            pmtu: pmtu::DevicePmtu::new(Arc::clone(pmtu::ProcessPmtu::global())),
            #[cfg(test)]
            conn_recv_hook: Mutex::new(None),
            #[cfg(target_os = "linux")]
            uapi_fd,
            #[cfg(all(
                test,
                any(target_os = "android", target_os = "fuchsia", target_os = "linux")
            ))]
            mark_faults: Default::default(),
            #[cfg(test)]
            hold_mtu: AtomicBool::new(false),
            #[cfg(test)]
            refuse_ipv6: AtomicBool::new(false),
        };

        if uapi_fd >= 0 {
            device.register_api_fd(uapi_fd)?;
        } else {
            device.register_api_handler()?;
        }
        // On both API paths: the fd path has no socket watchdog, and the MTU
        // refresh used to live inside it -- freezing the padding clamp at the
        // startup snapshot for fd-activated daemons.
        device.register_mtu_monitor()?;
        device.register_iface_handler(Arc::clone(&device.iface))?;
        device.register_notifiers()?;
        device.register_timers()?;

        #[cfg(target_os = "macos")]
        {
            // Only for macOS write the actual socket name into WG_TUN_NAME_FILE
            if let Ok(name_file) = std::env::var("WG_TUN_NAME_FILE") {
                if name == "utun" {
                    std::fs::write(&name_file, device.iface.name().unwrap().as_bytes()).unwrap();
                    device.cleanup_paths.push(name_file);
                }
            }
        }

        Ok(device)
    }

    /// Bind the network-facing listener pair to `port` (0: one the OS picks),
    /// replacing the current pair.
    ///
    /// Transactional: on any error the device keeps exactly the listeners it
    /// had -- sockets, registered events, `listen_port` and peers' connected
    /// sockets -- and nothing of the attempt survives. A `listen_port=` that
    /// cannot be applied is refused; it does not take a working tunnel down.
    fn open_listen_socket(&mut self, port: u16) -> Result<(), Error> {
        // `awg syncconf` resends an unchanged ListenPort on every run, and
        // rebinding would not change anything here -- same port, same
        // options -- except to disconnect every peer's connected socket for
        // nothing. So an explicit, already-held port is a no-op. Not 0: that
        // asks the OS for a port, and a fresh one is what it gets.
        if port != 0
            && port == self.listen_port
            && self.udp4.is_some()
            && self.udp_listener_fds.len() == 1 + usize::from(self.udp6.is_some())
        {
            return Ok(());
        }

        // PREPARE. Bind, mark and clone the replacement pair before
        // registering anything or touching the current one, so every failure
        // up to here leaves the device as it was: the candidate sockets just
        // close.
        let (udp4, udp6, port) = self.bind_listen_pair(port)?;
        // The replacements inherit the device's fwmark: `set_fwmark` marks
        // the listeners it finds, and these are about to be them. Marked
        // here, not after the commit, because it can fail (EPERM without
        // sufficient SO_MARK permissions), and failure costs only the candidates.
        // Before the clone only for clarity: SO_MARK belongs to the socket, which a
        // clone shares, so the registered descriptor carries it either way.
        #[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
        for listener in std::iter::once(&udp4).chain(udp6.as_ref()) {
            self.mark_listener(listener)?;
        }
        let clone4 = udp4.try_clone()?;
        let clone6 = udp6.as_ref().map(socket2::Socket::try_clone).transpose()?;
        // The candidates' diagnostic identities, so their handlers can name
        // them. A failed rebind discards them; none is ever handed out again.
        let id4 = ListenerId {
            family: Family::V4,
            gen: udp_diagnostics::allocate_generation(),
        };
        let id6 = ListenerId {
            family: Family::V6,
            gen: udp_diagnostics::allocate_generation(),
        };

        // Register the pair, under the clones' descriptors -- the ones the
        // events are keyed by, and so the ones to remove them by. A refused
        // registration undoes itself inside `register_event`; when the second
        // is refused, the first -- already live -- is removed here, so no
        // candidate event outlives the failed attempt.
        //
        // Removing an event with the loop running is safe only with no
        // dispatch of it in flight or able to start (see
        // `EventPoll::clear_event_by_fd`). The device supplies that: this is
        // reached either before the loop starts (`DeviceHandle::new`) or from
        // `set=1` inside the device's write closure, and a worker dispatches
        // only while holding the device read lock, which the write excludes.
        let fd4 = self.register_udp_handler(clone4, id4, ListenerRole::Legacy)?;
        let fd6 = match clone6
            .map(|clone6| self.register_udp_handler(clone6, id6, ListenerRole::Legacy))
        {
            None => None,
            Some(Ok(fd)) => Some(fd),
            Some(Err(e)) => {
                unsafe { self.queue.clear_event_by_fd(fd4) };
                return Err(e);
            }
        };
        // An opted-in device's qualified shared sockets move with the
        // listener pair, prepared in the same transaction: a refused
        // replacement leaves the current pair and sockets alone.
        #[cfg(target_os = "linux")]
        let pmtu_pair = if self.pmtu.has_sockets() {
            match self.prepare_pmtu_sockets(port, udp6.is_some()) {
                Ok(pair) => Some(pair),
                Err(e) => {
                    for fd in std::iter::once(fd4).chain(fd6) {
                        unsafe { self.queue.clear_event_by_fd(fd) };
                    }
                    return Err(e);
                }
            }
        } else {
            None
        };

        // COMMIT: nothing below can fail. Remove the previous pair's events by
        // the descriptors they were registered under (their clones', not
        // `udp4`/`udp6`'s own, which were never registered), then close the
        // previous sockets by replacing them.
        let fds = std::iter::once(fd4).chain(fd6).collect();
        for fd in std::mem::replace(&mut self.udp_listener_fds, fds) {
            unsafe { self.queue.clear_event_by_fd(fd) };
        }
        self.udp4 = Some(udp4);
        self.udp6 = udp6;
        self.udp4_gen = id4.gen;
        self.udp6_gen = id6.gen;
        self.listen_port = port;
        self.imitation_hints.clear();
        #[cfg(target_os = "linux")]
        if let Some(pair) = pmtu_pair {
            self.commit_pmtu_sockets(pair);
        }

        // Peers' connected sockets are bound to the port just given up, so
        // they go with it -- only now, so a refused change leaves them alone.
        for peer in self.peers.values() {
            peer.lock().shutdown_endpoint();
        }

        Ok(())
    }

    /// Create, configure and bind a nonblocking IPv4/IPv6 listener pair on
    /// `port`, or on the port the OS picks for the IPv4 socket when `port` is
    /// 0. Returns the listeners and the port bound. Registers nothing.
    ///
    /// A host without IPv6 -- a kernel booted with `ipv6.disable=1`, built
    /// without it, or a sandbox that refuses the family -- gets the IPv4
    /// listener alone: only an IPv6 `socket()` refused for its family counts
    /// as that, and is logged. Every other IPv6 failure, such as the port
    /// being taken, still fails the whole bind, so a working dual-stack host
    /// never silently loses half its listeners.
    ///
    /// Decided per bind, so a device that came up without IPv6 picks it up at
    /// its next rebind -- `listen_port=` to another port, or to 0 -- if the
    /// host has gained it; re-sending the port it holds is a no-op, as ever.
    #[allow(clippy::type_complexity)]
    fn bind_listen_pair(
        &self,
        mut port: u16,
    ) -> Result<(socket2::Socket, Option<socket2::Socket>, u16), Error> {
        let udp4 = socket2::Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
        configure_udp_sharing(&udp4)?;
        udp4.bind(&SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port).into())?;
        udp4.set_nonblocking(true)?;

        if port == 0 {
            // Random port was assigned
            port = udp4
                .local_addr()?
                .as_socket()
                .ok_or_else(|| io::Error::other("listener has no inet address"))?
                .port();
        }

        #[cfg(test)]
        let refused = self
            .refuse_ipv6
            .load(Ordering::SeqCst)
            .then(|| io::Error::from_raw_os_error(libc::EAFNOSUPPORT));
        #[cfg(not(test))]
        let refused = None;
        let udp6 = match refused.map_or_else(
            || socket2::Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP)),
            Err,
        ) {
            Ok(udp6) => udp6,
            Err(e) if ipv6_is_unavailable(&e) => {
                tracing::warn!(
                    message = "IPv6 is unavailable on this host; listening on IPv4 only",
                    port = port,
                    error = %e
                );
                return Ok((udp4, None, port));
            }
            Err(e) => return Err(e.into()),
        };
        configure_udp_sharing(&udp6)?;
        // Keep Linux's reuse-port groups disjoint by family. A dual-stack
        // candidate can match our IPv4 socket and bypass an exclusive IPv6
        // holder. Mapped endpoints are normalized by Peer to use IPv4.
        #[cfg(target_os = "linux")]
        udp6.set_only_v6(true)?;
        udp6.bind(&SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, port, 0, 0).into())?;
        udp6.set_nonblocking(true)?;

        Ok((udp4, Some(udp6), port))
    }

    /// The committed listener of `family`, by diagnostic identity.
    fn listener_id(&self, family: Family) -> ListenerId {
        let gen = match family {
            Family::V4 => self.udp4_gen,
            Family::V6 => self.udp6_gen,
        };
        ListenerId { family, gen }
    }

    fn set_key(&mut self, private_key: x25519::StaticSecret) {
        let public_key = x25519::PublicKey::from(&private_key);
        let key_pair = Some((private_key.clone(), public_key));

        // x25519 (rightly) doesn't let us expose secret keys for comparison.
        // If the public keys are the same, then the private keys are the same.
        if Some(&public_key) == self.key_pair.as_ref().map(|p| &p.1) {
            return;
        }

        let rate_limiter = Arc::new(RateLimiter::new(&public_key, HANDSHAKE_RATE_LIMIT));

        #[cfg(target_os = "linux")]
        let (amnezia, now) = (self.config.amnezia.clone(), self.pmtu.process.now());
        for peer in self.peers.values_mut() {
            let mut p = peer.lock();
            p.tunnel.set_static_private(
                private_key.clone(),
                public_key,
                Some(Arc::clone(&rate_limiter)),
            );
            #[cfg(target_os = "linux")]
            pmtu::live_profile(&mut p, &amnezia, now);
        }
        #[cfg(target_os = "linux")]
        self.reap_pmtu_waits();

        self.key_pair = key_pair;
        self.imitation_hints.clear();
        self.rate_limiter = Some(rate_limiter);
    }

    /// Set the interface-wide AmneziaWG parameters.
    ///
    /// Returns `false` and changes nothing when the values already match.
    ///
    /// The short-circuit is an optimisation, not a correctness requirement:
    /// `awg syncconf` re-sends the whole `[Interface]` block on every peer add
    /// or revoke, so without it each of those would walk every peer, take every
    /// peer lock and log a spurious "parameters updated". Applying redundantly
    /// would still be *safe* — `Tunn::set_obfuscation` keeps established
    /// sessions, because obfuscation is framing rather than key material.
    /// (`set_key` above short-circuits for a stronger reason: rekeying really
    /// does drop sessions.)
    fn set_obfuscation(&mut self, obf: ObfuscationRanges, amnezia: AmneziaConfig) -> bool {
        if self.config.obf == obf && self.config.amnezia == amnezia {
            return false;
        }

        self.config.obf = obf;
        self.config.amnezia = amnezia;
        self.imitation_hints.clear();

        // Push to every existing peer, exactly as `set_key` does above. Peers
        // snapshot these values when their `Tunn` is built, so without this a
        // live change leaves each peer framing packets differently from the
        // interface that has to parse them: every tunnel dies silently and
        // stays dead until the daemon restarts. `awg syncconf` reaches here on
        // any `[Interface]` edit, so this is a routine path, not a corner case.
        let obf = self.config.obf;
        let amnezia = self.config.amnezia.clone();
        #[cfg(target_os = "linux")]
        let now = self.pmtu.process.now();
        for peer in self.peers.values_mut() {
            let mut p = peer.lock();
            p.tunnel.set_obfuscation(obf, amnezia.clone());
            // AWG framing is a same-path profile change for an enabled peer.
            #[cfg(target_os = "linux")]
            pmtu::live_profile(&mut p, &amnezia, now);
        }
        #[cfg(target_os = "linux")]
        self.reap_pmtu_waits();

        true
    }

    /// Give a candidate listener the device's fwmark, if one is set. An
    /// explicit `fwmark=0` is `Some(0)` and is applied as the value it is.
    #[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
    fn mark_listener(&self, listener: &socket2::Socket) -> io::Result<()> {
        let Some(mark) = self.fwmark else {
            return Ok(());
        };
        self.apply_mark(listener, mark)
    }

    /// Set SO_MARK on one of the device's sockets.
    /// Linux requires CAP_NET_ADMIN, or CAP_NET_RAW since Linux 5.17.
    #[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
    fn apply_mark(&self, socket: &socket2::Socket, mark: u32) -> io::Result<()> {
        #[cfg(test)]
        {
            let mut faults = self.mark_faults.lock();
            let faults = &mut *faults;
            if let Some(e) = MarkFaults::next(&mut faults.writes, &mut faults.fail_writes) {
                return Err(e);
            }
        }
        socket.set_mark(mark)
    }

    /// Read the SO_MARK one of the device's sockets carries now.
    #[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
    fn read_mark(&self, socket: &socket2::Socket) -> io::Result<u32> {
        #[cfg(test)]
        {
            let mut faults = self.mark_faults.lock();
            let faults = &mut *faults;
            if let Some(e) = MarkFaults::next(&mut faults.reads, &mut faults.fail_reads) {
                return Err(e);
            }
        }
        socket.mark()
    }

    /// Plan SO_MARK failures from now on: each `(index, errno)` fails that
    /// call, counting reads and writes separately from zero.
    #[cfg(all(
        test,
        any(target_os = "android", target_os = "fuchsia", target_os = "linux")
    ))]
    pub(crate) fn fail_mark_calls(&self, writes: &[(usize, i32)], reads: &[(usize, i32)]) {
        *self.mark_faults.lock() = MarkFaults {
            fail_writes: writes.to_vec(),
            fail_reads: reads.to_vec(),
            ..Default::default()
        };
    }

    /// Let the next `allowed` SO_MARK writes through and fail the one after
    /// with EPERM, once -- what `set_mark` returns without SO_MARK permission.
    #[cfg(all(
        test,
        any(target_os = "android", target_os = "fuchsia", target_os = "linux")
    ))]
    pub(crate) fn fail_mark_after(&self, allowed: usize) {
        self.fail_mark_calls(&[(allowed, libc::EPERM)], &[]);
    }

    /// `(reads, writes)` since the last plan, and whether any planned
    /// failure is still pending.
    #[cfg(all(
        test,
        any(target_os = "android", target_os = "fuchsia", target_os = "linux")
    ))]
    pub(crate) fn mark_calls(&self) -> (usize, usize, bool) {
        let faults = self.mark_faults.lock();
        let pending = !faults.fail_reads.is_empty() || !faults.fail_writes.is_empty();
        (faults.reads, faults.writes, pending)
    }

    /// Run `f` on the target's socket, if it still has one. Under the
    /// `set=1` write lock no listener or connected socket can come or go, so
    /// a target listed by `set_fwmark` always does; `None` is only the
    /// harmless answer should that ever not hold. One peer lock at a time,
    /// as everywhere: device, then peer, then endpoint.
    #[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
    fn with_mark_target<R>(
        &self,
        target: MarkTarget,
        f: impl FnOnce(&socket2::Socket) -> io::Result<R>,
    ) -> io::Result<Option<R>> {
        match target {
            MarkTarget::Udp4 => self.udp4.as_ref().map(f).transpose(),
            MarkTarget::Udp6 => self.udp6.as_ref().map(f).transpose(),
            #[cfg(target_os = "linux")]
            MarkTarget::Pmtu4 => self.pmtu.shared4.as_ref().map(|s| f(&s.sock)).transpose(),
            #[cfg(target_os = "linux")]
            MarkTarget::Pmtu6 => self.pmtu.shared6.as_ref().map(|s| f(&s.sock)).transpose(),
            MarkTarget::Peer(peer) => {
                let peer = peer.lock();
                let endpoint = peer.endpoint();
                endpoint.conn.as_ref().map(f).transpose()
            }
        }
    }

    /// Set the device's fwmark on its listeners and its peers' connected
    /// sockets, and store it once every one of them has taken it.
    ///
    /// Not transactional. The mark each socket carries now is read first,
    /// and a failed read changes nothing. When a socket then refuses the new
    /// mark, the ones already changed are put back, best effort, and the
    /// refusal is returned. Putting back can itself fail -- losing the
    /// permission to set SO_MARK is one case that refuses both -- so after
    /// an error the sockets can be left on a mix of marks. The stored mark
    /// stays the previous one throughout: `get=1`, rebinds and new peer
    /// sockets keep using it. A later successful update, to either mark,
    /// reconciles the sockets; a refusal that persists (permission, or
    /// socket-option policy) can prevent that.
    #[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
    fn set_fwmark(&mut self, mark: u32) -> Result<(), Error> {
        // Every socket this call marks, in the order it marks them, each
        // with the mark it actually carries now -- which after an earlier
        // failed update need not be the stored one.
        let peers = self.peers.values().map(|peer| MarkTarget::Peer(peer));
        let mut targets = Vec::new();
        #[cfg(not(target_os = "linux"))]
        let listeners = [MarkTarget::Udp4, MarkTarget::Udp6];
        // The qualified sockets carry the device's mark too; an enabled
        // peer's pin includes the mark, so a change is a known path change.
        #[cfg(target_os = "linux")]
        let listeners = [
            MarkTarget::Udp4,
            MarkTarget::Udp6,
            MarkTarget::Pmtu4,
            MarkTarget::Pmtu6,
        ];
        for target in listeners.iter().copied().chain(peers) {
            if let Some(previous) = self.with_mark_target(target, |s| self.read_mark(s))? {
                targets.push((target, previous));
            }
        }

        for (changed, &(target, _)) in targets.iter().enumerate() {
            if let Err(e) = self.with_mark_target(target, |s| self.apply_mark(s, mark)) {
                self.restore_marks(&targets[..changed], mark, target, &e);
                return Err(e.into());
            }
        }

        self.fwmark = Some(mark);
        Ok(())
    }

    /// Put each of `changed` back to the mark it carried before this update,
    /// newest first, trying every one however many refuse. Best effort: a
    /// socket that refuses keeps the new mark, and the refusal is only
    /// logged -- the caller reports the error that started this.
    #[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
    fn restore_marks(
        &self,
        changed: &[(MarkTarget, u32)],
        requested: u32,
        refused_by: MarkTarget,
        cause: &io::Error,
    ) {
        for &(target, previous) in changed.iter().rev() {
            if let Err(e) = self.with_mark_target(target, |s| self.apply_mark(s, previous)) {
                tracing::error!(
                    message = "could not restore a socket's fwmark after a failed update",
                    socket = target.kind(),
                    restoring = previous,
                    requested,
                    refused_by = refused_by.kind(),
                    cause = %cause,
                    error = %e,
                );
            }
        }
    }

    fn clear_peers(&mut self) {
        self.imitation_hints.clear();
        // Connected-socket handlers retain their peers. As in remove_peer,
        // shut down the sockets before dropping the maps so the poller can
        // reclaim those handlers and stop intercepting replacement traffic.
        for peer in self.peers.values() {
            let mut p = peer.lock();
            #[cfg(target_os = "linux")]
            pmtu::disable(&mut p, self.pmtu.process.now());
            p.shutdown_endpoint();
        }
        #[cfg(target_os = "linux")]
        {
            self.pmtu.owners.clear();
            self.pmtu.forget_all();
            // Removed peers keep no inert echo: a re-added key starts clean.
            self.pmtu.inert.lock().clear();
            self.reap_pmtu_waits();
        }
        self.peers.clear();
        self.peers_by_idx.clear();
        self.peers_by_ip.clear();
    }

    fn register_notifiers(&mut self) -> Result<(), Error> {
        let yield_ev = self
            .queue
            // The notification event handler simply returns Action::Yield
            .new_notifier(Box::new(|_, _| Action::Yield))?;
        self.yield_notice = Some(yield_ev);

        let exit_ev = self
            .queue
            // The exit event handler simply returns Action::Exit
            .new_notifier(Box::new(|_, _| Action::Exit))?;
        self.exit_notice = Some(exit_ev);
        Ok(())
    }

    fn register_timers(&self) -> Result<(), Error> {
        self.queue.new_periodic_event(
            // Reset the rate limiter every second give or take
            Box::new(|d, _| {
                if let Some(r) = d.rate_limiter.as_ref() {
                    r.reset_count()
                }
                Action::Continue
            }),
            std::time::Duration::from_secs(1),
        )?;

        self.queue.new_periodic_event(
            // Execute the timed function of every peer in the list
            Box::new(|d, t| {
                let peer_map = &d.peers;

                // No IPv6 listener on a host without IPv6: timers still run,
                // and a send to an IPv6 endpoint fails as it would anywhere
                // the family is missing.
                let (udp4, udp6) = match d.udp4.as_ref() {
                    Some(udp4) => (udp4, d.udp6.as_ref()),
                    None => return Action::Continue,
                };

                // Go over each peer and invoke the timer function
                for peer in peer_map.values() {
                    let mut p = peer.lock();
                    // Enabled peers are serviced by their owner below, which
                    // drives the same timers under finite budgets.
                    #[cfg(target_os = "linux")]
                    if p.pmtu.is_some() {
                        continue;
                    }
                    let endpoint_addr = match p.endpoint().addr {
                        Some(addr) => addr,
                        None => continue,
                    };

                    match p.update_timers(&mut t.dst_buf[..]) {
                        TunnResult::Done => {}
                        TunnResult::Err(WireGuardError::ConnectionExpired) => {
                            p.shutdown_endpoint(); // close open udp socket
                        }
                        TunnResult::Err(e) => tracing::error!(message = "Timer error", error = ?e),
                        TunnResult::WriteToNetwork(packet) => {
                            udp_diagnostics::timer_send_step(
                                &d.udp_diag,
                                &mut p,
                                udp4,
                                d.listener_id(Family::V4),
                                udp6,
                                d.listener_id(Family::V6),
                                endpoint_addr,
                                packet,
                            );
                        }
                        // update_timers only yields Done/Err/WriteToNetwork, but
                        // this runs on a 250 ms tick for every peer: an
                        // unexpected variant must not take the daemon down.
                        other => tracing::error!(
                            message = "Unexpected result from update_timers",
                            result = ?other
                        ),
                    };
                }
                #[cfg(target_os = "linux")]
                d.pmtu_service_round(t);
                Action::Continue
            }),
            std::time::Duration::from_millis(250),
        )?;
        // Enabled peers' own deadlines, coalesced per owner.
        #[cfg(target_os = "linux")]
        self.queue.new_periodic_event(
            Box::new(|d, t| {
                d.pmtu_due_round(t);
                pmtu::reap_wanted_waits(d);
                Action::Continue
            }),
            std::time::Duration::from_millis(pmtu::DUE_TICK_MS),
        )?;
        Ok(())
    }

    pub(crate) fn trigger_yield(&self) {
        self.queue
            .trigger_notification(self.yield_notice.as_ref().unwrap())
    }

    pub(crate) fn trigger_exit(&self) {
        self.queue
            .trigger_notification(self.exit_notice.as_ref().unwrap())
    }

    pub(crate) fn cancel_yield(&self) {
        self.queue
            .stop_notification(self.yield_notice.as_ref().unwrap())
    }

    /// Registers the listener event for `udp`, which the handler takes
    /// ownership of, and returns the descriptor it is registered under --
    /// what `open_listen_socket` must later clear it by. `id` names the
    /// listener in the diagnostics of the replies the handler sends.
    fn register_udp_handler(
        &self,
        udp: socket2::Socket,
        id: ListenerId,
        role: ListenerRole,
    ) -> Result<RawFd, Error> {
        let fd = udp.as_raw_fd();
        // Logged at most once per socket. The keyless path is re-dispatched
        // for every batch of arriving datagrams, and a daemon that is never
        // given a key stays on it indefinitely, so logging per dispatch would
        // turn one misconfiguration into unbounded log volume. Once carries
        // the whole signal: the operator needs to know traffic arrived before
        // the key, not how much of it did.
        let warned_keyless = AtomicBool::new(false);
        // This one latches the *retry*, not just its log line, and it never
        // clears. The flag lives in this closure, so only a fresh listener
        // socket gets a fresh one. `register_udp_handler` is called once for
        // udp4 and once for udp6, so there are two of these and a v4 failure
        // does not gate v6.
        //
        // Not because the watch budget is permanently gone -- it is not.
        // `max_user_watches` is counted per real UID, not per process, so
        // another process under this UID can free some; and every connected
        // handler this device releases gives one back, via `set_endpoint` on a
        // roam, the `ConnectionExpired` arm in the timer above, and
        // `remove_peer`. Capacity does come back. This listener stops asking.
        //
        // That is deliberate, because the two costs are not alike. Not asking
        // costs throughput: the peer's traffic goes over the shared listener,
        // which is how a `use_connected_socket=false` device runs all day.
        // Asking again costs the peer's traffic outright: the rollback below
        // clears `endpoint.conn`, so `connect_endpoint` stops short-circuiting
        // and every subsequent datagram redoes the whole
        // socket/bind/connect/epoll_ctl dance -- and the kernel prefers that
        // half-built connected socket over the wildcard listener, so anything
        // arriving between the `connect(2)` and the `close(2)` is delivered to
        // a socket with no reader and dies with it. The attempt count is pinned
        // by `a_peer_whose_upgrade_cannot_succeed_does_not_retry_it_per_datagram`:
        // 52 authenticated datagrams, exactly one `EPOLL_CTL_ADD`. (The loss
        // rate under that storm was observed once under strace, which widens
        // the window; it is not pinned by a test.)
        //
        // So a periodic retry buys back an optimisation by re-buying that loss.
        // A cooldown resumes the storm once per period, per peer, forever --
        // and a failed `epoll_ctl` says nothing about when capacity returns, so
        // no period is the right one. Clearing the flag when a handler is freed
        // is worse: handlers are freed on every roam, and an authenticated peer
        // roaming rapidly is the workload that exhausts the watches, so the
        // gate would be cleared as fast as it is set, in exactly the case it
        // exists for.
        //
        // Recovering the optimisation therefore means a new listener socket:
        // in practice, a restart. A `listen_port=` rebind to a new port rearms
        // the flag when it succeeds, but out of watches is exactly when it
        // fails: `open_listen_socket` then keeps the current listeners, and
        // with them this latched flag, and reports the error. It is safe to
        // attempt, not a recovery to rely on. (A rebind to the port already
        // held is a no-op and rearms nothing.)
        //
        // Not conditioned on the errno either. On the fresh UDP socket
        // `Peer::connect_endpoint` hands to `register_conn_handler` below,
        // `epoll_ctl(EPOLL_CTL_ADD)` can realistically only return ENOSPC or
        // ENOMEM -- `register_event` explains why EMFILE cannot occur there,
        // and `insert_at` deletes any prior registration at the index, so not
        // EEXIST -- and both are exhaustion.
        //
        // The retry itself is upstream behaviour this fork did not introduce.
        // Gating it is a deliberate change.
        let conn_upgrade_disabled = AtomicBool::new(false);
        // Also at most once, and for a sharper reason than volume. Whether a
        // cookie reply amplifies is fixed by S1/S2/S3, so once it is true it is
        // true for every datagram of that kind until the operator changes the
        // configuration -- and the datagrams that reach it arrive at flood rate
        // by construction, since a cookie is only produced once the limiter is
        // under load. Logging per refusal would turn one misconfiguration into
        // a log flood driven by the attacker.
        //
        // Keyed on the reply length rather than latched to a bare `true`,
        // because "until the operator changes the configuration" is exactly
        // what a `bool` cannot express: `set_obfuscation` rewrites S3 under a
        // live socket (`awg syncconf` re-sends the whole `[Interface]` block on
        // any peer add or revoke), and a latched flag would suppress the
        // warning for every configuration after the first. The reply length is
        // `S3 + 64`, so it moves only when the operator moves it -- unlike the
        // request length, which alternates between an initiation and a response
        // and would hand an attacker a way to drive the log.
        const NEVER_WARNED: usize = usize::MAX;
        let warned_cookie_amplifier = AtomicUsize::new(NEVER_WARNED);
        self.queue.new_event(
            fd,
            Box::new(move |d, t| {
                // Handler that handles anonymous packets over UDP
                let mut iter = MAX_ITR;
                // `DeviceHandle::new` binds this socket, via its
                // `open_listen_socket(0)` call, before any `private_key=` can
                // arrive over the UAPI -- so a datagram in that window reaches
                // a device that has no key yet.
                //
                // Panicking here did not merely lose a worker:
                // `DeviceHandle::wait` joins the workers with
                // `thread.join().unwrap()`, so a panicked worker panics the
                // main thread and the whole daemon exits. One unauthenticated datagram, no key required, and
                // the interface is gone -- measured, not inferred: with the
                // panic restored the interop harness reports "Unable to modify
                // interface: No such device" at the next `awg setconf`.
                //
                // `set_key` establishes `key_pair` and `rate_limiter`
                // together, so neither can be observed without the other; both
                // are checked anyway rather than unwrapping the second on the
                // strength of the first.
                let (private_key, public_key) = match d.key_pair.as_ref() {
                    Some(pair) => pair,
                    None => {
                        if !warned_keyless.swap(true, Ordering::Relaxed) {
                            tracing::debug!("dropping datagrams: no private key set yet");
                        }
                        drain_datagrams(&udp, &mut t.src_buf);
                        return Action::Continue;
                    }
                };
                let rate_limiter = match d.rate_limiter.as_ref() {
                    Some(limiter) => limiter,
                    None => {
                        if !warned_keyless.swap(true, Ordering::Relaxed) {
                            tracing::debug!("dropping datagrams: no rate limiter yet");
                        }
                        drain_datagrams(&udp, &mut t.src_buf);
                        return Action::Continue;
                    }
                };
                // Interface-wide AmneziaWG tag ranges. `ObfuscationRanges` is
                // `Copy`, so this is a cheap snapshot for the whole batch.
                let obf = d.config.obf;
                // What replies go out on. A qualified socket receives its
                // share of the port's datagrams, but only enabled peers' own
                // outputs use the qualified policy: a disabled peer's reply,
                // and any reply to an unauthenticated source, leaves on the
                // legacy listener of the same family, as it always did.
                let (reply_udp, reply_id) = match role {
                    ListenerRole::Legacy => (&udp, id),
                    #[cfg(target_os = "linux")]
                    ListenerRole::Qualified => {
                        match (id.family, d.udp4.as_ref(), d.udp6.as_ref()) {
                            (Family::V4, Some(s), _) => (s, d.listener_id(Family::V4)),
                            (Family::V6, _, Some(s)) => (s, d.listener_id(Family::V6)),
                            _ => {
                                drain_datagrams(&udp, &mut t.src_buf);
                                return Action::Continue;
                            }
                        }
                    }
                };

                // Loop while we have packets on the anonymous connection

                // Safety: the `recv_from` implementation promises not to write uninitialised
                // bytes to the buffer, so this casting is safe.
                let src_buf =
                    unsafe { &mut *(&mut t.src_buf[..] as *mut [u8] as *mut [MaybeUninit<u8>]) };
                // Bound the batch on datagrams *received*, not on datagrams
                // fully processed. Every `continue` below -- unrecognised
                // framing, a probe reply, a cookie reply, an unknown peer --
                // skips the bottom of the loop, so with the decrement down
                // there a flood of anything that is not a valid peer packet
                // kept this worker inside a single dispatch indefinitely. It
                // holds the device read lock while it spins, so `awg set`
                // blocks for the duration of the flood, and this worker's
                // timers never run. `MAX_ITR` is what `drain_datagrams`
                // already bounds itself by; this makes the main path agree.
                //
                // The budget is spent *before* the receive, not after it: with
                // the test inside the loop body the last iteration called
                // `recv_from` first and broke afterwards, so one datagram per
                // saturated dispatch was taken off the socket and dropped
                // unprocessed -- a legitimate handshake as readily as junk.
                while iter > 0 {
                    let Ok((packet_len, addr)) = udp.recv_from(src_buf) else {
                        break;
                    };
                    iter -= 1;
                    #[cfg(all(test, target_os = "linux"))]
                    d.pmtu.received[usize::from(role != ListenerRole::Legacy)]
                        .fetch_add(1, Ordering::Relaxed);

                    // Resolved once, here, rather than twice further down behind
                    // `unwrap()`. A `SockAddr` whose family is neither AF_INET
                    // nor AF_INET6 cannot be replied to *or* attributed to a
                    // peer, and a panic in this worker takes the whole daemon
                    // down (see the keyless comment above), so it is dropped.
                    let Some(from) = addr.as_socket() else {
                        continue;
                    };

                    // AmneziaWG framing first, probe detection only if that
                    // fails. The order lives inside `classify` rather than here
                    // so it can be tested; see its doc for why getting it
                    // backwards makes the server answer its own clients.
                    //
                    // `classify` reads the message type through the
                    // header-protection mask when a key is set, and that reading
                    // is the only one: an unmasked tag cannot pass for ours on a
                    // device that requires masking. It never modifies the
                    // datagram, so what probe detection sees is what arrived.
                    let candidates = match d.imitation_hints.classify(
                        &t.src_buf[..packet_len],
                        &d.config.amnezia,
                        obf,
                        from,
                        d.probe_responder.as_ref(),
                        &mut t.probe_rng,
                    ) {
                        probe_reply::Ingress::Wireguard(candidates) => candidates,
                        probe_reply::Ingress::Reply(reply) => {
                            udp_diagnostics::unauthenticated_send_step(
                                &d.udp_diag,
                                reply_udp,
                                reply_id,
                                Site::ProbeReply,
                                &reply,
                                from,
                                &addr,
                            );
                            continue;
                        }
                        probe_reply::Ingress::Drop => continue,
                    };

                    // The datagram's shape can fit more than one packet kind, so
                    // each is tried in turn and the first that authenticates is
                    // the one accepted (`noise::inbound`). The rate limiter
                    // checks mac1 and mac2 over each candidate's canonical
                    // message -- the S-prefix stripped and header protection
                    // undone. That order is mandatory: the MACs are computed
                    // over the unpadded packet, so verifying the padded datagram
                    // fails the check. It mirrors the kernel module, which
                    // strips at device level before peer lookup.
                    //
                    // A trial is `authenticate_anonymous`: find the peer the
                    // candidate names and have its tunnel authenticate it. A
                    // trial that fails changes nothing, so the next candidate
                    // meets the same peers; the one that succeeds keeps its
                    // peer locked until the packet is committed below.
                    let datagram = &t.src_buf[..packet_len];
                    let dst_buf = &mut t.dst_buf;
                    #[cfg(target_os = "linux")]
                    let arrival = Some((from, d.pmtu.path_facts(d.fwmark)));
                    #[cfg(not(target_os = "linux"))]
                    let arrival = None;
                    let outcome = inbound::receive(
                        &d.config.amnezia,
                        obf,
                        rate_limiter,
                        Some(from.into()),
                        &candidates,
                        datagram,
                        |packet| {
                            authenticate_anonymous(
                                &d.peers,
                                &d.peers_by_idx,
                                private_key,
                                public_key,
                                packet,
                                &mut dst_buf[..],
                                arrival,
                            )
                        },
                    );

                    let (peer, mut p, packet) = match outcome {
                        inbound::Inbound::Accepted(accepted) => accepted,
                        inbound::Inbound::Cookie(demand) => {
                            // Nothing here has been authenticated. The limiter
                            // demands a cookie on a valid mac1, and mac1 is keyed
                            // on this server's *public* key -- which is in every
                            // client configuration -- so the source address is
                            // as attacker-chosen as a probe's, and the reply is
                            // as amplifiable. Decided before the junk is
                            // generated: see `cookie_reply_len`.
                            let cookie_len = match rate_limiter.format_cookie_demand(
                                obf,
                                &mut OsRng,
                                &demand,
                                &mut t.dst_buf,
                            ) {
                                Ok(cookie) => cookie.len(),
                                Err(_) => continue,
                            };
                            let reply_len = d.config.amnezia.cookie_reply_len(cookie_len);
                            match reply_policy::cookie_verdict(from, packet_len, reply_len) {
                                reply_policy::CookieVerdict::Send => {
                                    // The limiter writes a bare cookie reply; it
                                    // does not know about S3. Re-prefix it in
                                    // place before sending, or the peer will
                                    // reject it. A RandomTrailers suffix is
                                    // drawn only from the room parity leaves,
                                    // and what comes out is checked again: the
                                    // bound shapes the draw, the check is the
                                    // guard.
                                    let cookie_config = d.imitation_hints.cookie_config(
                                        &d.config.amnezia,
                                        from,
                                        datagram,
                                    );
                                    if let Ok(out) = cookie_config.prepend_outbound_with_trailer(
                                        obf,
                                        &mut t.dst_buf,
                                        cookie_len,
                                        Some(TrailerRoom::cookie_reply(packet_len)),
                                        &mut t.junk_rng,
                                    ) {
                                        if !reply_amplifies(packet_len, out.len()) {
                                            udp_diagnostics::unauthenticated_send_step(
                                                &d.udp_diag,
                                                reply_udp,
                                                reply_id,
                                                Site::CookieReply,
                                                out,
                                                from,
                                                &addr,
                                            );
                                        }
                                    }
                                }
                                reply_policy::CookieVerdict::RefusedSource => {}
                                reply_policy::CookieVerdict::WouldAmplify => {
                                    if warned_cookie_amplifier.swap(reply_len, Ordering::Relaxed)
                                        != reply_len
                                    {
                                        tracing::warn!(
                                            message = "suppressing cookie replies: S3 makes them \
                                                       larger than the packets that provoke them, \
                                                       which is a reflection amplifier. Handshakes \
                                                       will fail while this interface is under \
                                                       load; lower S3.",
                                            reply_len = reply_len,
                                            request_len = packet_len,
                                        );
                                    }
                                }
                            }
                            continue;
                        }
                        // Recognised framing that no peer authenticated -- an
                        // unknown peer, a stale index, a forgery. Dropped, not
                        // handed back to probe detection: nothing is answered.
                        // An Auto prelude whose bytes merely fit a packet shape
                        // is refused here too, so when every reading failed for
                        // a reason that established nothing, it may still be
                        // recorded as evidence for this source.
                        inbound::Inbound::Refused(refusal) => {
                            if refusal.allows_imitation_hint {
                                d.imitation_hints.observe_refused(
                                    datagram,
                                    &d.config.amnezia,
                                    from,
                                );
                            }
                            continue;
                        }
                        inbound::Inbound::NotOurs => continue,
                    };

                    // We found a peer, use it to decapsulate the message+
                    let mut flush = false; // Are there packets to send from the queue?
                    use crate::noise::amnezia::AmneziaImitationProtocol as P;
                    let auto_initiation = d.config.amnezia.imitation.protocol == P::Auto
                        && matches!(&packet, Authenticated::HandshakeInit(_));
                    let hint = if auto_initiation {
                        d.imitation_hints.get(from)
                    } else {
                        None
                    };
                    let moves_endpoint = packet.moves_endpoint();
                    #[cfg(target_os = "linux")]
                    let enabled = p.pmtu.is_some();
                    #[cfg(not(target_os = "linux"))]
                    let enabled = false;
                    if enabled {
                        // The E-aware commit of the reading just
                        // authenticated, once; every output on the pinned
                        // qualified egress, under finite budgets.
                        #[cfg(target_os = "linux")]
                        {
                            let tun = d.pmtu.tun.lock().clone();
                            let process = &d.pmtu.process;
                            let clock = || process.now();
                            let sink: &TunSocket = &t.iface;
                            let env = d.pmtu.env(&d.udp_diag, d.fwmark, sink, &tun, &clock);
                            let owns = |a: IpAddr| d.peer_owns(peer, a);
                            let f = pmtu::commit_shared(
                                &mut p,
                                &env,
                                packet,
                                from,
                                datagram,
                                hint,
                                &owns,
                                process.now(),
                                &mut t.dst_buf[..],
                            );
                            d.pmtu_followup(peer, &mut p, f);
                        }
                    } else {
                        match commit_anonymous(
                            &mut p,
                            packet,
                            from,
                            datagram,
                            hint,
                            &mut t.dst_buf[..],
                        ) {
                            TunnResult::Done => {}
                            TunnResult::Err(_) => continue,
                            TunnResult::WriteToNetwork(packet) => {
                                flush = true;
                                udp_diagnostics::listener_peer_send_step(
                                    &d.udp_diag,
                                    &mut p,
                                    reply_udp,
                                    reply_id,
                                    Site::HandshakeReply,
                                    packet,
                                    from,
                                    &addr,
                                );
                            }
                            TunnResult::WriteToTunnelV4(packet, addr) => {
                                if d.peer_owns(peer, addr.into()) {
                                    t.iface.write4(packet);
                                }
                            }
                            TunnResult::WriteToTunnelV6(packet, addr) => {
                                if d.peer_owns(peer, addr.into()) {
                                    t.iface.write6(packet);
                                }
                            }
                        };
                    }

                    if auto_initiation && p.tunnel.imitation_protocol() != P::None {
                        d.imitation_hints.discard(from);
                    }

                    if flush {
                        // Flush pending queue
                        while let TunnResult::WriteToNetwork(packet) =
                            p.tunnel.decapsulate(None, &[], &mut t.dst_buf[..])
                        {
                            udp_diagnostics::listener_peer_send_step(
                                &d.udp_diag,
                                &mut p,
                                reply_udp,
                                reply_id,
                                Site::ListenerFlush,
                                packet,
                                from,
                                &addr,
                            );
                        }
                    }

                    // `commit_anonymous` has recorded `from` as the endpoint,
                    // unless this was a cookie reply, which moves nothing and
                    // so has no business opening a connected socket either.
                    // The upgrade below connects to the recorded endpoint
                    // whatever happens here, so this guard is not what keeps
                    // a cookie reply from redirecting the peer.
                    if !moves_endpoint {
                        continue;
                    }

                    // This packet was OK, that means we want to create a connected socket for this peer
                    if d.config.use_connected_socket
                        && !conn_upgrade_disabled.load(Ordering::Relaxed)
                        && !p.upgrade_suppressed()
                    {
                        // The gate below latches a failed `register_conn_handler`;
                        // this handles a failed `connect_endpoint`, for the same
                        // reason. That rollback and this `?` both leave
                        // `endpoint.conn` at `None`, so `connect_endpoint` stops
                        // short-circuiting and the peer's next datagram redoes
                        // the whole socket/bind/connect sequence -- one per
                        // datagram, with no log at all before this.
                        //
                        // `Error::Connect` is excluded, and that exclusion is
                        // the point. `connect_endpoint` returns
                        // `Connect("Connected")` for every datagram that reaches
                        // the shared listener while `conn` is already committed,
                        // which is what the tail of a roaming burst does: the
                        // first packet upgrades and the rest land on it.
                        // Latching there would take the connected socket away
                        // from every healthy peer on this listener at the first
                        // roam.
                        //
                        // Everything else is split by what the errno proves.
                        // Only descriptor or memory exhaustion is a statement
                        // about this process, and so about every peer on this
                        // listener; a route lookup that fails for one endpoint
                        // address -- `unreachable` route, missing default
                        // during a WAN flap, fwmark policy -- says nothing
                        // about any other peer's, and latching the listener
                        // for it would cost all of them their connected socket
                        // until the daemon restarts. Those suppress on the
                        // *peer*, cleared when its endpoint address changes.
                        // An errno the classifier does not recognise takes the
                        // per-peer path too: still bounded at one attempt per
                        // peer per address, never one per datagram.
                        // An enabled peer's connected socket is created with
                        // the qualified policy, read back before publication.
                        // Its OS-hint option is set only here, at creation.
                        #[cfg(target_os = "linux")]
                        let hints = pmtu::wants_hints(&p);
                        #[cfg(not(target_os = "linux"))]
                        let hints = false;
                        let upgrade =
                            p.connect_endpoint_hinted(d.listen_port, d.fwmark, enabled, hints);
                        if let Err(ref e) = upgrade {
                            if !matches!(e, Error::Connect(_)) {
                                let first = if is_upgrade_exhaustion(e) {
                                    !conn_upgrade_disabled.swap(true, Ordering::Relaxed)
                                } else {
                                    p.suppress_upgrade()
                                };
                                if first {
                                    tracing::warn!(
                                        message = "Failed to open a connected socket for peer; \
                                                   staying on the shared socket",
                                        error = ?e
                                    );
                                }
                            }
                        }
                        if let Ok(sock) = upgrade {
                            // The socket just committed gets its diagnostic
                            // generation under this same peer lock, before its
                            // handler exists: nothing can observe it under the
                            // generation it replaces.
                            let gen = udp_diagnostics::commit_connected_socket(&d.udp_diag, &mut p);
                            p.set_connected_qualified(enabled);
                            // Likewise its lifetime, which its handler checks
                            // before acting on anything it receives.
                            let lifetime = p.commit_connection_lifetime();
                            // The address the socket was connected to, which
                            // is the endpoint as recorded -- not `from`. The two
                            // are the same for every packet that roams, but a
                            // handler keyed to an address its socket is not
                            // connected to fails `is_current_connection` on
                            // every datagram, and that socket outranks the
                            // listener for its 4-tuple: a blackhole.
                            let connected = p.endpoint().addr.unwrap_or(from);
                            // Not `unwrap`: this is `epoll_ctl(EPOLL_CTL_ADD)`,
                            // which fails with ENOSPC once this UID is out of
                            // `max_user_watches` -- reachable on a server with
                            // many peers, and drivable by an *authenticated*
                            // peer roaming rapidly, since every new source
                            // address arrives here. Not by an unauthenticated
                            // flood: this runs only after the rate limiter, peer
                            // lookup and the tunnel have all accepted the
                            // datagram. Note the sibling `Result` one line
                            // above is already handled this way.
                            if let Err(e) = d.register_conn_handler(
                                Arc::clone(peer),
                                sock,
                                connected,
                                gen,
                                lifetime,
                            ) {
                                // `swap`, not `store`: four worker threads can
                                // race into this block on different peers.
                                if !conn_upgrade_disabled.swap(true, Ordering::Relaxed) {
                                    tracing::warn!(
                                        message = "Failed to register connected socket for peer; \
                                                   reverting to the shared socket",
                                        error = ?e
                                    );
                                }
                                // Roll the connection back, or this is a
                                // blackhole rather than a fallback:
                                // `connect_endpoint` has already stored a clone
                                // in `endpoint.conn`, so the send path would go
                                // on using a socket that now has no receive
                                // handler registered. Clearing it puts both
                                // directions back on the shared socket, which is
                                // what "falling back" has to mean.
                                //
                                // Cleared rather than `shutdown_endpoint()`:
                                // that exists to raise EPOLLHUP so the event
                                // loop frees a *registered* handler, and on this
                                // path registration is precisely what failed --
                                // `register_event` already dropped the handler
                                // box. All the shutdown would add here is an
                                // `info!` on a socket that never entered
                                // service.
                                p.endpoint_mut().conn = None;
                            } else {
                                // Reported here, not in `connect_endpoint`:
                                // this is the arm on which the connected socket
                                // actually enters service. It runs at most once
                                // per peer per source address, since the next
                                // datagram short-circuits on `conn.is_some()`.
                                //
                                // Still under two locks -- the peer `Mutex`
                                // this dispatch holds and the device read lock
                                // -- but no longer under `Peer::endpoint`'s
                                // write guard, which `connect_endpoint` held.
                                tracing::info!(
                                    message = "Connected endpoint",
                                    port = d.listen_port,
                                    endpoint = ?connected
                                );
                            }
                        }
                    }
                }
                Action::Continue
            }),
        )?;
        Ok(fd)
    }

    /// `endpoint` is the address `udp` is connected to, `gen` its diagnostic
    /// generation and `lifetime` its identity as the peer's current socket.
    fn register_conn_handler(
        &self,
        peer: Arc<Mutex<Peer>>,
        udp: socket2::Socket,
        endpoint: SocketAddr,
        gen: DiagGen,
        lifetime: peer::ConnLifetime,
    ) -> Result<(), Error> {
        self.queue.new_event(
            udp.as_raw_fd(),
            Box::new(move |d, t| {
                // The conn_handler handles packet received from a connected UDP socket, associated
                // with a known peer, this saves us the hustle of finding the right peer. If another
                // peer gets the same ip, it will be ignored until the socket does not expire.
                let iface = &t.iface;
                let mut iter = MAX_ITR;

                // An enabled peer's error queue first: at most 16 entries per
                // readiness, before any ordinary receive (DPLPMTUD OS hints).
                #[cfg(target_os = "linux")]
                d.pmtu_errqueue_ready(&peer, &udp, endpoint, &lifetime, &**iface);

                // Safety: the `recv_from` implementation promises not to write uninitialised
                // bytes to the buffer, so this casting is safe.
                let src_buf =
                    unsafe { &mut *(&mut t.src_buf[..] as *mut [u8] as *mut [MaybeUninit<u8>]) };

                // Any error ends the batch, as it always did; one that is not
                // the end of the queue is reported first.
                while let RecvStep::Datagram(read_bytes) = udp_diagnostics::conn_recv_step(
                    &d.udp_diag,
                    &peer,
                    &udp,
                    gen,
                    endpoint,
                    src_buf,
                ) {
                    #[cfg(test)]
                    d.conn_recv_point(ConnRecvPoint::Received, endpoint);
                    let mut flush = false;
                    let mut p = peer.lock();
                    #[cfg(target_os = "linux")]
                    let enabled = p.pmtu.is_some();
                    #[cfg(not(target_os = "linux"))]
                    let enabled = false;
                    // A datagram received before a roam, an endpoint change or
                    // an expiry retired this socket is stale: acting on it
                    // could restore evidence the move discarded, consume an
                    // initiation, deliver a packet or answer through a socket
                    // the peer no longer uses. Checked under the lock the
                    // datagram would be processed under, so nothing can retire
                    // the socket in between. Every datagram, not only auto
                    // preludes. Ending the batch is enough: retiring shut the
                    // socket down, so once this handler returns the poller
                    // reports the hang-up and drops it, as it always has.
                    if !p.is_current_connection(&lifetime, endpoint) {
                        drop(p);
                        #[cfg(test)]
                        d.conn_recv_point(ConnRecvPoint::Handled, endpoint);
                        break;
                    }
                    if enabled {
                        // One authentication through the E-aware read; an
                        // empty datagram stays a receive no-op.
                        #[cfg(target_os = "linux")]
                        {
                            let tun = d.pmtu.tun.lock().clone();
                            let process = &d.pmtu.process;
                            let clock = || process.now();
                            let sink: &TunSocket = iface;
                            let env = d.pmtu.env(&d.udp_diag, d.fwmark, sink, &tun, &clock);
                            let owns = |a: IpAddr| d.peer_owns(&peer, a);
                            let f = pmtu::ingress_connected(
                                &mut p,
                                &env,
                                &t.src_buf[..read_bytes],
                                endpoint,
                                &owns,
                                process.now(),
                                &mut t.dst_buf[..],
                            );
                            d.pmtu_followup(&peer, &mut p, f);
                        }
                    } else {
                        match receive_on_connection(
                            &mut p.tunnel,
                            endpoint,
                            &t.src_buf[..read_bytes],
                            &mut t.dst_buf[..],
                        ) {
                            TunnResult::Done => {}
                            TunnResult::Err(e) => log_decapsulate_error(p.index(), &e),
                            TunnResult::WriteToNetwork(packet) => {
                                flush = true;
                                udp_diagnostics::connected_send_step(
                                    &d.udp_diag,
                                    &mut p,
                                    &udp,
                                    gen,
                                    endpoint,
                                    Site::ConnectedReply,
                                    packet,
                                );
                            }
                            TunnResult::WriteToTunnelV4(packet, addr) => {
                                if d.peer_owns(&peer, addr.into()) {
                                    iface.write4(packet);
                                }
                            }
                            TunnResult::WriteToTunnelV6(packet, addr) => {
                                if d.peer_owns(&peer, addr.into()) {
                                    iface.write6(packet);
                                }
                            }
                        };
                    }

                    if flush {
                        // Flush pending queue
                        while let TunnResult::WriteToNetwork(packet) =
                            p.tunnel.decapsulate(None, &[], &mut t.dst_buf[..])
                        {
                            udp_diagnostics::connected_send_step(
                                &d.udp_diag,
                                &mut p,
                                &udp,
                                gen,
                                endpoint,
                                Site::ConnectedFlush,
                                packet,
                            );
                        }
                    }
                    drop(p);
                    #[cfg(test)]
                    d.conn_recv_point(ConnRecvPoint::Handled, endpoint);

                    iter -= 1;
                    if iter == 0 {
                        break;
                    }
                }
                Action::Continue
            }),
        )?;
        Ok(())
    }

    /// Run the test hook, if one is installed, outside its own lock.
    #[cfg(test)]
    fn conn_recv_point(&self, point: ConnRecvPoint, endpoint: SocketAddr) {
        let hook = self.conn_recv_hook.lock().clone();
        if let Some(hook) = hook {
            hook(point, endpoint);
        }
    }

    fn register_iface_handler(&self, iface: Arc<TunSocket>) -> Result<(), Error> {
        self.queue.new_event(
            iface.as_raw_fd(),
            Box::new(move |d, t| {
                // The iface_handler handles packets received from the WireGuard virtual network
                // interface. The flow is as follows:
                // * Read a packet
                // * Determine peer based on packet destination ip
                // * Encapsulate the packet for the given peer
                // * Send encapsulated packet to the peer's endpoint
                let udp4 = d.udp4.as_ref().expect("Not connected");
                // `None` on a host without IPv6; see `bind_listen_pair`.
                let udp6 = d.udp6.as_ref();

                let peers = &d.peers_by_ip;
                for _ in 0..MAX_ITR {
                    // The whole buffer, never the cached `d.mtu`: a TUN read
                    // shorter than the packet returns its start and silently
                    // drops the rest, and the cached value can lag the
                    // interface -- for up to a second after an MTU increase,
                    // or for good on a provided descriptor whose MTU cannot be
                    // read. Packets are held to the interface MTU where they
                    // enter the TUN, so there is nothing to check here; one
                    // queued before an MTU decrease is still read whole. Only
                    // the bytes read are used below.
                    let src = match iface.read(&mut t.src_buf[..]) {
                        Ok(src) => src,
                        Err(e) => match on_tun_read_error(&e) {
                            TunReadFailure::EndOfBatch => break,
                            TunReadFailure::Exit => return Action::Exit,
                        },
                    };

                    let dst_addr = match Tunn::dst_address(src) {
                        Some(addr) => addr,
                        None => continue,
                    };

                    let peer_ref = match peers.find(dst_addr) {
                        Some(peer) => peer,
                        None => continue,
                    };
                    let mut peer = peer_ref.lock();

                    // An enabled peer owns the packet the TUN read consumed:
                    // its owner sends, fragments, answers or retains it.
                    #[cfg(target_os = "linux")]
                    if peer.pmtu.is_some() {
                        let tun = d.pmtu.tun.lock().clone();
                        let process = &d.pmtu.process;
                        let clock = || process.now();
                        let sink: &TunSocket = &t.iface;
                        let env = d.pmtu.env(&d.udp_diag, d.fwmark, sink, &tun, &clock);
                        let f = pmtu::tun_write(&mut peer, &env, src, process.now());
                        d.pmtu_followup(peer_ref, &mut peer, f);
                        continue;
                    }

                    match peer.tunnel.encapsulate(src, &mut t.dst_buf[..]) {
                        TunnResult::Done => {}
                        TunnResult::Err(e) => {
                            tracing::error!(message = "Encapsulate error", error = ?e)
                        }
                        TunnResult::WriteToNetwork(packet) => {
                            // Prefers the connected socket, else the listener
                            // of the endpoint's family.
                            if !udp_diagnostics::tun_send_step(
                                &d.udp_diag,
                                &mut peer,
                                udp4,
                                d.listener_id(Family::V4),
                                udp6,
                                d.listener_id(Family::V6),
                                packet,
                            ) {
                                tracing::error!("No endpoint");
                            }
                        }
                        // Per-packet path: drop the packet rather than aborting
                        // the whole daemon on an unexpected variant.
                        other => tracing::error!(
                            message = "Unexpected result from encapsulate",
                            result = ?other
                        ),
                    };
                }
                Action::Continue
            }),
        )?;
        Ok(())
    }
}

/// What a failed TUN read means for the iface handler's batch.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum TunReadFailure {
    /// Nothing more to read now: the batch ends.
    EndOfBatch,
    /// The interface is unusable: the event loop stops.
    Exit,
}

/// Report a failed TUN read and say what the handler does next. The two fatal
/// cases go through `tracing` like every other Device diagnostic, with the
/// content the `eprintln!`s they replace printed.
fn on_tun_read_error(e: &Error) -> TunReadFailure {
    match e {
        Error::IfaceRead(e)
            if matches!(
                e.kind(),
                io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
            ) =>
        {
            TunReadFailure::EndOfBatch
        }
        Error::IfaceRead(e) => {
            tracing::error!(message = "Fatal read error on tun interface", error = ?e);
            TunReadFailure::Exit
        }
        e => {
            tracing::error!(message = "Unexpected error on tun interface", error = ?e);
            TunReadFailure::Exit
        }
    }
}

/// A datagram on a peer's connected socket that the tunnel refused. Remote
/// and per datagram, so DEBUG -- the listener path drops these silently.
fn log_decapsulate_error(peer: u32, e: &WireGuardError) {
    tracing::debug!(message = "Decapsulate error", peer, error = ?e);
}

/// A basic linear-feedback shift register implemented as xorshift, used to
/// distribute peer indexes across the 24-bit address space reserved for peer
/// identification.
/// The purpose is to obscure the total number of peers using the system and to
/// ensure it requires a non-trivial amount of processing power and/or samples
/// to guess other peers' indices. Anything more ambitious than this is wasted
/// with only 24 bits of space.
struct IndexLfsr {
    initial: u32,
    lfsr: u32,
    mask: u32,
}

impl IndexLfsr {
    /// Generate a random 24-bit nonzero integer
    fn random_index() -> u32 {
        const LFSR_MAX: u32 = 0xffffff; // 24-bit seed
        loop {
            let i = OsRng.next_u32() & LFSR_MAX;
            if i > 0 {
                // LFSR seed must be non-zero
                return i;
            }
        }
    }

    /// Generate the next value in the pseudorandom sequence
    fn next(&mut self) -> u32 {
        // 24-bit polynomial for randomness. This is arbitrarily chosen to
        // inject bitflips into the value.
        const LFSR_POLY: u32 = 0xd80000; // 24-bit polynomial
        let value = self.lfsr - 1; // lfsr will never have value of 0
        self.lfsr = (self.lfsr >> 1) ^ ((0u32.wrapping_sub(self.lfsr & 1u32)) & LFSR_POLY);
        assert!(self.lfsr != self.initial, "Too many peers created");
        value ^ self.mask
    }
}

impl Default for IndexLfsr {
    fn default() -> Self {
        let seed = Self::random_index();
        IndexLfsr {
            initial: seed,
            lfsr: seed,
            mask: Self::random_index(),
        }
    }
}

#[cfg(test)]
mod converted_stderr_tests {
    //! The TUN-read and connected-decapsulate diagnostics that used to be
    //! `eprintln!`s, checked through the same setup-only direct capture as
    //! `udp_diagnostics`, on this module's own target.

    use super::udp_diagnostics::capture::{capture_exactly, value as v, Spec};
    use super::udp_diagnostics::diag_lock;
    use super::*;
    use tracing::Level;

    /// The target of every line `device/mod.rs` emits.
    const TARGET: &str = "boringtun::device";

    /// The calibration callsite for that target: never a production line.
    fn emit_capture_readiness(nonce: u64) {
        tracing::debug!(
            target: "boringtun::device",
            message = udp_diagnostics::capture::READINESS_MESSAGE,
            readiness_nonce = nonce
        );
    }

    fn iface_read(errno: i32) -> Error {
        Error::IfaceRead(io::Error::from_raw_os_error(errno))
    }

    /// Test 26: the end of a batch stays silent and keeps reading; anything
    /// else still stops the event loop.
    #[test]
    fn tun_read_errors_log_through_tracing_and_keep_exit() {
        let _g = diag_lock();
        assert_eq!(
            on_tun_read_error(&iface_read(libc::EAGAIN)),
            TunReadFailure::EndOfBatch
        );
        assert_eq!(
            on_tun_read_error(&iface_read(libc::EINTR)),
            TunReadFailure::EndOfBatch
        );
        assert_eq!(
            on_tun_read_error(&iface_read(libc::EIO)),
            TunReadFailure::Exit
        );
        assert_eq!(
            on_tun_read_error(&iface_read(libc::EBADF)),
            TunReadFailure::Exit
        );
        assert_eq!(
            on_tun_read_error(&Error::InvalidTunnelName),
            TunReadFailure::Exit
        );
    }

    #[test]
    fn direct_d_converted_fatal_tun_errors() {
        let _g = diag_lock();
        let eio = io::Error::from_raw_os_error(libc::EIO);
        let spec = [Spec {
            level: Level::ERROR,
            message: "Fatal read error on tun interface",
            fields: &["message", "error"],
            values: vec![v("error", &format!("{:?}", eio))],
        }];
        let r = capture_exactly(TARGET, emit_capture_readiness, &spec, || {
            on_tun_read_error(&iface_read(libc::EIO))
        })
        .expect("[D] fatal read fields");
        assert_eq!(r, TunReadFailure::Exit, "[D] Exit preserved");
        let other = Error::InvalidTunnelName;
        let spec = [Spec {
            level: Level::ERROR,
            message: "Unexpected error on tun interface",
            fields: &["message", "error"],
            values: vec![v("error", &format!("{:?}", other))],
        }];
        let r = capture_exactly(TARGET, emit_capture_readiness, &spec, || {
            on_tun_read_error(&other)
        })
        .expect("[D] unexpected-error fields");
        assert_eq!(r, TunReadFailure::Exit, "[D] Exit preserved");
        let r = capture_exactly(TARGET, emit_capture_readiness, &[], || {
            on_tun_read_error(&iface_read(libc::EAGAIN))
        })
        .expect("[D] the end of a batch is silent");
        assert_eq!(r, TunReadFailure::EndOfBatch);
    }

    #[test]
    fn direct_e_converted_decapsulate_error() {
        let _g = diag_lock();
        let spec = [Spec {
            level: Level::DEBUG,
            message: "Decapsulate error",
            fields: &["message", "peer", "error"],
            values: vec![v("peer", "9"), v("error", "InvalidMac")],
        }];
        capture_exactly(TARGET, emit_capture_readiness, &spec, || {
            log_decapsulate_error(9, &WireGuardError::InvalidMac)
        })
        .expect("[E] decapsulate fields");
    }
}

#[cfg(test)]
mod upgrade_scope_tests {
    //! Pins the split in `is_upgrade_exhaustion`: which `connect_endpoint`
    //! failures latch the whole listener, and which stay with one peer.

    use super::*;

    fn io_err(errno: i32) -> Error {
        Error::IoError(io::Error::from_raw_os_error(errno))
    }

    /// A destination-specific failure must not latch the listener.
    ///
    /// Latching costs every OTHER peer on the listener its connected socket
    /// until the daemon restarts, and none of these errnos is evidence about
    /// any of them.
    #[test]
    fn a_destination_specific_failure_must_not_latch_the_listener() {
        let cases: &[(i32, &str)] = &[
            (libc::EHOSTUNREACH, "`ip route add unreachable <peer>/32`"),
            (
                libc::ENETUNREACH,
                "no default route: a WAN flap, a DHCP renew",
            ),
            (libc::EACCES, "a `prohibit` route"),
            (
                libc::EINVAL,
                "a `blackhole` route, or a scopeless IPv6 link-local",
            ),
            (libc::EPERM, "SO_MARK without permission"),
            (libc::EADDRNOTAVAIL, "no usable local address"),
        ];
        for &(errno, why) in cases {
            assert!(
                !is_upgrade_exhaustion(&io_err(errno)),
                "errno {} ({}) is not listener-wide exhaustion; latching on it \
                 takes every other peer's connected socket away",
                errno,
                why
            );
        }
    }

    /// Without this, the test above is satisfiable by `|_| false`, which
    /// reintroduces the per-datagram storm the listener latch was added for.
    #[test]
    fn descriptor_and_memory_exhaustion_still_latches_the_listener() {
        for &(errno, what) in &[
            (libc::EMFILE, "per-process descriptor limit"),
            (libc::ENFILE, "system-wide descriptor limit"),
            (libc::ENOMEM, "kernel memory"),
            (libc::ENOBUFS, "socket buffers"),
        ] {
            assert!(
                is_upgrade_exhaustion(&io_err(errno)),
                "errno {} ({}) is process-wide exhaustion and must latch the \
                 listener, or every peer pays one doomed attempt each",
                errno,
                what
            );
        }
    }

    /// An error carrying no errno cannot prove exhaustion; fail closed to the
    /// per-peer path, which is still bounded at one attempt per address.
    #[test]
    fn an_error_without_an_errno_is_not_exhaustion() {
        assert!(!is_upgrade_exhaustion(&Error::Connect(
            "Connected".to_owned()
        )));
        assert!(!is_upgrade_exhaustion(&Error::PeerSetup(String::new())));
    }
}

#[cfg(test)]
mod ingress_tests {
    //! Device-level ingress demux, exercised without a TUN device or root.
    //!
    //! `integration_tests` covers the daemon end-to-end but needs `CAP_NET_ADMIN`
    //! to create interfaces, so it cannot run in CI or under an unprivileged
    //! shell. The demux is the part of the server that AmneziaWG actually
    //! changes, and it is reachable with nothing but a keypair and a byte
    //! buffer: reproduce the exact sequence `register_udp_handler` performs on
    //! an anonymous datagram.

    use super::*;

    /// Moving a prefix from one peer to another must transfer ownership
    /// completely. The old owner keeping its own copy is what let it carry on
    /// source-spoofing an address the trie had already reassigned.
    #[test]
    fn moving_a_prefix_transfers_ownership_completely() {
        let a = Arc::new("peer-a");
        let b = Arc::new("peer-b");
        let addr: IpAddr = "10.66.66.2".parse().unwrap();

        let mut index: AllowedIps<Arc<&str>> = AllowedIps::new();
        index.insert(addr, 32, Arc::clone(&a));
        assert!(index_owns(&index, &a, addr), "a owns it to begin with");

        // The move: b claims the same prefix.
        index.insert(addr, 32, Arc::clone(&b));

        assert!(index_owns(&index, &b, addr), "b owns it now");
        assert!(
            !index_owns(&index, &a, addr),
            "a must not still own a prefix it lost -- this is the spoofing gap"
        );
        assert!(index_prefixes(&index, &a).is_empty(), "a has no prefixes");
        assert_eq!(index_prefixes(&index, &b), vec![(addr, 32)]);
    }

    /// Overlapping prefixes stay independent: a /32 inside another peer's /24
    /// does not displace it, matching the kernel's separate-node behaviour.
    #[test]
    fn overlapping_prefixes_belong_to_their_own_owners() {
        let wide = Arc::new("peer-wide");
        let narrow = Arc::new("peer-narrow");
        let inside: IpAddr = "10.66.66.7".parse().unwrap();
        let elsewhere: IpAddr = "10.66.66.9".parse().unwrap();

        let mut index: AllowedIps<Arc<&str>> = AllowedIps::new();
        index.insert("10.66.66.0".parse().unwrap(), 24, Arc::clone(&wide));
        index.insert(inside, 32, Arc::clone(&narrow));

        // Longest prefix wins for the specific address...
        assert!(index_owns(&index, &narrow, inside));
        assert!(!index_owns(&index, &wide, inside));
        // ...while the rest of the /24 still belongs to its owner.
        assert!(index_owns(&index, &wide, elsewhere));
        assert!(!index_owns(&index, &narrow, elsewhere));
        // And neither displaced the other from the index.
        assert_eq!(index_prefixes(&index, &narrow), vec![(inside, 32)]);
        assert_eq!(index_prefixes(&index, &wide).len(), 1);
    }
    use crate::noise::handshake::parse_handshake_anon;
    use crate::noise::packet_sizes::{COOKIE_REPLY_SZ, HANDSHAKE_INIT_SZ};
    use crate::x25519;
    use rand_core::OsRng;

    /// Run the device's anonymous-ingress sequence over `datagram`, returning
    /// the initiator's static public key when it demuxes to a handshake.
    ///
    /// Mirrors `register_udp_handler`: classify with the device-scoped ranges,
    /// gate each candidate on mac1, then identify the peer from the parse.
    ///
    /// The source address is supplied for the same reason the real path
    /// supplies it (`Some(addr.as_socket().unwrap().ip())`): once the limiter
    /// is under load, the limiter rejects a `None` address outright with
    /// `UnderLoad`, because mac2 cannot be validated without one. Passing
    /// `None` here would pass today only because two packets never trip the
    /// 100/s limit -- the helper would quietly stop mirroring production the
    /// moment the limit dropped or this was reused for cookie-path tests.
    fn demux_handshake(
        server_secret: &x25519::StaticSecret,
        obf: ObfuscationRanges,
        amnezia: &AmneziaConfig,
        datagram: &[u8],
    ) -> Option<[u8; 32]> {
        let server_public = x25519::PublicKey::from(server_secret);
        let limiter = RateLimiter::new(&server_public, HANDSHAKE_RATE_LIMIT);

        // RFC 5737 TEST-NET-3, so the value is obviously a fixture.
        let src_addr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));

        // The production sequence, not a shortcut: `classify` decides whether
        // the datagram is AmneziaWG -- through the header-protection mask when
        // a key is set -- and `inbound::receive` tries its candidates with the
        // same mac1/load gate and the same anonymous peer lookup the handler
        // runs. An earlier version of this helper called `strip_inbound`
        // directly, which mirrors the production path as it was *before*
        // header protection: with a key configured the helper and the daemon
        // then disagreed about which datagrams exist, and the enforcement
        // branch had no automated coverage at all -- deleting it left the
        // whole suite green.
        let candidates = match probe_reply::classify(
            datagram,
            amnezia,
            obf,
            SocketAddr::new(src_addr, 40000),
            None,
            &mut ChaCha8Rng::seed_from_u64(1),
        ) {
            probe_reply::Ingress::Wireguard(candidates) => candidates,
            probe_reply::Ingress::Reply(_) | probe_reply::Ingress::Drop => return None,
        };
        match inbound::receive(
            amnezia,
            obf,
            &limiter,
            Some(src_addr.into()),
            &candidates,
            datagram,
            |packet| match packet {
                Packet::HandshakeInit(p) => parse_handshake_anon(server_secret, &server_public, &p)
                    .map(|hh| hh.peer_static_public),
                _ => Err(WireGuardError::WrongPacketType),
            },
        ) {
            inbound::Inbound::Accepted(peer_static_public) => Some(peer_static_public),
            _ => None,
        }
    }

    /// The anonymous ingress reads an ambiguous datagram the way
    /// `Tunn::decapsulate` does: false readings fall through to the one that
    /// authenticates, with or without header protection.
    ///
    /// The two paths differ in how they find the peer -- the ingress has no
    /// `Tunn` until `authenticate_anonymous` looks one up -- so each gets a
    /// transport packet whose junk prefix also reads as an initiation, a
    /// response and a cookie reply, the cookie naming the server's real cookie
    /// index so that it is refused by its AEAD and not by the lookup. Two
    /// packets rather than one because a packet accepted by either path spends
    /// its counter.
    #[test]
    fn the_anonymous_ingress_falls_through_false_readings_like_decapsulate() {
        use crate::noise::inbound::fixtures::*;

        const SERVER_IDX: u32 = 0x00C4_2A17;
        let src_addr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
        let obf = ObfuscationRanges::default();

        for key in [None, Some([0x5a; 32])] {
            let amnezia = colliding(key);
            let server_secret = x25519::StaticSecret::random_from_rng(OsRng);
            let server_public = x25519::PublicKey::from(&server_secret);
            let client_secret = x25519::StaticSecret::random_from_rng(OsRng);
            let client_public = x25519::PublicKey::from(&client_secret);
            let limiter = RateLimiter::new(&server_public, HANDSHAKE_RATE_LIMIT);

            let mut client = Tunn::new_with_obfuscation(
                client_secret,
                server_public,
                None,
                None,
                1,
                None,
                obf,
                amnezia.clone(),
            )
            .unwrap();
            let mut server = Tunn::new_with_obfuscation(
                server_secret.clone(),
                client_public,
                None,
                None,
                SERVER_IDX,
                None,
                obf,
                amnezia.clone(),
            )
            .unwrap();

            let network = |r: TunnResult| match r {
                TunnResult::WriteToNetwork(d) => d.to_vec(),
                other => panic!("expected a datagram, got {:?}", other),
            };
            let mut buf = vec![0u8; MAX_UDP_SIZE];
            let init = network(client.format_handshake_initiation(&mut buf, false));
            let response = network(server.decapsulate(Some(src_addr), &init, &mut buf));
            let keepalive = network(client.decapsulate(Some(src_addr), &response, &mut buf));
            assert!(matches!(
                server.decapsulate(Some(src_addr), &keepalive, &mut buf),
                TunnResult::Done
            ));
            // The server's cookie state names the index it answered with: the
            // response's sender index, read from behind its S2 prefix.
            let mut unmasked = response.clone();
            let at = amnezia
                .unmask_and_classify_inbound(obf, &mut unmasked)
                .expect("our own response");
            let server_cookie_idx = u32::from_le_bytes([
                unmasked[at + 4],
                unmasked[at + 5],
                unmasked[at + 6],
                unmasked[at + 7],
            ]);

            let peer = Arc::new(Mutex::new(Peer::new(server, SERVER_IDX, None, None)));
            let peers = HashMap::from([(client_public, Arc::clone(&peer))]);
            let peers_by_idx = HashMap::from([(SERVER_IDX, Arc::clone(&peer))]);

            let ambiguous = |client: &mut Tunn| {
                let mut wire = network(client.encapsulate(&bare_ipv4(), &mut [0u8; WIRE]));
                assert_eq!(wire.len(), WIRE);
                plant(&mut wire, &amnezia, INIT_AT, 1, 0x0bad_0001);
                plant(&mut wire, &amnezia, RESPONSE_AT, 2, 0x0bad_0002);
                plant(&mut wire, &amnezia, COOKIE_AT, 3, server_cookie_idx);
                wire
            };

            // The anonymous ingress, step for step.
            let wire = ambiguous(&mut client);
            let candidates = match probe_reply::classify(
                &wire,
                &amnezia,
                obf,
                SocketAddr::new(src_addr, 40000),
                None,
                &mut ChaCha8Rng::seed_from_u64(1),
            ) {
                probe_reply::Ingress::Wireguard(candidates) => candidates,
                _ => panic!("an ambiguous datagram is still AmneziaWG traffic"),
            };
            assert_eq!(
                candidates.offsets(),
                vec![INIT_AT, RESPONSE_AT, COOKIE_AT, DATA_AT]
            );
            let mut dst = vec![0u8; MAX_UDP_SIZE];
            let (found, guard, packet) = match inbound::receive(
                &amnezia,
                obf,
                &limiter,
                Some(src_addr.into()),
                &candidates,
                &wire,
                |packet| {
                    authenticate_anonymous(
                        &peers,
                        &peers_by_idx,
                        &server_secret,
                        &server_public,
                        packet,
                        &mut dst[..],
                        None,
                    )
                },
            ) {
                inbound::Inbound::Accepted(accepted) => accepted,
                _ => panic!(
                    "key {:?}: the ingress refused the transport reading",
                    key.is_some()
                ),
            };
            assert!(Arc::ptr_eq(found, &peer));
            let mut guard = guard;
            match guard.tunnel.commit(packet, &mut dst[..]) {
                TunnResult::WriteToTunnelV4(p, _) => assert_eq!(p, &bare_ipv4()[..]),
                other => panic!("the ingress did not deliver: {:?}", other),
            }
            drop(guard);

            // `decapsulate` -- the connected-socket path -- on the same peer.
            let wire = ambiguous(&mut client);
            let mut guard = peer.lock();
            match guard
                .tunnel
                .decapsulate(Some(src_addr), &wire, &mut dst[..])
            {
                TunnResult::WriteToTunnelV4(p, _) => assert_eq!(p, &bare_ipv4()[..]),
                other => panic!("decapsulate did not deliver: {:?}", other),
            }
        }
    }

    /// What one anonymous-ingress datagram came to, owned so a test can keep
    /// it past the buffer it was written into.
    #[derive(Debug)]
    enum Delivered {
        /// No reading authenticated; the handler drops it.
        Refused,
        Network(Vec<u8>),
        Tunnel,
        Done,
        Error,
    }

    /// A server peer and the client that dials it, handshaken, under a
    /// RandomTrailers configuration with unequal S sizes.
    struct Roaming {
        client: Tunn,
        /// The peer's window as the last commit left it, read before
        /// `set_endpoint` ran: what any reply that commit produced was drawn
        /// against.
        window_at_commit: std::cell::Cell<u32>,
        peer: Arc<Mutex<Peer>>,
        peers: HashMap<x25519::PublicKey, Arc<Mutex<Peer>>>,
        peers_by_idx: HashMap<u32, Arc<Mutex<Peer>>>,
        server_secret: x25519::StaticSecret,
        server_public: x25519::PublicKey,
        limiter: RateLimiter,
        amnezia: AmneziaConfig,
    }

    const ROAM_S: [u16; 4] = [40, 24, 32, 160];
    const OLD_WINDOW: u32 = 1400;

    impl Roaming {
        fn new() -> Self {
            const SERVER_IDX: u32 = 0x0012_3456;
            let obf = ObfuscationRanges::default();
            let amnezia = AmneziaConfig::new(ROAM_S[0], ROAM_S[1], ROAM_S[2], ROAM_S[3])
                .with_random_trailers(true);
            let server_secret = x25519::StaticSecret::random_from_rng(OsRng);
            let server_public = x25519::PublicKey::from(&server_secret);
            let client_secret = x25519::StaticSecret::random_from_rng(OsRng);
            let client_public = x25519::PublicKey::from(&client_secret);
            let mut client = Tunn::new_with_obfuscation(
                client_secret,
                server_public,
                None,
                None,
                1,
                None,
                obf,
                amnezia.clone(),
            )
            .unwrap();
            let mut server = Tunn::new_with_obfuscation(
                server_secret.clone(),
                client_public,
                None,
                None,
                SERVER_IDX,
                None,
                obf,
                amnezia.clone(),
            )
            .unwrap();
            let network = |r: TunnResult| match r {
                TunnResult::WriteToNetwork(d) => d.to_vec(),
                other => panic!("expected a datagram, got {:?}", other),
            };
            let mut buf = vec![0u8; MAX_UDP_SIZE];
            let src = Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)));
            let init = network(client.format_handshake_initiation(&mut buf, false));
            let response = network(server.decapsulate(src, &init, &mut buf));
            let keepalive = network(client.decapsulate(src, &response, &mut buf));
            assert!(matches!(
                server.decapsulate(src, &keepalive, &mut buf),
                TunnResult::Done
            ));
            let peer = Arc::new(Mutex::new(Peer::new(server, SERVER_IDX, None, None)));
            Roaming {
                client,
                window_at_commit: std::cell::Cell::new(0),
                peers: HashMap::from([(client_public, Arc::clone(&peer))]),
                peers_by_idx: HashMap::from([(SERVER_IDX, Arc::clone(&peer))]),
                peer,
                server_secret,
                server_public,
                limiter: RateLimiter::new(&server_public, HANDSHAKE_RATE_LIMIT),
                amnezia,
            }
        }

        /// The peer settled on `endpoint`, with a window grown there.
        fn settled_at(self, endpoint: SocketAddr) -> Self {
            {
                let p = self.peer.lock();
                p.set_endpoint(endpoint);
                p.tunnel.set_udp_window(OLD_WINDOW);
            }
            self
        }

        /// One datagram through the anonymous ingress, step for step as
        /// `register_udp_handler` takes it: classify, try the readings,
        /// commit the accepted one through `commit_anonymous`, and record the
        /// source as the endpoint only if that commit did not fail.
        fn ingress(&self, wire: &[u8], from: SocketAddr) -> Delivered {
            self.ingress_into(wire, from, MAX_UDP_SIZE)
        }

        /// [`Self::ingress`] with a `dst_len`-byte output buffer, as the
        /// handler's `t.dst_buf` would be if it were that small.
        fn ingress_into(&self, wire: &[u8], from: SocketAddr, dst_len: usize) -> Delivered {
            let candidates = match probe_reply::classify(
                wire,
                &self.amnezia,
                ObfuscationRanges::default(),
                from,
                None,
                &mut ChaCha8Rng::seed_from_u64(1),
            ) {
                probe_reply::Ingress::Wireguard(candidates) => candidates,
                _ => return Delivered::Refused,
            };
            let mut dst = vec![0u8; dst_len];
            let (_, mut guard, packet) = match inbound::receive(
                &self.amnezia,
                ObfuscationRanges::default(),
                &self.limiter,
                Some(from.into()),
                &candidates,
                wire,
                |packet| {
                    authenticate_anonymous(
                        &self.peers,
                        &self.peers_by_idx,
                        &self.server_secret,
                        &self.server_public,
                        packet,
                        &mut dst[..],
                        None,
                    )
                },
            ) {
                inbound::Inbound::Accepted(accepted) => accepted,
                _ => return Delivered::Refused,
            };
            // The same buffer the trial wrote the plaintext into, as the
            // handler uses `t.dst_buf` for both.
            let delivered =
                match commit_anonymous(&mut guard, packet, from, &[], None, &mut dst[..]) {
                    TunnResult::WriteToNetwork(d) => Delivered::Network(d.to_vec()),
                    TunnResult::WriteToTunnelV4(..) => Delivered::Tunnel,
                    TunnResult::WriteToTunnelV6(..) => Delivered::Tunnel,
                    TunnResult::Done => Delivered::Done,
                    TunnResult::Err(_) => return Delivered::Error,
                };
            self.window_at_commit.set(guard.tunnel.udp_window());
            delivered
        }

        fn window(&self) -> u32 {
            self.peer.lock().tunnel.udp_window()
        }

        fn endpoint(&self) -> Option<SocketAddr> {
            self.peer.lock().endpoint().addr
        }

        /// A transport datagram from the client carrying a `len`-byte packet.
        fn transport(&mut self, len: usize) -> Vec<u8> {
            self.transport_claiming(len, len as u16)
        }

        /// A transport datagram carrying `len` bytes whose IPv4 total-length
        /// field says `ip_len` -- below the header size, a plaintext that
        /// authenticates and then fails the inner-packet check.
        fn transport_claiming(&mut self, len: usize, ip_len: u16) -> Vec<u8> {
            let mut packet = vec![0u8; len];
            packet[0] = 0x45;
            packet[2..4].copy_from_slice(&ip_len.to_be_bytes());
            packet[12..16].copy_from_slice(&[10, 0, 0, 2]);
            packet[16..20].copy_from_slice(&[10, 0, 0, 1]);
            let mut buf = vec![0u8; MAX_UDP_SIZE];
            match self.client.encapsulate(&packet, &mut buf) {
                TunnResult::WriteToNetwork(d) => d.to_vec(),
                other => panic!("expected transport, got {:?}", other),
            }
        }
    }

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    /// A valid cookie reply arriving from a new address is stored, and moves
    /// nothing: not the endpoint (so not the connected socket either), not
    /// the UDP window, not the pending imitation evidence. Its key is derived
    /// from the client's *public* key and it is bound only to our last
    /// handshake message's mac1, which travelled in clear -- this test makes
    /// one exactly that way, as an on-path third party could. A replay of it
    /// is then refused: that mac1 is spent.
    #[test]
    fn a_cookie_reply_from_a_new_address_does_not_move_the_endpoint() {
        let settled = addr("198.51.100.1:40000");
        let attacker = addr("203.0.113.66:4444");
        let r = Roaming::new().settled_at(settled);
        let client_public = *r.peers.keys().next().unwrap();

        // The server peer sends a handshake message of its own; its mac1 and
        // sender index are what a cookie reply must answer.
        let mut buf = vec![0u8; MAX_UDP_SIZE];
        let init = match r
            .peer
            .lock()
            .tunnel
            .format_handshake_initiation(&mut buf, true)
        {
            TunnResult::WriteToNetwork(d) => d.to_vec(),
            other => panic!("expected an initiation, got {:?}", other),
        };
        let at = ROAM_S[0] as usize;
        let sender_idx =
            u32::from_le_bytes([init[at + 4], init[at + 5], init[at + 6], init[at + 7]]);
        let mac1 = &init[at + 116..at + 132];
        assert_eq!(r.endpoint(), Some(settled));

        let mut reply = vec![0u8; COOKIE_REPLY_SZ];
        RateLimiter::new(&client_public, 0)
            .format_cookie_reply(
                ObfuscationRanges::default(),
                &mut OsRng,
                sender_idx,
                [7u8; 16],
                mac1,
                &mut reply,
            )
            .unwrap();
        let mut wire = vec![0u8; ROAM_S[2] as usize];
        OsRng.fill_bytes(&mut wire);
        wire.extend_from_slice(&reply);

        // Pending Auto evidence from the settled address, which a roam would
        // discard. Auto changes only outbound framing, so the reply above
        // still reads as before.
        {
            use crate::noise::amnezia::AmneziaImitationProtocol as P;
            let mut p = r.peer.lock();
            let auto = r.amnezia.clone().with_protocol_imitation(P::Auto, None);
            p.tunnel
                .try_set_obfuscation(ObfuscationRanges::default(), auto)
                .unwrap();
            let prelude = AmneziaConfig::default()
                .with_protocol_imitation(P::Stun, None)
                .pre_handshake_imitation_datagrams(&mut OsRng)
                .pop_front()
                .unwrap()
                .1;
            let _ = p.tunnel.decapsulate(Some(settled.ip()), &prelude, &mut buf);
            assert!(
                p.tunnel.has_imitation_hint(),
                "precondition: evidence pending"
            );
        }

        assert!(matches!(r.ingress(&wire, attacker), Delivered::Done));
        assert_eq!(r.endpoint(), Some(settled), "the endpoint moved");
        assert_eq!(r.window(), OLD_WINDOW, "the window was reset");
        assert!(
            r.peer.lock().tunnel.has_imitation_hint(),
            "the evidence was discarded"
        );

        // The same reply again, from anywhere, is refused.
        assert!(matches!(r.ingress(&wire, settled), Delivered::Refused));
        assert!(matches!(r.ingress(&wire, attacker), Delivered::Refused));
        assert_eq!(r.endpoint(), Some(settled));
    }

    /// Only a refused address family means "no IPv6 here"; anything else
    /// about the IPv6 socket still fails the bind as a whole.
    #[test]
    fn only_a_missing_address_family_means_ipv6_is_unavailable() {
        let errno = io::Error::from_raw_os_error;
        assert!(ipv6_is_unavailable(&errno(libc::EAFNOSUPPORT)));
        assert!(ipv6_is_unavailable(&errno(libc::EPROTONOSUPPORT)));
        for other in [libc::EADDRINUSE, libc::EACCES, libc::EMFILE, libc::ENOBUFS] {
            assert!(!ipv6_is_unavailable(&errno(other)), "errno {}", other);
        }
        assert!(!ipv6_is_unavailable(&io::Error::other("no errno")));
    }

    /// An empty datagram on a connected socket is not a drain request. With a
    /// Jc burst pending, the tunnel's own drain call moves the burst on; the
    /// same zero bytes from the network move nothing.
    #[test]
    fn an_empty_datagram_on_a_connected_socket_drains_nothing() {
        let amnezia = AmneziaConfig::new(5, 0, 0, 0).with_pre_handshake_junk(3, 10, 20, 0);
        let secret = x25519::StaticSecret::random_from_rng(OsRng);
        let peer = x25519::PublicKey::from(&x25519::StaticSecret::random_from_rng(OsRng));
        let mut tunnel = Tunn::new_with_obfuscation(
            secret,
            peer,
            None,
            None,
            1,
            None,
            ObfuscationRanges::default(),
            amnezia,
        )
        .unwrap();
        let mut dst = vec![0u8; MAX_UDP_SIZE];
        assert!(matches!(
            tunnel.encapsulate(&[0x45; 40], &mut dst),
            TunnResult::WriteToNetwork(_)
        ));
        assert!(tunnel.has_pending_burst());
        let from: SocketAddr = "198.51.100.1:51820".parse().unwrap();
        for _ in 0..5 {
            assert!(matches!(
                receive_on_connection(&mut tunnel, from, &[], &mut dst),
                TunnResult::Done
            ));
        }
        assert!(tunnel.has_pending_burst());
        // Control: the tunnel's own drain does emit the next junk datagram.
        assert!(matches!(
            tunnel.decapsulate(None, &[], &mut dst),
            TunnResult::WriteToNetwork(_)
        ));
    }

    /// An initiation from a new address is answered on the new path's fresh
    /// window, not the old path's. The window is 500 when the response is
    /// drawn -- read after the commit, which a handshake message does not grow
    /// -- and the response is below it. The endpoint is then recorded as
    /// before.
    ///
    /// Before the fix the reset ran in `set_endpoint`, after the commit, so
    /// the response was drawn against the old 1400-byte window.
    #[test]
    fn a_roaming_initiation_is_answered_on_the_fresh_window() {
        let mut r = Roaming::new().settled_at(addr("198.51.100.1:40000"));
        // The fixture's handshake and this initiation would otherwise carry the
        // same TAI64N timestamp under a frozen mock clock, and the responder
        // would rightly refuse the second as a replay.
        #[cfg(feature = "mock-instant")]
        mock_instant::thread_local::MockClock::advance(std::time::Duration::from_millis(5));
        let mut buf = vec![0u8; MAX_UDP_SIZE];
        let init = match r.client.format_handshake_initiation(&mut buf, true) {
            TunnResult::WriteToNetwork(d) => d.to_vec(),
            other => panic!("expected an initiation, got {:?}", other),
        };
        let response = match r.ingress(&init, addr("203.0.113.9:51000")) {
            Delivered::Network(d) => d,
            other => panic!("expected a response, got {:?}", other),
        };
        assert_eq!(
            r.window_at_commit.get(),
            crate::noise::amnezia::DEFAULT_UDP_WINDOW,
            "the window the response was drawn against"
        );
        assert_eq!(r.window(), crate::noise::amnezia::DEFAULT_UDP_WINDOW);
        let base = ROAM_S[1] as usize + 92;
        assert!(
            response.len() >= base
                && response.len() < crate::noise::amnezia::DEFAULT_UDP_WINDOW as usize,
            "a {}-byte response is not drawn below the fresh window",
            response.len()
        );
        assert_eq!(r.endpoint(), Some(addr("203.0.113.9:51000")));
    }

    /// An authenticated transport frame from a new address starts the window
    /// afresh and then counts toward it, and recording the endpoint afterwards
    /// keeps that: the window is exactly the frame's receive observation --
    /// neither the old path's 1400 nor a second reset's 500. A port-only change
    /// is a new path too.
    #[test]
    fn a_roaming_transport_frame_counts_toward_the_fresh_window() {
        for new_source in ["203.0.113.9:51000", "198.51.100.1:40001"] {
            let mut r = Roaming::new().settled_at(addr("198.51.100.1:40000"));
            let wire = r.transport(900);
            match r.ingress(&wire, addr(new_source)) {
                Delivered::Tunnel => {}
                other => panic!("expected delivery, got {:?}", other),
            }
            let observed = (wire.len() - 16) as u32;
            assert_eq!(
                r.window_at_commit.get(),
                observed,
                "{}: at commit",
                new_source
            );
            assert!(observed > crate::noise::amnezia::DEFAULT_UDP_WINDOW && observed < OLD_WINDOW);
            assert_eq!(
                r.window(),
                observed,
                "{}: the fresh window must hold this frame's observation",
                new_source
            );
            assert_eq!(r.endpoint(), Some(addr(new_source)));
        }
    }

    /// The window must keep describing the path the endpoint is actually on
    /// when a commit from a new address fails after authenticating.
    ///
    /// Astra's counterexample, step for step. Endpoint A with a 1400-byte
    /// window; a transport frame from B authenticates and then fails its
    /// commit (the inner IPv4 length is below the header size), so the
    /// endpoint stays A and the window has to be A's again. Traffic to A then
    /// carries on and the window grows on A. When a valid initiation later
    /// arrives from B, B is still a path the window has never measured, so the
    /// response has to be drawn against a fresh 500.
    ///
    /// Before this was fixed, the failed commit left the window recorded as
    /// B's. A's traffic grew it back to 1400, and B's initiation was then
    /// answered against that stale window -- the original roaming bug, back
    /// by a detour.
    #[test]
    fn a_failed_commit_from_a_new_address_leaves_the_window_on_the_old_path() {
        let a = addr("198.51.100.1:40000");
        let b = addr("203.0.113.9:51000");
        let mut r = Roaming::new().settled_at(a);

        let malformed = r.transport_claiming(200, 10);
        assert!(matches!(r.ingress(&malformed, b), Delivered::Error));
        assert_eq!(
            r.endpoint(),
            Some(a),
            "a failed commit does not move the endpoint"
        );
        assert_eq!(r.window(), OLD_WINDOW, "and the window is still A's");

        // Traffic to A, sized to grow A's window past where it was.
        {
            let mut p = r.peer.lock();
            let mut packet = vec![0u8; 1300];
            packet[0] = 0x45;
            packet[2..4].copy_from_slice(&1300u16.to_be_bytes());
            let mut buf = vec![0u8; MAX_UDP_SIZE];
            assert!(matches!(
                p.tunnel.encapsulate(&packet, &mut buf),
                TunnResult::WriteToNetwork(_)
            ));
        }
        let grown_on_a = r.window();
        assert!(grown_on_a > OLD_WINDOW, "A's window grew: {}", grown_on_a);

        #[cfg(feature = "mock-instant")]
        mock_instant::thread_local::MockClock::advance(std::time::Duration::from_millis(5));
        let mut buf = vec![0u8; MAX_UDP_SIZE];
        let init = match r.client.format_handshake_initiation(&mut buf, true) {
            TunnResult::WriteToNetwork(d) => d.to_vec(),
            other => panic!("expected an initiation, got {:?}", other),
        };
        let response = match r.ingress(&init, b) {
            Delivered::Network(d) => d,
            other => panic!("expected a response, got {:?}", other),
        };
        assert_eq!(
            r.window_at_commit.get(),
            crate::noise::amnezia::DEFAULT_UDP_WINDOW,
            "B is a fresh path: its response is drawn against 500, not A's {}",
            grown_on_a
        );
        assert!(
            response.len() < crate::noise::amnezia::DEFAULT_UDP_WINDOW as usize,
            "a {}-byte response on a fresh path",
            response.len()
        );
        assert_eq!(r.endpoint(), Some(b));
    }

    /// An initiation from a new address whose response cannot be written --
    /// here, a buffer too small for the response's S2 prefix -- no longer
    /// reaches the commit. The room for the response is checked before
    /// authentication (AWG-R1-003), so nothing is consumed: the endpoint does
    /// not move and the window is never replaced. Offered again with room,
    /// the same initiation is answered and the endpoint moves to B. (A commit
    /// that fails after authenticating, and puts the window back, is the
    /// transport case above.)
    #[test]
    fn an_initiation_from_a_new_address_without_room_for_its_response_is_refused() {
        let a = addr("198.51.100.1:40000");
        let b = addr("203.0.113.9:51000");
        let mut r = Roaming::new().settled_at(a);
        #[cfg(feature = "mock-instant")]
        mock_instant::thread_local::MockClock::advance(std::time::Duration::from_millis(5));
        let mut buf = vec![0u8; MAX_UDP_SIZE];
        let init = match r.client.format_handshake_initiation(&mut buf, true) {
            TunnResult::WriteToNetwork(d) => d.to_vec(),
            other => panic!("expected an initiation, got {:?}", other),
        };
        // Room for the 92-byte response, not for its 24-byte prefix as well.
        assert!(matches!(r.ingress_into(&init, b, 100), Delivered::Refused));
        assert_eq!(r.endpoint(), Some(a));
        assert_eq!(r.window(), OLD_WINDOW);
        assert!(
            matches!(r.ingress(&init, b), Delivered::Network(_)),
            "refused before it was accepted: the retry is answered"
        );
        assert_eq!(r.endpoint(), Some(b));
    }

    /// A server whose peer tunnel and device ingress share one starved limiter
    /// and one DisableCookies setting, and the client that dials it.
    struct Starved {
        client: Tunn,
        peer: Arc<Mutex<Peer>>,
        peers: HashMap<x25519::PublicKey, Arc<Mutex<Peer>>>,
        peers_by_idx: HashMap<u32, Arc<Mutex<Peer>>>,
        server_secret: x25519::StaticSecret,
        server_public: x25519::PublicKey,
        limiter: Arc<RateLimiter>,
        amnezia: AmneziaConfig,
    }

    impl Starved {
        fn new(amnezia: AmneziaConfig) -> Self {
            const SERVER_IDX: u32 = 0x00d1_5ab1;
            let obf = ObfuscationRanges::default();
            let server_secret = x25519::StaticSecret::random_from_rng(OsRng);
            let server_public = x25519::PublicKey::from(&server_secret);
            let client_secret = x25519::StaticSecret::random_from_rng(OsRng);
            let client_public = x25519::PublicKey::from(&client_secret);
            // What `set_key` does: one limiter for the interface, handed to
            // every peer tunnel as well as kept for the ingress.
            let limiter = Arc::new(RateLimiter::new(&server_public, 0));
            let client = Tunn::new_with_obfuscation(
                client_secret,
                server_public,
                None,
                None,
                1,
                None,
                obf,
                amnezia.clone(),
            )
            .unwrap();
            let server = Tunn::new_with_obfuscation(
                server_secret.clone(),
                client_public,
                None,
                None,
                SERVER_IDX,
                Some(Arc::clone(&limiter)),
                obf,
                amnezia.clone(),
            )
            .unwrap();
            let peer = Arc::new(Mutex::new(Peer::new(server, SERVER_IDX, None, None)));
            Starved {
                client,
                peers: HashMap::from([(client_public, Arc::clone(&peer))]),
                peers_by_idx: HashMap::from([(SERVER_IDX, Arc::clone(&peer))]),
                peer,
                server_secret,
                server_public,
                limiter,
                amnezia,
            }
        }

        /// A fresh initiation from the client (the clock moved on first, so
        /// that under `mock-instant` it is not a replay of the last).
        fn initiation(&mut self) -> Vec<u8> {
            #[cfg(feature = "mock-instant")]
            mock_instant::thread_local::MockClock::advance(std::time::Duration::from_millis(5));
            let mut buf = vec![0u8; MAX_UDP_SIZE];
            match self.client.format_handshake_initiation(&mut buf, true) {
                TunnResult::WriteToNetwork(d) => d.to_vec(),
                other => panic!("expected an initiation, got {:?}", other),
            }
        }

        /// What the client reads a datagram from the server as.
        fn kind(&self, wire: &[u8]) -> &'static str {
            use crate::noise::inbound::fixtures::first_message;
            match Tunn::parse_incoming_packet(
                ObfuscationRanges::default(),
                &first_message(&self.client, wire),
            ) {
                Ok(Packet::HandshakeResponse(_)) => "response",
                Ok(Packet::PacketCookieReply(_)) => "cookie",
                other => panic!("unexpected reply: {:?}", other),
            }
        }

        /// The device's anonymous ingress: what it would put on the wire, or
        /// `None` for nothing.
        fn ingress(&self, wire: &[u8], from: SocketAddr) -> Option<&'static str> {
            let obf = ObfuscationRanges::default();
            let candidates = match probe_reply::classify(
                wire,
                &self.amnezia,
                obf,
                from,
                None,
                &mut ChaCha8Rng::seed_from_u64(1),
            ) {
                probe_reply::Ingress::Wireguard(candidates) => candidates,
                _ => return None,
            };
            let mut dst = vec![0u8; MAX_UDP_SIZE];
            match inbound::receive(
                &self.amnezia,
                obf,
                &self.limiter,
                Some(from.into()),
                &candidates,
                wire,
                |packet| {
                    authenticate_anonymous(
                        &self.peers,
                        &self.peers_by_idx,
                        &self.server_secret,
                        &self.server_public,
                        packet,
                        &mut dst[..],
                        None,
                    )
                },
            ) {
                inbound::Inbound::Accepted((_, mut guard, packet)) => {
                    match commit_anonymous(&mut guard, packet, from, &[], None, &mut dst[..]) {
                        TunnResult::WriteToNetwork(d) => {
                            let d = d.to_vec();
                            Some(self.kind(&d))
                        }
                        other => panic!("an accepted initiation gave {:?}", other),
                    }
                }
                inbound::Inbound::Cookie(_) => Some("cookie"),
                _ => None,
            }
        }

        /// The peer tunnel's own receive path -- a connected socket, or an
        /// embedder driving `Tunn` directly.
        fn decapsulate(&self, wire: &[u8], src: Option<IpAddr>) -> Option<&'static str> {
            let mut dst = vec![0u8; MAX_UDP_SIZE];
            match self.peer.lock().tunnel.decapsulate(src, wire, &mut dst) {
                TunnResult::WriteToNetwork(d) => Some(self.kind(d)),
                _ => None,
            }
        }
    }

    /// Parity: the device ingress and the peer tunnel read DisableCookies from
    /// the same configuration and meet a starved interface limiter the same
    /// way. Cookies on, both demand a cookie; cookies off, both answer the
    /// initiation, the tunnel even without a source address, and neither
    /// counts it against the shared budget.
    #[test]
    fn the_ingress_and_the_peer_tunnel_agree_on_disable_cookies() {
        let from = addr("203.0.113.1:40000");
        for key in [None, Some([0x5a; 32])] {
            for disable in [false, true] {
                let amnezia = AmneziaConfig::new(ROAM_S[0], ROAM_S[1], ROAM_S[2], ROAM_S[3])
                    .with_disable_cookies(disable);
                let amnezia = match key {
                    Some(k) => amnezia.with_header_protection(k),
                    None => amnezia,
                };
                let mut s = Starved::new(amnezia);
                let expected = if disable { "response" } else { "cookie" };

                let init = s.initiation();
                assert_eq!(s.ingress(&init, from), Some(expected), "ingress");
                let init = s.initiation();
                assert_eq!(
                    s.decapsulate(&init, Some(from.ip())),
                    Some(expected),
                    "decapsulate"
                );
                let init = s.initiation();
                assert_eq!(
                    s.decapsulate(&init, None),
                    if disable { Some("response") } else { None },
                    "decapsulate without an address"
                );
                assert_eq!(
                    s.limiter.load_events(),
                    if disable { 0 } else { 3 },
                    "key={} disable={}",
                    key.is_some(),
                    disable
                );
            }
        }
    }

    /// A live DisableCookies toggle at the peer's tunnel keeps the peer's
    /// endpoint, UDP window and session, and changes only how the next
    /// initiation is met under load. The toggle is applied to the fixture's
    /// copies by hand; that the real `Device::set_obfuscation` reaches the
    /// interface, every peer and new peers is
    /// `integration_tests::disable_cookies_propagates_through_the_uapi_to_the_ingress_and_every_peer`.
    #[test]
    fn a_live_disable_cookies_toggle_keeps_endpoint_window_and_session() {
        let a = addr("198.51.100.1:40000");
        let mut r = Roaming::new().settled_at(a);
        r.limiter = RateLimiter::new(&r.server_public, 0);
        let obf = ObfuscationRanges::default();
        let mut buf = vec![0u8; MAX_UDP_SIZE];

        for disable in [true, false, true, false] {
            r.amnezia = r.amnezia.clone().with_disable_cookies(disable);
            r.peer.lock().tunnel.set_obfuscation(obf, r.amnezia.clone());
            assert_eq!(r.endpoint(), Some(a), "the toggle moved the endpoint");
            assert_eq!(r.window(), OLD_WINDOW, "the toggle moved the window");

            // The session still carries traffic from the endpoint, and a
            // same-address frame does not reset the window.
            let wire = r.transport(200);
            assert!(matches!(r.ingress(&wire, a), Delivered::Tunnel));
            assert_eq!(r.endpoint(), Some(a));
            assert_eq!(r.window(), OLD_WINDOW);

            // A new initiation meets the policy now in force: answered with
            // cookies off, and owed only a cookie -- which this fixture does
            // not send -- with them on.
            #[cfg(feature = "mock-instant")]
            mock_instant::thread_local::MockClock::advance(std::time::Duration::from_millis(5));
            let init = match r.client.format_handshake_initiation(&mut buf, true) {
                TunnResult::WriteToNetwork(d) => d.to_vec(),
                other => panic!("expected an initiation, got {:?}", other),
            };
            match (disable, r.ingress(&init, a)) {
                (true, Delivered::Network(response)) => {
                    // Complete it, so the next round starts established.
                    let keepalive = match r.client.decapsulate(None, &response, &mut buf) {
                        TunnResult::WriteToNetwork(d) => d.to_vec(),
                        other => panic!("expected a keepalive, got {:?}", other),
                    };
                    assert!(matches!(r.ingress(&keepalive, a), Delivered::Done));
                    r.peer.lock().tunnel.set_udp_window(OLD_WINDOW);
                }
                (false, Delivered::Refused) => {}
                (d, other) => panic!("disable={}: {:?}", d, other),
            }
        }
    }

    /// Nothing moves the window for the address it was measured on, and
    /// nothing unauthenticated moves it at all: a forged frame from a new
    /// address neither resets the window nor becomes the endpoint.
    #[test]
    fn only_an_authenticated_new_path_resets_the_window() {
        let old = addr("198.51.100.1:40000");
        let mut r = Roaming::new().settled_at(old);
        let wire = r.transport(900);
        assert!(matches!(r.ingress(&wire, old), Delivered::Tunnel));
        assert_eq!(
            r.window(),
            OLD_WINDOW,
            "same path: kept, and not grown past it"
        );

        let mut forged = r.transport(900);
        *forged.last_mut().unwrap() ^= 1;
        assert!(matches!(
            r.ingress(&forged, addr("203.0.113.9:51000")),
            Delivered::Refused
        ));
        assert_eq!(
            r.window(),
            OLD_WINDOW,
            "a forgery must not reset the window"
        );
        assert_eq!(r.endpoint(), Some(old), "nor become the endpoint");
    }

    /// An AmneziaWG client's obfuscated initiation is demuxed to the right peer.
    ///
    /// This is the crux of server support: ingress has to classify a datagram
    /// *before* any peer is known, so the S-prefix must be stripped and the
    /// H1 tag understood using the device's settings alone.
    #[test]
    fn obfuscated_initiation_demuxes_to_the_initiating_peer() {
        let server_secret = x25519::StaticSecret::random_from_rng(OsRng);
        let server_public = x25519::PublicKey::from(&server_secret);
        let client_secret = x25519::StaticSecret::random_from_rng(OsRng);
        let client_public = x25519::PublicKey::from(&client_secret);

        // Non-default tags and a junk prefix on every packet kind, so a device
        // still on the vanilla defaults could not parse this.
        let obf = ObfuscationRanges::new(
            342871004, 442871003, 542871004, 642871003, 742871004, 842871003, 942871004, 1042871003,
        )
        .unwrap();
        let amnezia = AmneziaConfig::new(37, 121, 88, 64);

        let mut client = Tunn::new_with_amnezia(
            client_secret,
            server_public,
            None,
            None,
            1,
            None,
            342871004,
            442871003,
            542871004,
            642871003,
            742871004,
            842871003,
            942871004,
            1042871003,
            amnezia.clone(),
        )
        .unwrap();

        let mut buf = vec![0u8; MAX_UDP_SIZE];
        let datagram = match client.format_handshake_initiation(&mut buf, false) {
            TunnResult::WriteToNetwork(d) => d.to_vec(),
            other => panic!("expected an initiation, got {:?}", other),
        };

        // S1 = 37 bytes of junk ahead of the 148-byte initiation.
        assert_eq!(datagram.len(), 37 + 148, "S1 prefix present on the wire");
        let mut tag_bytes = [0u8; 4];
        tag_bytes.copy_from_slice(&datagram[37..41]);
        let tag = u32::from_le_bytes(tag_bytes);
        assert!(
            (342871004..=442871003).contains(&tag),
            "H1 tag in the configured range, got {}",
            tag
        );

        let demuxed = demux_handshake(&server_secret, obf, &amnezia, &datagram)
            .expect("device ingress must demux an obfuscated initiation");
        assert_eq!(
            demuxed,
            *client_public.as_bytes(),
            "must identify the initiating peer"
        );
    }

    /// Drive the ingress cookie path the way `register_udp_handler` drives it,
    /// and report the two numbers the policy decides on: the bytes the sender
    /// spent, and the bytes the cookie reply would occupy on the wire.
    ///
    /// The initiation carries a valid mac1 and no mac2, which is all it takes:
    /// mac1 is keyed on the server's *public* key, so this `Tunn` is a stranger
    /// holding nothing but a copy of the server's config file. It is not a
    /// configured peer and the server never learns who it is.
    ///
    /// The limiter is pushed under load first, because that is the only state
    /// in which `verify_packet` produces a cookie at all — which is also why a
    /// byte ceiling on this path would bind exclusively during a flood. See
    /// `reply_policy::cookie_verdict`.
    fn cookie_exchange_sizes(amnezia: &AmneziaConfig) -> (usize, usize) {
        let server_secret = x25519::StaticSecret::random_from_rng(OsRng);
        let server_public = x25519::PublicKey::from(&server_secret);
        // Vanilla tags, matching `ObfuscationRanges::default()`: the H-ranges
        // are orthogonal to everything under test here, and the interop config
        // exercises non-default ones in
        // `obfuscated_initiation_demuxes_to_the_initiating_peer`.
        let obf = ObfuscationRanges::default();

        let mut client = Tunn::new_with_amnezia(
            x25519::StaticSecret::random_from_rng(OsRng),
            server_public,
            None,
            None,
            1,
            None,
            1,
            1,
            2,
            2,
            3,
            3,
            4,
            4,
            amnezia.clone(),
        )
        .unwrap();

        let mut buf = vec![0u8; MAX_UDP_SIZE];
        let datagram = match client.format_handshake_initiation(&mut buf, false) {
            TunnResult::WriteToNetwork(d) => d.to_vec(),
            other => panic!("expected an initiation, got {:?}", other),
        };

        let limiter = RateLimiter::new(&server_public, 0);
        let stripped = amnezia
            .strip_inbound(obf, &datagram)
            .expect("our own initiation must match our own shape");
        let src = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
        let mut scratch = vec![0u8; MAX_UDP_SIZE];

        // A zero budget demands a cookie for the first message, whatever the
        // clock: only the reply's size matters here, and the thresholds that
        // decide when a real limiter gets there are `rate_limiter`'s tests.
        let cookie_len =
            match limiter.verify_packet(obf, &mut OsRng, Some(src), stripped, &mut scratch) {
                Err(TunnResult::WriteToNetwork(cookie)) => cookie.len(),
                Ok(_) => panic!("over the rate limit the limiter must demand a cookie"),
                Err(other) => panic!("expected a cookie reply, got {:?}", other),
            };

        (datagram.len(), amnezia.cookie_reply_len(cookie_len))
    }

    /// The reflector the cookie path was, in the configuration that makes it
    /// worst, with the amplification factor measured rather than asserted from
    /// memory.
    ///
    /// This is reachable by anyone who has ever seen a client config for this
    /// server: no key, no peer entry, no handshake. `cookie_verdict` is what
    /// stands between it and 65 KB aimed at a stranger.
    #[test]
    fn the_largest_permitted_s3_is_refused_as_an_amplifier() {
        // 65443 is the largest S3 the *size* rule permits -- the IPv4 UDP
        // payload limit less the 64-byte cookie reply. Pinned by its neighbour
        // rather than quoted, so this is the real edge of the configuration
        // space and not a number someone remembered. S1 and S2 are at their own
        // maxima only so this pair reads as one profile with the S1 = 0 case
        // below; `validate` does not apply the amplification rule -- no
        // configuration door refuses on it any more -- so these two assertions
        // are purely the size rule, as the `S1 = 0` config below, which
        // `validate` accepts, demonstrates.
        assert!(AmneziaConfig::new(65_359, 65_415, 65_443, 0)
            .validate()
            .is_ok());
        assert!(AmneziaConfig::new(65_359, 65_415, 65_444, 0)
            .validate()
            .is_err());

        // With S1 = 0 the same S3 earns the complaint that `device::api` logs
        // at WARN on `set=1` while loading the configuration. `validate` itself
        // stays silent: an amplification-prone S3 is a valid configuration,
        // and the reflection is stopped per datagram, below.
        let amnezia = AmneziaConfig::new(0, 0, 65_443, 0);
        amnezia
            .validate()
            .expect("universal validation does not police reflection");
        let err = amnezia
            .cookie_amplification_complaint()
            .expect("an amplifying S3 must earn the config-time complaint");
        assert!(
            err.contains("larger than"),
            "the message must say what is wrong, not just that something is: {}",
            err
        );

        // And the runtime guard holds, because it has to: no configuration
        // door refuses this profile, and a `DeviceConfig` supplied at startup
        // never passes through one at all, so `cookie_verdict` is the only
        // thing standing between this config and the reflector below.
        let (request_len, reply_len) = cookie_exchange_sizes(&amnezia);

        assert_eq!(
            request_len, HANDSHAKE_INIT_SZ,
            "S1 = 0, so the forgery costs one bare initiation"
        );
        assert_eq!(reply_len, 65_443 + COOKIE_REPLY_SZ);
        assert!(
            reply_len / request_len > 400,
            "the point of the test is the ratio: {} in, {} out",
            request_len,
            reply_len
        );

        assert_eq!(
            reply_policy::cookie_verdict(
                "203.0.113.5:40000".parse().unwrap(),
                request_len,
                reply_len
            ),
            reply_policy::CookieVerdict::WouldAmplify,
            "a {}x reflector must not be sent",
            reply_len / request_len
        );
    }

    /// And the configuration a real deployment runs still gets its cookie.
    ///
    /// The S-sizes are the ones `scripts/awg-interop-poc.sh` runs against the
    /// AmneziaWG kernel module, so this is not a hypothetical shape. Without
    /// it, the test above would pass just as well against a change that
    /// disabled cookie replies outright -- which would break WireGuard's flood
    /// defence rather than bound it.
    #[test]
    fn the_interop_configuration_still_gets_its_cookie_reply() {
        let amnezia = AmneziaConfig::new(120, 130, 110, 80);
        let (request_len, reply_len) = cookie_exchange_sizes(&amnezia);

        assert_eq!(request_len, 120 + HANDSHAKE_INIT_SZ);
        assert_eq!(reply_len, 110 + COOKIE_REPLY_SZ);
        assert_eq!(
            reply_policy::cookie_verdict(
                "203.0.113.5:40000".parse().unwrap(),
                request_len,
                reply_len
            ),
            reply_policy::CookieVerdict::Send,
            "an attenuating cookie reply is WireGuard's DoS defence working"
        );
    }

    /// A peer named before `private_key=` is an error the control plane can
    /// report, not a reason to abort the daemon.
    ///
    /// `awg setconf` always sends the key first, so this is malformed input --
    /// but it arrives over a socket, and a UAPI client should not be able to
    /// kill the server by reordering two lines.
    #[test]
    fn peer_before_private_key_is_an_error_not_a_panic() {
        // Calls the same `require_key_pair` that `update_peer` calls, so a
        // regression to `expect`/panic there fails here. An earlier version of
        // this test inlined the `ok_or_else` instead, which only asserted that
        // `Option::ok_or_else` works and would have passed either way.
        // `expect_err` is unavailable here: the Ok type contains `StaticSecret`,
        // which deliberately does not implement `Debug` so secrets cannot leak
        // into a panic message or a log line.
        let err = match require_key_pair(&None) {
            Err(e) => e,
            Ok(_) => panic!("no key pair must be an error"),
        };
        assert!(
            matches!(err, Error::PeerSetup(ref m) if m.contains("private key")),
            "error should name the missing private key, got {:?}",
            err
        );

        // And the configured case still yields the pair.
        let secret = x25519::StaticSecret::random_from_rng(OsRng);
        let public = x25519::PublicKey::from(&secret);
        let configured = Some((secret, public));
        match require_key_pair(&configured) {
            Ok((_, got_public)) => assert_eq!(got_public.as_bytes(), public.as_bytes()),
            Err(e) => panic!("a configured key pair must be returned, got {:?}", e),
        }
    }

    /// A device left on the vanilla defaults cannot read that datagram. This is
    /// what was silently happening before device-scoped settings existed: the
    /// daemon dropped every AmneziaWG client without a diagnostic.
    #[test]
    fn vanilla_device_cannot_demux_an_obfuscated_initiation() {
        let server_secret = x25519::StaticSecret::random_from_rng(OsRng);
        let server_public = x25519::PublicKey::from(&server_secret);
        let client_secret = x25519::StaticSecret::random_from_rng(OsRng);

        let amnezia = AmneziaConfig::new(37, 121, 88, 64);
        let mut client = Tunn::new_with_amnezia(
            client_secret,
            server_public,
            None,
            None,
            1,
            None,
            342871004,
            442871003,
            542871004,
            642871003,
            742871004,
            842871003,
            942871004,
            1042871003,
            amnezia,
        )
        .unwrap();

        let mut buf = vec![0u8; MAX_UDP_SIZE];
        let datagram = match client.format_handshake_initiation(&mut buf, false) {
            TunnResult::WriteToNetwork(d) => d.to_vec(),
            other => panic!("expected an initiation, got {:?}", other),
        };

        let demuxed = demux_handshake(
            &server_secret,
            ObfuscationRanges::default(),
            &AmneziaConfig::default(),
            &datagram,
        );
        assert!(
            demuxed.is_none(),
            "a vanilla device must not be able to read an obfuscated initiation"
        );
    }

    /// A handshake response must demux back to the peer that initiated it.
    ///
    /// This is the contract between `Tunn` and `Device`, and nothing in the
    /// type system holds the two ends together: `Device::update_peer` keys
    /// `peers_by_idx` by the 24-bit index from `IndexLfsr`, while ingress
    /// recovers it with `peers_by_idx.get(&(receiver_idx >> 8))`. The low byte
    /// belongs to `Handshake::inc_index`, which cycles it per session, so
    /// `Tunn` has to seed the handshake with `index << 8`. Seeding it with a
    /// bare `index` shifts the peer index out from under the lookup: every
    /// response is dropped as "no peer", and an initiator can never complete a
    /// handshake at all.
    ///
    /// A `Tunn`-to-`Tunn` test cannot see this. `handle_handshake_response`
    /// matches the response against its own `local_index` directly and never
    /// consults the device index, so a full handshake between two bare `Tunn`s
    /// succeeds under either seeding -- which is how a suite of 100+ passing
    /// tests coexisted with an initiator that could not connect to anything.
    #[test]
    fn handshake_response_demuxes_back_to_the_initiating_peer() {
        // A realistic `IndexLfsr` output: 24 bits wide with a non-zero low
        // byte, so an unshifted seed cannot coincidentally survive the `>> 8`.
        const INITIATOR_IDX: u32 = 0x00B0_1B85;
        const RESPONDER_IDX: u32 = 0x00C4_2A17;

        let obf = ObfuscationRanges::default();
        let amnezia = AmneziaConfig::default();

        let initiator_secret = x25519::StaticSecret::random_from_rng(OsRng);
        let responder_secret = x25519::StaticSecret::random_from_rng(OsRng);
        let initiator_public = x25519::PublicKey::from(&initiator_secret);
        let responder_public = x25519::PublicKey::from(&responder_secret);

        let mut initiator = Tunn::new_with_obfuscation(
            initiator_secret,
            responder_public,
            None,
            None,
            INITIATOR_IDX,
            None,
            obf,
            amnezia.clone(),
        )
        .unwrap();
        let mut responder = Tunn::new_with_obfuscation(
            responder_secret,
            initiator_public,
            None,
            None,
            RESPONDER_IDX,
            None,
            obf,
            amnezia,
        )
        .unwrap();

        let mut init_buf = vec![0u8; MAX_UDP_SIZE];
        let initiation = match initiator.format_handshake_initiation(&mut init_buf, false) {
            TunnResult::WriteToNetwork(d) => d.to_vec(),
            other => panic!("expected an initiation, got {:?}", other),
        };

        let mut resp_buf = vec![0u8; MAX_UDP_SIZE];
        let parsed_init = Tunn::parse_incoming_packet(obf, &initiation)
            .expect("the responder must parse the initiation");
        let response = match responder.handle_verified_packet(parsed_init, &mut resp_buf) {
            TunnResult::WriteToNetwork(d) => d.to_vec(),
            other => panic!("expected a handshake response, got {:?}", other),
        };

        let receiver_idx = match Tunn::parse_incoming_packet(obf, &response)
            .expect("the initiator must parse the response")
        {
            Packet::HandshakeResponse(p) => p.receiver_idx,
            other => panic!("expected a handshake response, got {:?}", other),
        };

        // Exactly what `register_udp_handler` does, against an index keyed
        // exactly the way `Device::update_peer` keys it.
        let peer = Arc::new(());
        let mut peers_by_idx: HashMap<u32, Arc<()>> = HashMap::new();
        peers_by_idx.insert(INITIATOR_IDX, Arc::clone(&peer));

        assert!(
            peers_by_idx.contains_key(&(receiver_idx >> 8)),
            "response echoed sender index {:#x}, which reduces to {:#x}, but the \
             device registered this peer under {:#x} -- the initiator will drop \
             every response it receives",
            receiver_idx,
            receiver_idx >> 8,
            INITIATOR_IDX,
        );
    }

    /// The same invariant stated directly, across the width of the index space.
    ///
    /// Covers the initiation as well as the response, so it also pins the
    /// responder's `peers_by_idx` lookup for cookie replies and transport data,
    /// which key off the initiator's sender index the same way.
    ///
    /// Several indices rather than one: the low byte is what a missing shift
    /// destroys, so an index whose low byte happens to be convenient could hide
    /// it. `0xFF` wraps the session counter to zero, and `0xFF_FFFF` is the
    /// widest value `IndexLfsr` can produce.
    #[test]
    fn a_tunns_wire_index_reduces_to_its_device_index() {
        for peer_idx in [1u32, 0xFF, 0x0100, 0x00B0_1B85, 0x00FF_FFFF] {
            let obf = ObfuscationRanges::default();
            let peer_public =
                x25519::PublicKey::from(&x25519::StaticSecret::random_from_rng(OsRng));

            let mut tunn = Tunn::new_with_obfuscation(
                x25519::StaticSecret::random_from_rng(OsRng),
                peer_public,
                None,
                None,
                peer_idx,
                None,
                obf,
                AmneziaConfig::default(),
            )
            .unwrap();

            let mut buf = vec![0u8; MAX_UDP_SIZE];
            let initiation = match tunn.format_handshake_initiation(&mut buf, false) {
                TunnResult::WriteToNetwork(d) => d.to_vec(),
                other => panic!("expected an initiation, got {:?}", other),
            };

            match Tunn::parse_incoming_packet(obf, &initiation)
                .expect("a freshly formatted initiation must parse")
            {
                Packet::HandshakeInit(_) => {}
                other => panic!("expected an initiation, got {:?}", other),
            }

            // Bytes 4..8 are `sender_index`, little-endian, per the WireGuard
            // message layout -- the same field `parse_incoming_packet` reads.
            // Taken off the wire because `HandshakeInit::sender_idx` is private
            // to `noise`, and built byte-wise because this crate is edition
            // 2018, where `TryInto` is not in the prelude.
            let sender_idx =
                u32::from_le_bytes([initiation[4], initiation[5], initiation[6], initiation[7]]);

            assert_eq!(
                sender_idx >> 8,
                peer_idx,
                "peer index {:#x} went onto the wire as {:#x}, which reduces to \
                 {:#x} under the device's demux",
                peer_idx,
                sender_idx,
                sender_idx >> 8,
            );
        }
    }

    /// The device demux enforces header protection in both directions.
    ///
    /// This drives `probe_reply::classify` and `inbound::receive` -- the exact
    /// steps the production handler runs -- through `demux_handshake`. Before the helper
    /// was rewritten to share that step, this branch had no automated coverage:
    /// deleting it, swapping the unmasking classifier for the zero-mask one,
    /// and mis-slicing the buffer all left the suite green, on the branch that
    /// closes the enforced-on-send-only hole.
    ///
    /// The reject half is the enforcement property. A masked round trip alone
    /// proves nothing -- a masking that is a no-op at both ends also round
    /// trips -- so the test also requires that an UNMASKED initiation, which
    /// the zero-mask classifier demonstrably accepts, does NOT demux on a
    /// device with a key.
    #[test]
    fn the_device_demux_enforces_header_protection_in_both_directions() {
        let server_secret = x25519::StaticSecret::random_from_rng(OsRng);
        let server_public = x25519::PublicKey::from(&server_secret);
        let client_secret = x25519::StaticSecret::random_from_rng(OsRng);
        let client_public = x25519::PublicKey::from(&client_secret);
        let obf = ObfuscationRanges::default();
        let protected = AmneziaConfig::new(120, 130, 110, 80).with_header_protection([0x5a; 32]);
        let unprotected = AmneziaConfig::new(120, 130, 110, 80);

        let initiation = |secret: x25519::StaticSecret, amnezia: AmneziaConfig| {
            let mut tun = Tunn::new_with_obfuscation(
                secret,
                server_public,
                None,
                None,
                1,
                None,
                obf,
                amnezia,
            )
            .unwrap();
            let mut buf = vec![0u8; MAX_UDP_SIZE];
            match tun.format_handshake_initiation(&mut buf, false) {
                TunnResult::WriteToNetwork(d) => d.to_vec(),
                other => panic!("expected an initiation, got {:?}", other),
            }
        };

        let masked = initiation(client_secret.clone(), protected.clone());
        assert_eq!(
            demux_handshake(&server_secret, obf, &protected, &masked),
            Some(*client_public.as_bytes()),
            "a masked initiation from a configured peer must demux"
        );

        let unmasked = initiation(client_secret, unprotected);
        assert!(
            protected.strip_inbound(obf, &unmasked).is_some(),
            "precondition: the zero-mask classifier must accept this datagram, \n             or the reject half proves nothing"
        );
        assert_eq!(
            demux_handshake(&server_secret, obf, &protected, &unmasked),
            None,
            "an unmasked initiation must not demux on a device with a \n             header-protection key"
        );
    }
}
