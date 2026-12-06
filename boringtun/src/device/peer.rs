// Copyright (c) 2019 Cloudflare, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

use parking_lot::RwLock;
use socket2::{Domain, Protocol, Type};

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use crate::device::udp_diagnostics::{
    self, DiagGen, GenAllocator, PeerUdpDiagnostics, ReplacementDecision,
};
use crate::device::Error;
use crate::noise::{Tunn, TunnResult};

#[derive(Default, Debug)]
pub struct Endpoint {
    pub addr: Option<SocketAddr>,
    pub conn: Option<socket2::Socket>,
}

pub(super) fn canonical_endpoint(addr: SocketAddr) -> SocketAddr {
    // Linux listeners and connected sockets keep the reuse-port groups
    // separate by family. Preserve mapped endpoint support by selecting
    // IPv4 at storage, so timers, fallback sends and upgrades all agree.
    // Do not reinterpret IPv4-compatible IPv6 addresses or native scopes.
    #[cfg(target_os = "linux")]
    if let SocketAddr::V6(v6) = addr {
        if let Some(v4) = v6.ip().to_ipv4_mapped() {
            return SocketAddr::V4(SocketAddrV4::new(v4, v6.port()));
        }
    }
    addr
}

/// Report a failed endpoint shutdown without taking the process with it.
///
/// `endpoint.conn` is a `dup(2)`, so closing it does NOT close the descriptor
/// the registered connected-socket handler owns. The `shutdown` is what raises
/// EPOLLHUP on that descriptor, which is how the event loop reaches
/// `handler.cancel()` and frees the handler, its socket and its `Arc<Peer>` --
/// see the `p.shutdown_endpoint(); // close open udp socket and free the
/// closure` call in `device::mod`. So a failure here is not free; it retains a
/// handler.
///
/// There is still no cheaper recovery available at this point, and no errno has
/// been identified that makes `shutdown` fail on a genuinely connected UDP
/// socket, so the result is discarded rather than propagated. What must not
/// happen is a panic: unwrapping a discarded result turns any unexpected errno
/// into a panicked worker thread, and `DeviceHandle::wait`'s `join().unwrap()`
/// turns that into a dead daemon. Callers: connection expiry, peer removal,
/// listen-port changes, and each source-address change of an authenticated
/// peer -- that last one is the only caller a remote input paces.
///
/// Deliberately not claiming a specific trigger. An earlier version of this
/// comment blamed ICMP, which was wrong: an ICMP error sets `sk_err` on a
/// connected UDP socket and is reported to the next send or receive, it does
/// not tear the association down, so it cannot make a later `shutdown` return
/// ENOTCONN. Logged at debug because a failure here is not actionable.
fn log_shutdown_error(result: std::io::Result<()>) {
    if let Err(e) = result {
        tracing::debug!(message = "Endpoint shutdown failed", error = ?e);
    }
}

pub struct Peer {
    /// The associated tunnel struct
    pub(crate) tunnel: Tunn,
    /// The index the tunnel uses
    index: u32,
    endpoint: RwLock<Endpoint>,
    preshared_key: Option<[u8; 32]>,
    /// `connect_endpoint` failed for the endpoint address currently in
    /// `endpoint.addr`, with an errno that says nothing about the listener's
    /// capacity. Retrying it per datagram is the storm the listener-wide gate
    /// in `device::mod` exists to stop, but latching the *listener* for a
    /// per-destination failure takes the connected socket away from every
    /// other peer, so the suppression is scoped here.
    ///
    /// Per endpoint *address*, not per peer: `set_endpoint` clears it when the
    /// address actually changes, since the address is the whole reason the
    /// connect failed and a roam to a routable one must be allowed to try
    /// again. A peer alternating between two bad addresses therefore drives
    /// one attempt per alternation -- the same bound the upgrade path already
    /// had for a healthy alternating peer.
    ///
    /// Atomic rather than a plain `bool` only so `connect_endpoint`'s and
    /// `set_endpoint`'s `&self` signatures stay put; every `Peer` is already
    /// behind a `Mutex`, so there is no contention to speak of.
    upgrade_suppressed: AtomicBool,
    /// This peer's UDP failure episodes and log cooldowns. Plain data, mutated
    /// under the peer lock its send sites already hold.
    udp_diag: PeerUdpDiagnostics,
    /// The diagnostic generation of the connected socket last committed to
    /// `endpoint.conn`; `Untracked` until the device assigns one. Kept here
    /// rather than on `Endpoint`, whose fields are public.
    conn_gen: DiagGen,
    /// The lifetime of the connected socket last committed to
    /// `endpoint.conn`; current only while `conn` is present.
    conn_lifetime: Option<ConnLifetime>,
    /// Whether the connected socket last committed was created with the
    /// DPLPMTUD qualified egress policy (read back before publication).
    conn_qualified: bool,
    /// The never-reused semantic identity of the connected socket committed
    /// by `commit_connection_lifetime`; 0 while none is (a socket stored but
    /// not yet committed, or a spent allocator). Atomic only so the `&self`
    /// endpoint mutators can clear it.
    conn_sem: std::sync::atomic::AtomicU64,
    /// The opt-in DPLPMTUD owner; `None` keeps every legacy path.
    #[cfg(target_os = "linux")]
    pub(super) pmtu: Option<Box<super::pmtu::PeerPmtu>>,
}

/// The lifetime of one connected socket committed to `endpoint.conn`, so its
/// receive handler can tell, under the peer lock, whether that socket is still
/// the one the peer uses. A handler outlives its socket's commitment: a roam,
/// an endpoint change or an expiry takes `endpoint.conn` and shuts the socket
/// down, but a handler that already received a datagram still runs.
///
/// Identity is the allocation, compared with `Arc::ptr_eq`: each commit
/// allocates a new token and the handler keeps its own clone alive, so while
/// a handler can ask, no later token can share its address -- no counter to
/// spend and nothing to wrap. Not a [`DiagGen`]: those are unique only until
/// the allocator is spent, after which every socket is `DiagGen::Untracked`,
/// and diagnostics keep that fallback unchanged. Nor the address: a peer that
/// goes A -> B -> A has a replacement socket at the retired one's address.
#[derive(Clone)]
pub(crate) struct ConnLifetime(Arc<()>);

#[derive(Copy, Clone, Ord, PartialOrd, Eq, PartialEq, Hash, Debug)]
pub struct AllowedIP {
    pub addr: IpAddr,
    pub cidr: u8,
}

impl FromStr for AllowedIP {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let ip: Vec<&str> = s.split('/').collect();
        if ip.len() != 2 {
            return Err("Invalid IP format".to_owned());
        }

        let (addr, cidr) = (ip[0].parse::<IpAddr>(), ip[1].parse::<u8>());
        match (addr, cidr) {
            (Ok(addr @ IpAddr::V4(_)), Ok(cidr)) if cidr <= 32 => Ok(AllowedIP { addr, cidr }),
            (Ok(addr @ IpAddr::V6(_)), Ok(cidr)) if cidr <= 128 => Ok(AllowedIP { addr, cidr }),
            _ => Err("Invalid IP format".to_owned()),
        }
    }
}

impl Peer {
    /// Allowed IPs are deliberately absent: `Device::peers_by_ip` owns them.
    pub fn new(
        tunnel: Tunn,
        index: u32,
        endpoint: Option<SocketAddr>,
        preshared_key: Option<[u8; 32]>,
    ) -> Peer {
        Peer {
            tunnel,
            index,
            endpoint: RwLock::new(Endpoint {
                addr: endpoint.map(canonical_endpoint),
                conn: None,
            }),
            preshared_key,
            upgrade_suppressed: AtomicBool::new(false),
            udp_diag: PeerUdpDiagnostics::default(),
            conn_gen: DiagGen::Untracked,
            conn_lifetime: None,
            conn_qualified: false,
            conn_sem: std::sync::atomic::AtomicU64::new(0),
            #[cfg(target_os = "linux")]
            pmtu: None,
        }
    }

    pub fn update_timers<'a>(&mut self, dst: &'a mut [u8]) -> TunnResult<'a> {
        self.tunnel.update_timers(dst)
    }

    pub fn endpoint(&self) -> parking_lot::RwLockReadGuard<'_, Endpoint> {
        self.endpoint.read()
    }

    pub(crate) fn endpoint_mut(&self) -> parking_lot::RwLockWriteGuard<'_, Endpoint> {
        self.endpoint.write()
    }

    /// Whether a connected-socket upgrade for the current endpoint address has
    /// already failed for a reason that will not change until the address does.
    pub(crate) fn upgrade_suppressed(&self) -> bool {
        self.upgrade_suppressed.load(Ordering::Relaxed)
    }

    /// Suppress further upgrade attempts for the current endpoint address.
    /// Returns `true` if this is the first one, so the caller can log once.
    pub(crate) fn suppress_upgrade(&self) -> bool {
        !self.upgrade_suppressed.swap(true, Ordering::Relaxed)
    }

    pub fn shutdown_endpoint(&self) {
        self.conn_sem.store(0, Ordering::Relaxed);
        if let Some(conn) = self.endpoint.write().conn.take() {
            tracing::info!("Disconnecting from endpoint");
            // Best-effort: the socket is being dropped either way, so the
            // result is discarded. Reached on connection expiry, peer removal
            // and listen-port changes -- at most once per connected socket, and
            // even so, unwrapping it panics a worker. See `log_shutdown_error`.
            log_shutdown_error(conn.shutdown(Shutdown::Both));
        }
    }

    ///
    /// # The UDP window follows the endpoint
    ///
    /// The tunnel's AmneziaWG 3.1 UDP window describes one path: outside the
    /// peer's lock it always describes `endpoint.addr`. A change of address --
    /// host or port -- starts it afresh here. Compared by address, not by
    /// endpoint object as amneziawg-go does, which also resets whenever a
    /// fresh object describes the same peer.
    ///
    /// The one moment the two differ is inside the anonymous ingress's
    /// critical section: `commit_anonymous` starts the window for a new source
    /// *before* committing its packet, so a reply drawn during the commit is
    /// sized for the path it will go out on, and puts the old window back if
    /// the commit fails; on success it records the source with
    /// [`Self::adopt_endpoint`], which does not reset again. The peer's lock is
    /// held throughout, so no other code sees the window and the endpoint
    /// disagree.
    pub fn set_endpoint(&self, addr: SocketAddr) {
        self.move_endpoint(addr, true)
    }

    /// Record `addr` as the endpoint without starting the UDP window afresh,
    /// because the caller already has: `commit_anonymous` started it for this
    /// address before committing the packet that came from it, and that
    /// packet's contribution to it must survive. See [`Self::set_endpoint`].
    pub(crate) fn adopt_endpoint(&self, addr: SocketAddr) {
        self.move_endpoint(addr, false)
    }

    fn move_endpoint(&self, addr: SocketAddr, reset_window: bool) {
        let addr = canonical_endpoint(addr);
        let mut endpoint = self.endpoint.write();
        if endpoint.addr != Some(addr) {
            // We only need to update the endpoint if it differs from the current one
            if let Some(conn) = endpoint.conn.take() {
                self.conn_sem.store(0, Ordering::Relaxed);
                // Same as `shutdown_endpoint`, and more exposed: fires once
                // per source-address change of an authenticated peer that has a
                // connected socket open, so a peer alternating addresses drives
                // one per datagram -- a remote input on the ingress path.
                log_shutdown_error(conn.shutdown(Shutdown::Both));
            }

            endpoint.addr = Some(addr);
            // The UDP window described the address we just left.
            if reset_window {
                self.tunnel.reset_udp_window();
            }
            // The suppression describes the address we just left, not this
            // peer. Held across a roam it would strand the peer on the shared
            // listener for the life of the process after one bad endpoint --
            // and cleared *outside* this guard it would rearm on every datagram
            // from the same unroutable endpoint, which is the per-datagram
            // storm again.
            self.upgrade_suppressed.store(false, Ordering::Relaxed);
        }
    }

    pub fn connect_endpoint(
        &self,
        port: u16,
        fwmark: Option<u32>,
    ) -> Result<socket2::Socket, Error> {
        self.connect_endpoint_with(port, fwmark, false)
    }

    /// [`Self::connect_endpoint`], with the DPLPMTUD qualified egress policy
    /// applied and read back before the bind and connect when `qualified`.
    /// A policy that does not read back exactly fails the upgrade, so the
    /// peer stays on its shared qualified socket.
    pub(crate) fn connect_endpoint_with(
        &self,
        port: u16,
        fwmark: Option<u32>,
        qualified: bool,
    ) -> Result<socket2::Socket, Error> {
        self.connect_endpoint_hinted(port, fwmark, qualified, false)
    }

    /// [`Self::connect_endpoint_with`]; a qualified socket also gets the
    /// family's extended-error option at creation when `hints` (DPLPMTUD OS
    /// hints, Linux only), read back before the bind and connect.
    pub(crate) fn connect_endpoint_hinted(
        &self,
        port: u16,
        fwmark: Option<u32>,
        qualified: bool,
        hints: bool,
    ) -> Result<socket2::Socket, Error> {
        let mut endpoint = self.endpoint.write();

        if endpoint.conn.is_some() {
            return Err(Error::Connect("Connected".to_owned()));
        }

        let addr = endpoint
            .addr
            .ok_or_else(|| Error::Connect("No endpoint address set".to_owned()))?;

        let udp_conn =
            socket2::Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
        super::configure_udp_sharing(&udp_conn)?;
        #[cfg(target_os = "linux")]
        if addr.is_ipv6() {
            udp_conn.set_only_v6(true)?;
        }
        let bind_addr = if addr.is_ipv4() {
            SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port).into()
        } else {
            SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, port, 0, 0).into()
        };

        // `dup(2)` here rather than after the connect. It is the one call
        // *after* `Socket::new` that fails on fd exhaustion -- under blanket
        // exhaustion `Socket::new` above fails first, so this line is reached
        // only when a single descriptor remains, or when another thread takes
        // the last one in between. Once `connect` has run, this socket
        // outranks the wildcard listener for the peer's 4-tuple, and although
        // a failing `?` closes it on the way out, every datagram arriving
        // inside that window is delivered to it and dies with it. Doing the
        // dup first means fd exhaustion can no longer open the window.
        //
        // A `dup` shares the underlying `struct socket`, so the `bind` and
        // `connect` below apply to both descriptors. `set_mark` is hoisted for
        // the same reason -- SO_MARK is order-independent.
        let conn_dup = udp_conn.try_clone()?;

        #[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
        if let Some(fwmark) = fwmark {
            udp_conn.set_mark(fwmark)?;
        }

        #[cfg(target_os = "linux")]
        if qualified {
            let readback = super::pmtu_socket::qualify(&udp_conn, addr.is_ipv6())?;
            if !readback.qualified() {
                return Err(Error::IoError(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "qualified connected socket read-back failed",
                )));
            }
            if hints {
                super::pmtu_socket::enable_recverr(&udp_conn, addr.is_ipv6())?;
            }
        }
        #[cfg(not(target_os = "linux"))]
        let _ = (qualified, hints);

        udp_conn.bind(&bind_addr)?;
        udp_conn.connect(&addr.into())?;
        udp_conn.set_nonblocking(true)?;

        endpoint.conn = Some(conn_dup);
        // Not committed yet: no semantic identity until
        // `commit_connection_lifetime` gives it a fresh one.
        self.conn_sem.store(0, Ordering::Relaxed);

        // Deliberately silent. An earlier revision of this function logged
        // "Connected endpoint" here, and an earlier revision of this comment
        // argued that moving the line to the caller would put it "further from
        // the thing it describes". That was wrong: committing a `conn` is not
        // the event worth reporting, because `register_conn_handler` can still
        // fail and roll it straight back. The caller logs it on the arm where
        // the socket actually enters service.
        //
        // `addr` is still bound above rather than re-read: it is what the
        // caller reports, and it is one less `unwrap` on a path this branch is
        // removing them from.
        let _ = addr;

        Ok(udp_conn)
    }

    /// Whether a section's keepalive bounds or pre-shared key would change
    /// what this peer runs with: the normalized keepalive range (`(0, 0)` is
    /// off), and the effective key (`None` and 32 zero bytes are the same key,
    /// as `Tunn::set_preshared_key` compares them). A reload of unchanged
    /// values is not a change.
    pub(crate) fn ordinary_change(
        &self,
        keepalive: Option<(u16, u16)>,
        preshared_key: Option<[u8; 32]>,
    ) -> bool {
        let keepalive_changed = keepalive.is_some_and(|range| {
            Some(range).filter(|&r| r != (0, 0)) != self.persistent_keepalive_range()
        });
        let effective = |key: Option<[u8; 32]>| key.unwrap_or([0u8; 32]);
        let key_changed =
            preshared_key.is_some() && effective(preshared_key) != effective(self.preshared_key);
        keepalive_changed || key_changed
    }

    /// Replace this peer's pre-shared key, discarding sessions if it changed.
    pub(crate) fn set_preshared_key(&mut self, preshared_key: Option<[u8; 32]>) {
        self.preshared_key = preshared_key;
        self.tunnel.set_preshared_key(preshared_key);
    }

    /// Replace this peer's persistent-keepalive bounds (normalized; `(0, 0)`
    /// is off), keeping sessions.
    pub(crate) fn set_persistent_keepalive_range(&mut self, (lo, hi): (u16, u16)) {
        let applied = self
            .tunnel
            .set_persistent_keepalive_range(u32::from(lo), u32::from(hi));
        debug_assert!(applied, "normalized bounds are ordered");
    }

    // Deliberately no `is_allowed_ip` / `allowed_ips` here. Which prefixes
    // route to a peer is a property of `Device::peers_by_ip`, and keeping a
    // second copy on the peer is what let the two disagree: a prefix moved
    // between peers updated the trie and left the old owner's copy behind,
    // so it could still source-spoof an address it no longer held. Use
    // `Device::peer_owns` and `Device::peer_allowed_ips`.

    pub fn time_since_last_handshake(&self) -> Option<std::time::Duration> {
        self.tunnel.time_since_last_handshake()
    }

    pub fn persistent_keepalive(&self) -> Option<u16> {
        self.tunnel.persistent_keepalive()
    }

    /// The configured persistent-keepalive bounds, `None` when off.
    pub fn persistent_keepalive_range(&self) -> Option<(u16, u16)> {
        self.tunnel.persistent_keepalive_range()
    }

    pub fn preshared_key(&self) -> Option<&[u8; 32]> {
        self.preshared_key.as_ref()
    }

    pub fn index(&self) -> u32 {
        self.index
    }

    pub(super) fn udp_diagnostics_mut(&mut self) -> &mut PeerUdpDiagnostics {
        &mut self.udp_diag
    }

    #[cfg(test)]
    pub(super) fn udp_diagnostics(&self) -> &PeerUdpDiagnostics {
        &self.udp_diag
    }

    /// Give the connected socket just committed to `endpoint.conn` a fresh
    /// generation, and re-key the connected failure record to it. Pure state:
    /// the device records the returned decision. Called under the same peer
    /// lock as the commit.
    pub(super) fn assign_connected_generation(&mut self) -> (DiagGen, ReplacementDecision) {
        self.assign_connected_generation_from(udp_diagnostics::generations())
    }

    pub(super) fn assign_connected_generation_from(
        &mut self,
        alloc: &GenAllocator,
    ) -> (DiagGen, ReplacementDecision) {
        let gen = alloc.allocate();
        self.conn_gen = gen;
        (gen, self.udp_diag.replace_connected(gen))
    }

    /// The generation of the connected socket this peer commits now, or
    /// `None` when it commits none. A handler whose generation this is not is
    /// retired. Takes the endpoint lock, so never while holding an endpoint
    /// guard of this peer; failure paths only.
    pub(super) fn connected_generation(&self) -> Option<DiagGen> {
        self.endpoint.read().conn.as_ref().map(|_| self.conn_gen)
    }

    /// Start the lifetime of the connected socket just committed to
    /// `endpoint.conn`, retiring every earlier one; its handler keeps the
    /// returned token. Called under the same peer lock as the commit, before
    /// the handler exists.
    pub(crate) fn commit_connection_lifetime(&mut self) -> ConnLifetime {
        #[cfg(target_os = "linux")]
        let sem = super::pmtu_socket::semantic_id();
        #[cfg(not(target_os = "linux"))]
        let sem = None;
        self.commit_connection_lifetime_with(sem)
    }

    /// [`Self::commit_connection_lifetime`] with a given semantic identity;
    /// `None` (a spent allocator) leaves the socket without one, so a
    /// DPLPMTUD owner cannot pin it and sends nothing on it.
    pub(crate) fn commit_connection_lifetime_with(&mut self, sem: Option<u64>) -> ConnLifetime {
        let lifetime = ConnLifetime(Arc::new(()));
        self.conn_lifetime = Some(lifetime.clone());
        self.conn_sem.store(sem.unwrap_or(0), Ordering::Relaxed);
        lifetime
    }

    /// The semantic identity of the connected socket committed now, without
    /// the endpoint lock: for a caller that has seen `conn` present.
    pub(crate) fn assigned_connected_semantic(&self) -> Option<u64> {
        Some(self.conn_sem.load(Ordering::Relaxed)).filter(|&s| s != 0)
    }

    /// Record whether the connected socket just committed is qualified.
    pub(crate) fn set_connected_qualified(&mut self, qualified: bool) {
        self.conn_qualified = qualified;
    }

    /// Whether the connected socket last committed is qualified.
    pub(crate) fn connected_qualified(&self) -> bool {
        self.conn_qualified
    }

    /// Is `lifetime` the connected socket this peer uses now, still connected
    /// to `endpoint`? A handler whose socket it is not is retired: it may have
    /// received a datagram before a roam or an expiry took its socket, and it
    /// must not act on it. Takes the endpoint lock.
    pub(crate) fn is_current_connection(
        &self,
        lifetime: &ConnLifetime,
        endpoint: SocketAddr,
    ) -> bool {
        let current = self.endpoint.read();
        current.conn.is_some()
            && current.addr == Some(endpoint)
            && self
                .conn_lifetime
                .as_ref()
                .is_some_and(|committed| Arc::ptr_eq(&committed.0, &lifetime.0))
    }

    /// The generation last assigned, without the endpoint lock: for a caller
    /// that holds the endpoint guard and has seen `conn` present.
    pub(super) fn assigned_connected_generation(&self) -> DiagGen {
        self.conn_gen
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::udp_diagnostics::{
        commit_connected_socket_from, diag_lock, observe_peer_send, synthetic_attempt,
        DeviceUdpDiagnostics, Line, Site, Target,
    };
    use crate::noise::amnezia::AmneziaConfig;
    use crate::noise::Tunn;
    use crate::x25519;
    use rand_core::OsRng;
    use socket2::{Domain, Protocol, Socket, Type};

    fn test_peer() -> Peer {
        let secret = x25519::StaticSecret::random_from_rng(OsRng);
        let peer_public = x25519::PublicKey::from(&x25519::StaticSecret::random_from_rng(OsRng));
        let tunnel = Tunn::new_with_obfuscation(
            secret,
            peer_public,
            None,
            None,
            1,
            None,
            Default::default(),
            AmneziaConfig::default(),
        )
        .unwrap();
        Peer::new(tunnel, 1, None, None)
    }

    /// An *unconnected* UDP socket, which is what makes this deterministic:
    /// `shutdown(2)` on one returns ENOTCONN on every unix.
    ///
    /// This is a stand-in for "shutdown failed", not a claim that production
    /// reaches ENOTCONN by this route -- the production socket is connected. The
    /// property under test is that a failed shutdown does not abort the process,
    /// and any errno demonstrates it.
    fn unconnected_socket() -> Socket {
        Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).unwrap()
    }

    #[test]
    fn a_roam_survives_a_failing_endpoint_shutdown() {
        // `set_endpoint` fires whenever an authenticated peer changes source
        // address, so the trigger is a remote datagram on the ingress path.
        // This used to `unwrap` the shutdown and abort the whole daemon.
        let peer = test_peer();
        peer.endpoint_mut().conn = Some(unconnected_socket());
        peer.endpoint_mut().addr = Some("192.0.2.1:51820".parse().unwrap());

        assert!(
            unconnected_socket().shutdown(Shutdown::Both).is_err(),
            "precondition: shutdown on an unconnected UDP socket must fail, \
             otherwise this test proves nothing"
        );

        peer.set_endpoint("192.0.2.2:51820".parse().unwrap());

        assert_eq!(
            peer.endpoint().addr,
            Some("192.0.2.2:51820".parse().unwrap()),
            "the roam must still be applied"
        );
        assert!(
            peer.endpoint().conn.is_none(),
            "the stale connected socket must be dropped either way"
        );
    }

    #[test]
    fn shutdown_endpoint_survives_a_failing_shutdown() {
        // Same call, reached from connection expiry, removal and port changes.
        let peer = test_peer();
        peer.endpoint_mut().conn = Some(unconnected_socket());

        peer.shutdown_endpoint();

        assert!(peer.endpoint().conn.is_none());
    }

    #[test]
    fn connecting_without_an_endpoint_address_is_an_error_not_a_panic() {
        let peer = test_peer();
        assert!(peer.endpoint().addr.is_none());
        assert!(peer.connect_endpoint(51820, None).is_err());
    }

    /// The upgrade suppression is per endpoint address, in both directions.
    ///
    /// A roam to a different address must rearm the upgrade -- the address is
    /// the whole reason the connect failed. A datagram from the SAME address
    /// must not, because rearming there is the per-datagram retry storm the
    /// suppression exists to stop.
    #[test]
    fn suppression_is_cleared_when_the_endpoint_address_changes() {
        let peer = test_peer();
        peer.set_endpoint("192.0.2.7:51820".parse().unwrap());
        assert!(!peer.upgrade_suppressed());

        assert!(
            peer.suppress_upgrade(),
            "the first suppression reports itself"
        );
        assert!(!peer.suppress_upgrade(), "the second must not log again");

        // Same address: `set_endpoint` runs on every datagram, and rearming
        // here would retry the doomed connect once per datagram.
        peer.set_endpoint("192.0.2.7:51820".parse().unwrap());
        assert!(
            peer.upgrade_suppressed(),
            "a datagram from the same unroutable endpoint must not rearm the \
             upgrade; that is the per-datagram retry storm"
        );

        // A roam: the failure described the old address, not the peer.
        peer.set_endpoint("198.51.100.9:51820".parse().unwrap());
        assert!(
            !peer.upgrade_suppressed(),
            "a roam to a different endpoint must rearm the upgrade"
        );
    }

    /// The AmneziaWG 3.1 UDP window follows the endpoint's *address*: a new
    /// address -- a new port included -- starts it again at the default, and
    /// the same address arriving again leaves it alone. amneziawg-go compares
    /// endpoint objects instead, so a fresh object for the same address resets
    /// it there; that is the behaviour this rules out.
    #[test]
    fn the_udp_window_resets_when_the_endpoint_address_changes_and_only_then() {
        use crate::noise::amnezia::DEFAULT_UDP_WINDOW;
        let peer = test_peer();
        peer.tunnel.set_udp_window(1400);

        peer.set_endpoint("192.0.2.7:51820".parse().unwrap());
        assert_eq!(
            peer.tunnel.udp_window(),
            DEFAULT_UDP_WINDOW,
            "first address"
        );

        peer.tunnel.set_udp_window(1400);
        for _ in 0..3 {
            peer.set_endpoint("192.0.2.7:51820".parse().unwrap());
            assert_eq!(peer.tunnel.udp_window(), 1400, "the same address again");
        }

        peer.set_endpoint("192.0.2.7:51821".parse().unwrap());
        assert_eq!(peer.tunnel.udp_window(), DEFAULT_UDP_WINDOW, "a new port");

        peer.tunnel.set_udp_window(1400);
        peer.set_endpoint("198.51.100.9:51821".parse().unwrap());
        assert_eq!(peer.tunnel.udp_window(), DEFAULT_UDP_WINDOW, "a new host");
    }

    /// Every commit gets its own generation, from the process allocator.
    #[test]
    fn each_connected_commit_gets_a_new_generation() {
        let mut peer = test_peer();
        let gens: Vec<DiagGen> = (0..4)
            .map(|_| peer.assign_connected_generation().0)
            .collect();
        for (i, a) in gens.iter().enumerate() {
            assert!(matches!(a, DiagGen::Tracked(_)));
            for b in &gens[i + 1..] {
                assert_ne!(a, b, "no generation is handed out twice");
            }
        }
        assert_eq!(peer.assigned_connected_generation(), gens[3]);
    }

    /// `connected_generation` names the committed socket, and nothing when
    /// there is none -- before any commit, after a rollback that clears
    /// `conn`, and after a shutdown.
    #[test]
    fn connected_generation_follows_the_committed_socket() {
        let mut peer = test_peer();
        assert_eq!(peer.connected_generation(), None, "nothing committed");
        peer.endpoint_mut().conn = Some(unconnected_socket());
        let (gen, _) = peer.assign_connected_generation();
        assert_eq!(peer.connected_generation(), Some(gen));
        // A refused registration clears `conn` but keeps the assignment.
        peer.endpoint_mut().conn = None;
        assert_eq!(peer.connected_generation(), None);
        assert_eq!(peer.assigned_connected_generation(), gen);
        peer.endpoint_mut().conn = Some(unconnected_socket());
        peer.shutdown_endpoint();
        assert_eq!(peer.connected_generation(), None, "a shutdown retires it");
    }

    /// Identity is the generation, never the descriptor: the same socket
    /// object -- one descriptor number -- committed twice is two identities,
    /// each allowed its own lifecycle ERROR.
    #[test]
    fn m10a_same_descriptor_metadata_under_a_new_generation_is_a_new_identity() {
        let g = diag_lock();
        let env = DeviceUdpDiagnostics::for_tests(&g);
        let alloc = GenAllocator::starting_at(200);
        let mut peer = test_peer();
        peer.endpoint_mut().conn = Some(unconnected_socket());
        let g1 = commit_connected_socket_from(&env, &mut peer, &alloc);
        let fail = |env: &DeviceUdpDiagnostics, peer: &mut Peer, gen: DiagGen| {
            let ebadf = Err(std::io::Error::from_raw_os_error(libc::EBADF));
            let attempt = synthetic_attempt(env, ebadf);
            let target = Target::Connected { gen, to: None };
            let diag = peer.udp_diagnostics_mut();
            observe_peer_send(
                env,
                diag,
                1,
                target,
                Site::TunConnected,
                10,
                &attempt,
                false,
            );
        };
        fail(&env, &mut peer, g1);
        let g2 = commit_connected_socket_from(&env, &mut peer, &alloc);
        assert_ne!(g1, g2, "[M10a] the same descriptor, a new generation");
        env.advance_clock(std::time::Duration::from_secs(60));
        fail(&env, &mut peer, g2);
        assert_eq!(
            env.count(Line::ErrorConnected),
            2,
            "[M10a] one ERROR per generation"
        );
    }

    /// Environment marker naming the child half of the descriptor-exhaustion
    /// test below. Set by the parent, read by the same test function.
    const DUP_EMFILE_CHILD: &str = "BORINGTUN_TEST_DUP_EMFILE_CHILD";

    /// Test name for the re-exec, hoisted so the filter and the function cannot
    /// drift apart silently -- a filter matching nothing exits 0.
    const DUP_EMFILE_TEST: &str =
        "device::peer::tests::a_failed_endpoint_dup_is_an_error_not_a_panic";

    /// A failing `dup(2)` in `connect_endpoint` must return an error, not abort
    /// the daemon.
    ///
    /// Runs the real failure in a *child process*. `RLIMIT_NOFILE` is
    /// process-global and shared by every thread, so lowering it in this binary
    /// would starve every other test's sockets. Unlike epoll's
    /// `max_user_watches` -- machine-wide per-UID, which is why `EventPoll`
    /// injects a fault instead -- this limit *is* forceable in a process of our
    /// own, so nothing here is faked: a real `dup(2)` returns a real EMFILE.
    ///
    /// The child leaves *exactly one* descriptor free, which is the only state
    /// in which the dup is reached at all: under blanket exhaustion the
    /// `Socket::new` above it fails first and `try_clone` never runs. Both
    /// halves of that arithmetic are asserted in the child, so drift fails the
    /// test loudly instead of quietly retargeting it at `Socket::new`.
    #[test]
    fn a_failed_endpoint_dup_is_an_error_not_a_panic() {
        if std::env::var_os(DUP_EMFILE_CHILD).is_some() {
            dup_emfile_child();
            return;
        }

        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "--nocapture",
                "--test-threads=1",
                DUP_EMFILE_TEST,
            ])
            .env(DUP_EMFILE_CHILD, "1")
            .output()
            .expect("failed to re-run the test binary");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);

        assert!(
            out.status.success(),
            "the child aborted instead of returning an error: {:?}
             --- child stdout ---
{}--- child stderr ---
{}",
            out.status,
            stdout,
            stderr
        );
        // A filter matching nothing exits 0, so a successful child is not yet
        // evidence that anything ran. Without this, the test turns into a no-op
        // the moment the name in `DUP_EMFILE_TEST` drifts from the function.
        assert!(
            stdout.contains("1 passed"),
            "the child ran no test -- the filter matched nothing:
{}",
            stdout
        );
    }

    fn dup_emfile_child() {
        use std::os::unix::io::AsRawFd;

        fn nofile(limit: libc::rlim_t) -> libc::rlim_t {
            let mut rlim = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            assert_eq!(
                unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rlim) },
                0,
                "getrlimit"
            );
            let saved = rlim.rlim_cur;
            rlim.rlim_cur = limit;
            assert_eq!(
                unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &rlim) },
                0,
                "setrlimit"
            );
            saved
        }
        fn udp() -> std::io::Result<Socket> {
            Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))
        }

        // Built before the limit drops: key generation is allowed a descriptor.
        let peer = test_peer();
        peer.endpoint_mut().addr = Some("192.0.2.1:51820".parse().unwrap());

        // A little headroom above the lowest free descriptor, so the fill below
        // has something to do whatever this binary already has open.
        let ceiling = udp().unwrap().as_raw_fd() as libc::rlim_t + 8;
        let saved = nofile(ceiling);

        let mut hogs = Vec::new();
        while let Ok(s) = udp() {
            hogs.push(s);
        }
        // Release exactly one. The `socket(2)` inside `connect_endpoint` takes
        // it, and the `dup(2)` that follows has nothing left.
        hogs.pop();

        let first = udp();
        let second = udp();
        let one_free = first.is_ok();
        let only_one = second.is_err();
        drop((first, second));

        let outcome = peer.connect_endpoint(0, None);
        let committed = peer.endpoint().conn.is_some();

        // Restore before asserting, or a failure cannot print itself.
        drop(hogs);
        nofile(saved);

        assert!(
            one_free,
            "precondition: one descriptor must be free, or `Socket::new` fails              first and this test proves nothing about `try_clone`"
        );
        assert!(
            only_one,
            "precondition: only one descriptor may be free, or `try_clone`              succeeds and this test proves nothing"
        );
        match outcome {
            Err(Error::IoError(e)) => assert_eq!(
                e.raw_os_error(),
                Some(libc::EMFILE),
                "expected the dup to fail with EMFILE, got {:?}",
                e
            ),
            other => panic!("expected an EMFILE i/o error, got {:?}", other),
        }
        assert!(
            !committed,
            "a failed upgrade must not leave a connected socket on the endpoint"
        );
    }
}
