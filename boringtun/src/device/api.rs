// Copyright (c) 2019 Cloudflare, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

use super::dev_lock::LockReadGuard;
use super::drop_privileges::get_saved_ids;
use super::{AllowedIP, Device, Error, SocketAddr};
use crate::device::Action;
use crate::noise::amnezia::{AmneziaConfig, AwgTimers, TimerOrderingWarning};
use crate::noise::handshake::ObfuscationRanges;
use crate::noise::normalize_persistent_keepalive_range;
use crate::serialization::KeyBytes;
use crate::x25519;
use hex::encode as encode_hex;
use libc::*;
use std::collections::HashMap;
use std::fs::{create_dir, remove_file};
use std::io::{BufRead, Write};
#[cfg(test)]
use std::io::{BufReader, BufWriter};
use std::net::IpAddr;
use std::os::unix::io::FromRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

#[path = "api_transport.rs"]
mod transport;

const SOCK_DIR: &str = "/var/run/wireguard/";
/// Where `amneziawg-tools` looks for a userspace implementation's UAPI socket.
///
/// `wg` uses `/var/run/wireguard/`, but `awg` is a fork and searches
/// `/var/run/amneziawg/%s.sock` instead, so a socket published only under
/// `SOCK_DIR` is invisible to it -- `awg setconf` fails with "Operation not
/// supported" because it falls back to netlink and finds a TUN device that is
/// not an amneziawg interface. Since AmneziaWG support is the point of this
/// fork, publish in both places rather than choosing.
const AWG_SOCK_DIR: &str = "/var/run/amneziawg/";

/// `<dir>/<name>.sock`, with exactly one separator. Both directories end in
/// `/`, and joining them with another bound `/var/run/wireguard//wg0.sock`:
/// the kernel resolves that, but reports the doubled name as the socket's
/// bound path, so exact-path lookups (`lsof`, `ss -x`, `/proc/net/unix`) and
/// the `awg` symlink's target all carried it.
fn sock_path(dir: &str, name: &str) -> String {
    format!("{}/{}.sock", dir.trim_end_matches('/'), name)
}

/// Parse an AmneziaWG range value: either a bare number (`"1"`) or the
/// inclusive `min-max` form (`"342871004-442871003"`). A bare value is a
/// degenerate range, which is exactly how the kernel module's `mh_genspec`
/// treats it, so existing single-value configs map across unchanged.
///
/// This is the one wire grammar for every AmneziaWG numeric key -- magic
/// headers, the 3.0 tunable timers, `content_padding_addition` and
/// `persistent_keepalive_interval` all arrive in it, because amneziawg-go
/// stores them as `UintRange` and amneziawg-tools renders them with
/// `u16_range_to_string`. One parser, so the accepted grammar cannot differ per
/// key: an earlier revision had two near-identical copies and they had already
/// drifted on inverted ranges.
///
/// An inverted range is rejected, matching both of those implementations
/// (`UintRange::FromString` returns "wrong range specified";
/// `u16_range_from_string` returns false when `hi < lo`).
fn parse_uint_range(val: &str) -> Option<(u32, u32)> {
    let (start, end) = match val.split_once('-') {
        Some((start, end)) => (start.trim().parse().ok()?, end.trim().parse().ok()?),
        None => {
            let v: u32 = val.trim().parse().ok()?;
            (v, v)
        }
    };
    if start > end {
        return None;
    }
    Some((start, end))
}

/// A magic-header tag: [`parse_uint_range`] plus the rejection of 0.
fn parse_tag_range(val: &str) -> Option<(u32, u32)> {
    let (start, end) = parse_uint_range(val)?;
    // Reject 0 rather than accepting it silently. `ObfuscationRanges::new`
    // treats an all-zero range as "unset" and substitutes the vanilla WireGuard
    // message type for that packet kind, so `h1=0` would quietly disable
    // obfuscation instead of using tag 0 -- the opposite of what the operator
    // wrote. Failing the transaction with EINVAL makes that visible.
    if start == 0 {
        return None;
    }
    Some((start, end))
}

/// AmneziaWG values accumulated over one `set=1` transaction.
///
/// They cannot be applied one at a time: `ObfuscationRanges::new` validates all
/// four header ranges together and rejects overlaps, so a partially-applied set
/// could transiently fail validation on a configuration that is valid as a
/// whole. Anything left `None` keeps the device's current value.
#[derive(Default)]
struct AwgParams {
    jc: Option<u16>,
    jmin: Option<u16>,
    jmax: Option<u16>,
    s1: Option<u16>,
    s2: Option<u16>,
    s3: Option<u16>,
    s4: Option<u16>,
    h1: Option<(u32, u32)>,
    h2: Option<(u32, u32)>,
    h3: Option<(u32, u32)>,
    h4: Option<(u32, u32)>,
    header_protection: Option<[u8; 32]>,
    content_padding: Option<(u32, u32)>,
    rekey_after_time: Option<(u32, u32)>,
    rekey_timeout: Option<(u32, u32)>,
    reject_after_time: Option<(u32, u32)>,
    keepalive_timeout: Option<(u32, u32)>,
    max_handshake_attempts: Option<(u32, u32)>,
    random_trailers: Option<bool>,
    disable_cookies: Option<bool>,
    seen: bool,
}

impl AwgParams {
    fn set_size(&mut self, key: &str, val: u16) {
        match key {
            "jc" => self.jc = Some(val),
            "jmin" => self.jmin = Some(val),
            "jmax" => self.jmax = Some(val),
            "s1" => self.s1 = Some(val),
            "s2" => self.s2 = Some(val),
            "s3" => self.s3 = Some(val),
            "s4" => self.s4 = Some(val),
            _ => unreachable!("caller matched the key"),
        }
        self.seen = true;
    }

    fn set_header_protection(&mut self, key: [u8; 32]) {
        self.header_protection = Some(key);
        self.seen = true;
    }

    fn set_content_padding(&mut self, range: (u32, u32)) {
        self.content_padding = Some(range);
        self.seen = true;
    }

    fn set_random_trailers(&mut self, on: bool) {
        self.random_trailers = Some(on);
        self.seen = true;
    }

    fn set_disable_cookies(&mut self, on: bool) {
        self.disable_cookies = Some(on);
        self.seen = true;
    }

    /// Record one tunable-timer range. `false` for a key with no field here.
    ///
    /// Reports the miss rather than panicking on the unmatched arm, unlike its
    /// `set_size`/`set_header` siblings whose key lists have been closed for
    /// years. This list and the `api_set` match arm that routes into it are two
    /// hand-maintained lists on the UAPI parse path, and amneziawg-go has
    /// already added five tunables here, so a sixth is the expected direction
    /// of travel: one added to the caller and forgotten here must fail the
    /// transaction with the same EINVAL an unimplemented key gets, not panic
    /// the API thread on `<newkey>=<anything>`.
    fn set_timer(&mut self, key: &str, range: (u32, u32)) -> bool {
        match key {
            "rekey_after_time" => self.rekey_after_time = Some(range),
            "rekey_timeout" => self.rekey_timeout = Some(range),
            "reject_after_time" => self.reject_after_time = Some(range),
            "keepalive_timeout" => self.keepalive_timeout = Some(range),
            "max_handshake_attempts" => self.max_handshake_attempts = Some(range),
            _ => return false,
        }
        self.seen = true;
        true
    }

    fn set_header(&mut self, key: &str, range: (u32, u32)) {
        match key {
            "h1" => self.h1 = Some(range),
            "h2" => self.h2 = Some(range),
            "h3" => self.h3 = Some(range),
            "h4" => self.h4 = Some(range),
            _ => unreachable!("caller matched the key"),
        }
        self.seen = true;
    }

    /// Apply the accumulated values, merging with whatever the device already
    /// has. A no-op when the transaction carried no AmneziaWG keys, so plain
    /// WireGuard configurations are untouched.
    ///
    /// Returns the timer-ordering warning of the configuration it applied, for
    /// `api_set` to log once the device write lock and its writer intent are
    /// released -- a subscriber that reads the device must not wait on the
    /// lock this runs under. `None` when nothing was applied or the applied
    /// timers are coherent; a refused merge applies nothing and warns nothing.
    fn apply(&self, device: &mut Device) -> Result<Option<TimerOrderingWarning>, i32> {
        if !self.seen {
            return Ok(None);
        }
        // The padding is clamped against the interface MTU. This snapshot is
        // one of three writers keeping it fresh: `Device::new` seeds it at
        // startup, `register_mtu_monitor` pushes a changed MTU once a second
        // (wg-quick sets the MTU *after* `wg setconf`, so a set=1-only
        // snapshot would be stale from the start), and every `set=1` lands
        // here. Saturated rather than truncated: `65536 as u16` is 0, which
        // `content_padding` reads as "no clamp at all" -- fail-open in the one
        // place that must fail closed.
        let mtu = device.mtu.load(Ordering::Relaxed).min(u16::MAX as usize) as u16;
        let (obf, amnezia) = self.merged(device.config.obf, &device.config.amnezia, mtu)?;
        let timer_warning = amnezia.timer_ordering_warning();
        if device.set_obfuscation(obf, amnezia) {
            tracing::info!(message = "AmneziaWG parameters updated");
        }
        Ok(timer_warning)
    }

    /// Merge this transaction over the device's current settings.
    ///
    /// Split out of [`Self::apply`] so the merge can be tested without a
    /// `Device`, which needs a TUN interface and root. The property worth
    /// testing is that protocol imitation *survives* — it has no UAPI key, so it
    /// can only arrive via `DeviceConfig` at startup, and rebuilding rather than
    /// merging here would make any `awg setconf` silently switch camouflage off.
    fn merged(
        &self,
        cur_obf: ObfuscationRanges,
        cur_amnezia: &AmneziaConfig,
        mtu: u16,
    ) -> Result<(ObfuscationRanges, AmneziaConfig), i32> {
        let cur_junk = cur_amnezia.pre_handshake_junk;
        let (h1, h2, h3, h4) = (
            self.h1
                .unwrap_or((cur_obf.h1_init.start, cur_obf.h1_init.end)),
            self.h2
                .unwrap_or((cur_obf.h2_resp.start, cur_obf.h2_resp.end)),
            self.h3
                .unwrap_or((cur_obf.h3_cookie.start, cur_obf.h3_cookie.end)),
            self.h4
                .unwrap_or((cur_obf.h4_data.start, cur_obf.h4_data.end)),
        );

        let obf = ObfuscationRanges::new(h1.0, h1.1, h2.0, h2.1, h3.0, h3.1, h4.0, h4.1)
            .map_err(|_| EINVAL)?;

        // Start from the current value and overwrite only what this transaction
        // carried. Rebuilding with `AmneziaConfig::new` would discard the
        // protocol-imitation settings, which have no UAPI key of their own and
        // therefore can only arrive via `DeviceConfig` at startup -- so any
        // `set=1` mentioning an AmneziaWG key would silently turn imitation off.
        let mut amnezia = cur_amnezia.clone();
        amnezia.init_packet_junk_size = self.s1.unwrap_or(amnezia.init_packet_junk_size);
        amnezia.response_packet_junk_size = self.s2.unwrap_or(amnezia.response_packet_junk_size);
        amnezia.cookie_packet_junk_size = self.s3.unwrap_or(amnezia.cookie_packet_junk_size);
        amnezia.transport_packet_junk_size = self.s4.unwrap_or(amnezia.transport_packet_junk_size);
        let mut amnezia = amnezia.with_pre_handshake_junk(
            self.jc.unwrap_or(cur_junk.packet_count),
            self.jmin.unwrap_or(cur_junk.packet_size_min),
            self.jmax.unwrap_or(cur_junk.packet_size_max),
            cur_junk.packet_delay_ms,
        );
        if let Some(key) = self.header_protection {
            amnezia = amnezia.with_header_protection(key);
        }
        // The range this transaction carried, else whatever is already set, so
        // a later `set=1` that does not mention padding keeps it. The MTU is
        // always refreshed from the interface -- it is not a UAPI value.
        let (pad_lo, pad_hi) = self
            .content_padding
            .unwrap_or(amnezia.content_padding_addition);
        amnezia = amnezia.with_content_padding_addition(pad_lo, pad_hi, mtu);

        let current_trailers = amnezia.random_trailers;
        // RandomTrailers: whatever this transaction said, else whatever is
        // already set. A peer's runtime UDP window is not configuration and is
        // not touched; `set_obfuscation` keeps it, and the sessions.
        amnezia = amnezia.with_random_trailers(self.random_trailers.unwrap_or(current_trailers));

        // DisableCookies: likewise whatever this transaction said, else what
        // is set. Staged with everything else and judged below as part of
        // the finished configuration, never on its own line: that is what
        // makes `disable_cookies=0` ahead of or behind an `s3=` in the same
        // transaction come to the same answer.
        let current_cookies = amnezia.disable_cookies;
        amnezia = amnezia.with_disable_cookies(self.disable_cookies.unwrap_or(current_cookies));

        // Timers: each range this transaction carried, else whatever is
        // already set. `(0, 0)` is amneziawg-go's "unset" -- the built-in
        // constant governs again -- which is also what a reapplied kernel
        // `awg showconf` dump sends, since it prints every unset timer as
        // `=0`.
        let cur = amnezia.timers;
        amnezia = amnezia.with_tunable_timers(AwgTimers {
            rekey_after_time: self.rekey_after_time.unwrap_or(cur.rekey_after_time),
            rekey_timeout: self.rekey_timeout.unwrap_or(cur.rekey_timeout),
            reject_after_time: self.reject_after_time.unwrap_or(cur.reject_after_time),
            keepalive_timeout: self.keepalive_timeout.unwrap_or(cur.keepalive_timeout),
            max_handshake_attempts: self
                .max_handshake_attempts
                .unwrap_or(cur.max_handshake_attempts),
        });

        // Reject sizes that could never emit a valid datagram, before anything
        // is committed. Without this, an oversized S value is accepted here and
        // only shows up later as a tunnel that never completes a handshake.
        if let Err(e) = amnezia.validate() {
            tracing::error!(message = "rejecting AmneziaWG parameters", error = %e);
            return Err(EINVAL);
        }

        // The cookie-reflection question is a warning here, not a refusal.
        // An S3 whose cookie reply would outgrow the packet provoking it is a
        // valid configuration -- the stock amneziawg-install roll produces one
        // about a third of the time, the kernel module and amneziawg-go run it,
        // and a device used as a client is handed S3 by its server exactly as
        // a C-ABI tunnel is. What must never exist is an amplifying *port*,
        // and that is enforced per datagram where cookie replies leave:
        // `reply_policy::cookie_verdict` on this device's ingress and
        // `Tunn::decapsulate`'s emit-site check for every connected peer, each
        // against the actual length of the datagram in hand, with any
        // RandomTrailers suffix drawn only from the room parity leaves. Those
        // guards are the security boundary; this is the operator's advance
        // notice of what they cost -- handshake liveness while overloaded, per
        // violated bound, as the message spells out.
        //
        // Silent while DisableCookies is on -- this end then forms no cookie
        // reply at all -- and asked of the merged result, not of the lines
        // that changed, so a transaction turning cookies back on over such an
        // S3 is applied and warned about in one step. Logged on every `set=1`
        // whose result earns it, and never per packet. It changes nothing in
        // what is applied: the staged configuration below is exactly what the
        // transaction said.
        if let Some(complaint) = amnezia.cookie_amplification_complaint() {
            tracing::warn!(
                message = "AmneziaWG S sizes make cookie replies larger than some packets \
                           that provoke them; to avoid reflection amplification such \
                           replies are suppressed, so handshakes can fail while this \
                           device is under load",
                detail = %complaint
            );
        }

        // Header protection under protocol imitation: `validate` above has
        // already refused the one combination that leaves the masking
        // effectively absent (SIP with a request line in the prefix); STUN and
        // DNS load, and their smaller nonce space is warned about here, once
        // per `set=1` whose merged result earns it -- including a transaction
        // that only sets the key, since imitation arrives at startup.
        amnezia.warn_header_protection_nonce();

        // Timer ranges whose order can expire a session before its renewal
        // are applied exactly as the transaction said. Their WARN is not
        // logged here, under the device write lock: `apply` prepares it from
        // the configuration it applies and `api_set` logs it after the lock
        // is released -- once per `set=1` that applies such a configuration,
        // never per tick or packet.

        Ok((obf, amnezia))
    }
}

/// The attributes of a single `[Peer]` section of a `set=1` transaction.
///
/// Grouped into one struct with a `Default` so that starting a new section is a
/// single assignment. They were previously six separate locals declared outside
/// the parse loop, of which only `allowed_ips` was reset between sections — so
/// every other attribute leaked into the next peer.
#[derive(Default)]
struct PeerSection {
    remove: bool,
    update_only: bool,
    replace_ips: bool,
    endpoint: Option<SocketAddr>,
    keepalive: Option<(u16, u16)>,
    preshared_key: Option<[u8; 32]>,
    allowed_ips: Vec<AllowedIP>,
    /// The section's `pmtu_*` keys, staged like every other attribute.
    #[cfg(target_os = "linux")]
    pmtu: super::pmtu::PmtuUpdate,
}

fn create_sock_dir(dir: &str) {
    let _ = create_dir(dir); // Create the directory if it does not exist

    if let Ok((saved_uid, saved_gid)) = get_saved_ids() {
        unsafe {
            let c_path = std::ffi::CString::new(dir).unwrap();
            // The directory is under the root user, but we want to be able to
            // delete the files there when we exit, so we need to change the owner
            chown(
                c_path.as_bytes_with_nul().as_ptr() as _,
                saved_uid,
                saved_gid,
            );
        }
    }
}

impl Device {
    /// Register the api handler for this Device. The api handler receives stream connections on a Unix socket
    /// with a known path: /var/run/wireguard/{tun_name}.sock.
    ///
    /// The same socket is also published at /var/run/amneziawg/{tun_name}.sock
    /// as a symlink, because `amneziawg-tools` searches that directory rather
    /// than the WireGuard one; without it `awg` cannot see this interface at
    /// all. There is still exactly one socket and one accept loop. If the
    /// symlink cannot be created the handler is registered anyway and a warning
    /// is logged, leaving the device reachable by `wg` but not `awg`.
    pub fn register_api_handler(&mut self) -> Result<(), Error> {
        let name = self.iface.name()?;
        let path = sock_path(SOCK_DIR, &name);

        create_sock_dir(SOCK_DIR);

        let _ = remove_file(&path); // Attempt to remove the socket if already exists

        let api_listener = UnixListener::bind(&path).map_err(Error::ApiSocket)?; // Bind a new socket to the path

        self.cleanup_paths.push(path.clone());

        // Also publish where `awg` looks. A symlink rather than a second
        // listener, so there is exactly one socket and one accept loop; both
        // toolchains then reach the same device. Failure is not fatal -- the
        // daemon still works, just only under `wg`.
        let awg_path = sock_path(AWG_SOCK_DIR, &name);
        create_sock_dir(AWG_SOCK_DIR);
        let _ = remove_file(&awg_path);
        match std::os::unix::fs::symlink(&path, &awg_path) {
            Ok(()) => self.cleanup_paths.push(awg_path),
            Err(e) => tracing::warn!(
                message = "could not publish the UAPI socket for amneziawg-tools; awg will not find this interface",
                path = awg_path.as_str(),
                error = %e
            ),
        }

        transport::register_listener(self, api_listener)?;

        self.register_monitor(path)?;
        self.register_api_signal_handlers()
    }

    pub fn register_api_fd(&mut self, fd: i32) -> Result<(), Error> {
        let io_file = unsafe { UnixStream::from_raw_fd(fd) };

        transport::register_inherited(self, io_file)
    }

    fn register_monitor(&self, path: String) -> Result<(), Error> {
        self.queue.new_periodic_event(
            Box::new(move |d, _| {
                // This is not a very nice hack to detect if the control socket was removed
                // and exiting nicely as a result. We check every 3 seconds in a loop if the
                // file was deleted by stating it.
                // The problem is that on linux inotify can be used quite beautifully to detect
                // deletion, and kqueue EVFILT_VNODE can be used for the same purpose, but that
                // will require introducing new events, for no measurable benefit.
                // TODO: Could this be an issue if we restart the service too quickly?
                let path = std::path::Path::new(&path);
                if !path.exists() {
                    d.trigger_exit();
                    return Action::Exit;
                }

                Action::Continue
            }),
            std::time::Duration::from_millis(1000),
        )?;

        Ok(())
    }

    /// Refresh the interface MTU once a second, on every API path.
    ///
    /// Registered from `Device::new` rather than from `register_api_handler`,
    /// because the `--uapi-fd` path never registers the socket watchdog above
    /// -- parking the MTU refresh inside it froze `device.mtu` (and with it
    /// the content-padding clamp) at the startup snapshot for fd-activated
    /// daemons.
    ///
    /// The content-padding clamp is a *snapshot* in each peer's config
    /// (`content_padding_mtu`), while amneziawg-go reads the live MTU per
    /// packet (`device.tun.mtu.Load()` in RoutineEncryption) -- and wg-quick
    /// sets the MTU *after* `wg setconf`, so the snapshot a `set=1` takes is
    /// stale from the first second in the most common bring-up order. Push the
    /// refreshed value into the configs here. Not via `set_obfuscation`: the
    /// MTU is plumbing, not configuration -- that path is the operator's, and
    /// logs "parameters updated", wrong for a value the operator did not
    /// change. Gated on inequality so the steady
    /// state stays read-only and the write-lock upgrade is paid only when the
    /// MTU actually moved.
    pub(crate) fn register_mtu_monitor(&self) -> Result<(), Error> {
        self.queue.new_periodic_event(
            Box::new(|d, _| {
                #[cfg(test)]
                {
                    if d.hold_mtu.load(Ordering::Relaxed) {
                        return Action::Continue;
                    }
                }

                // An opted-in device refreshes the TUN facts its owners
                // build source feedback from; others read nothing.
                #[cfg(target_os = "linux")]
                if !d.pmtu.owners.is_empty() {
                    d.pmtu.refresh_tun(&d.iface);
                }

                if let Ok(mtu) = d.iface.mtu() {
                    d.mtu.store(mtu, Ordering::Relaxed);

                    // Saturate rather than truncate: `65536 as u16` is 0, and
                    // 0 means "no clamp at all" to `content_padding` -- the
                    // one value whose job is bounding the padding must not
                    // fail open on a large reading.
                    let mtu = mtu.min(u16::MAX as usize) as u16;
                    if d.config.amnezia.content_padding_mtu != mtu {
                        d.try_writeable(
                            |device| device.trigger_yield(),
                            |device| {
                                device.cancel_yield();
                                device.config.amnezia.content_padding_mtu = mtu;
                                #[cfg(target_os = "linux")]
                                let (amnezia, now) =
                                    (device.config.amnezia.clone(), device.pmtu.process.now());
                                for peer in device.peers.values_mut() {
                                    let mut p = peer.lock();
                                    p.tunnel.set_content_padding_mtu(mtu);
                                    #[cfg(target_os = "linux")]
                                    super::pmtu::live_profile(&mut p, &amnezia, now);
                                }
                                #[cfg(target_os = "linux")]
                                device.reap_pmtu_waits();
                            },
                        );
                    }
                }

                Action::Continue
            }),
            std::time::Duration::from_millis(1000),
        )?;

        Ok(())
    }

    fn register_api_signal_handlers(&self) -> Result<(), Error> {
        self.queue
            .new_signal_event(SIGINT, Box::new(move |_, _| Action::Exit))?;

        self.queue
            .new_signal_event(SIGTERM, Box::new(move |_, _| Action::Exit))?;

        Ok(())
    }
}

/// The AmneziaWG interface parameters `get=1` emits, in order.
///
/// Emitted only when they differ from plain WireGuard, so a vanilla device's
/// output is byte-identical to upstream's -- amneziawg-go's `IpcGetOperation`
/// guards each of these on `!IsZero()` the same way. (Not *every* 3.x key:
/// from v3.1.20260812 on, `random_trailers` and `disable_cookies` go through
/// its unguarded `boolf` and are always emitted, as `=0` when off. Here each
/// appears only when on, and the set side reads Go's `=0` as the off it is,
/// so a dump from either implementation reapplies.) (The kernel
/// amneziawg-tools differ: `awg showconf` prints `ContentPaddingAddition = 0`
/// and the five timers unconditionally, which is why the *set* side reads a
/// `=0` from a reapplied config dump as "unset" rather than as a request.)
/// Sizes are `%u`; magic headers and the padding range use the kernel's
/// `mh_genspec` convention -- a bare value when the range is degenerate,
/// `start-end` otherwise. The padding MTU is a runtime clamp, not a UAPI
/// value, so it is never emitted.
///
/// The header-protection key is emitted so a configuration round-trips: `awg
/// showconf` reads this to produce a file that `awg setconf` reapplies, and a
/// key dropped here would come back as a device with header protection
/// silently off -- mutually unreachable with every peer that still has it.
/// Yes, that writes a secret to the UAPI socket. That socket is root-only and
/// already carries `private_key` upstream; this fork does not emit the private
/// key, but that is a deliberate divergence about the *static* key, not a rule
/// that no shared secret may round-trip.
///
/// Split from `api_get` so the emit grammar is reachable from a test --
/// `api_get` itself wants a live `Device`, which wants root and a TUN.
#[allow(unused_must_use)]
fn write_awg_interface_params(
    writer: &mut impl std::io::Write,
    obf: &ObfuscationRanges,
    a: &AmneziaConfig,
) {
    for (key, val) in [
        ("jc", a.pre_handshake_junk.packet_count),
        ("jmin", a.pre_handshake_junk.packet_size_min),
        ("jmax", a.pre_handshake_junk.packet_size_max),
        ("s1", a.init_packet_junk_size),
        ("s2", a.response_packet_junk_size),
        ("s3", a.cookie_packet_junk_size),
        ("s4", a.transport_packet_junk_size),
    ] {
        if val != 0 {
            writeln!(writer, "{}={}", key, val);
        }
    }

    if let Some(key) = a.header_protection_key_hex() {
        writeln!(writer, "header_protection_key={}", key);
    }

    // One renderer for the `mh_genspec` spelling, so the keys sharing the
    // grammar cannot drift apart the way two hand-copies of a parser once
    // did (see `parse_uint_range`'s history). The enclosing function's
    // `allow(unused_must_use)` covers the `writeln!`s here: lint levels are
    // lexically scoped, so a nested item inherits them.
    fn write_range(writer: &mut impl std::io::Write, key: &str, lo: u32, hi: u32) {
        if lo == hi {
            writeln!(writer, "{}={}", key, lo);
        } else {
            writeln!(writer, "{}={}-{}", key, lo, hi);
        }
    }

    let default = ObfuscationRanges::default();
    for (key, range, def) in [
        ("h1", obf.h1_init, default.h1_init),
        ("h2", obf.h2_resp, default.h2_resp),
        ("h3", obf.h3_cookie, default.h3_cookie),
        ("h4", obf.h4_data, default.h4_data),
    ] {
        if range != def {
            write_range(writer, key, range.start, range.end);
        }
    }

    // The padding range and the five tunable timers, when set. amneziawg-go
    // emits each of these only when non-zero (`!IsZero()` in
    // `IpcGetOperation`), so unset stays absent and a vanilla device's output
    // is unchanged. amneziawg-go emits its two v3.1 bool keys
    // *unconditionally* (`random_trailers=0`, `disable_cookies=0`); here both
    // follow every other AmneziaWG key and appear only when set, so a device
    // that never asked for them prints what it always printed. A `=0` on the
    // set side is accepted either way, so a dump from either implementation
    // reapplies.
    let t = &a.timers;
    for (key, range) in [
        ("content_padding_addition", a.content_padding_addition),
        ("rekey_after_time", t.rekey_after_time),
        ("rekey_timeout", t.rekey_timeout),
        ("reject_after_time", t.reject_after_time),
        ("keepalive_timeout", t.keepalive_timeout),
        ("max_handshake_attempts", t.max_handshake_attempts),
    ] {
        if range != (0, 0) {
            write_range(writer, key, range.0, range.1);
        }
    }

    if a.random_trailers {
        writeln!(writer, "random_trailers=1");
    }
    if a.disable_cookies {
        writeln!(writer, "disable_cookies=1");
    }
}

#[allow(unused_must_use)]
fn api_get(writer: &mut impl Write, d: &Device) -> i32 {
    // The transport has already validated the complete get=1 frame.
    if let Some(ref k) = d.key_pair {
        writeln!(writer, "own_public_key={}", encode_hex(k.1.as_bytes()));
    }

    if d.listen_port != 0 {
        writeln!(writer, "listen_port={}", d.listen_port);
    }

    if let Some(fwmark) = d.fwmark {
        writeln!(writer, "fwmark={}", fwmark);
    }

    write_awg_interface_params(writer, &d.config.obf, &d.config.amnezia);

    // Walk the trie once and group by owner. `peers_by_ip` remains the only
    // place prefixes live, but `AllowedIps::iter` materialises the whole
    // index into a VecDeque, so asking it per peer would be O(peers x
    // prefixes) with a fresh allocation each time -- visible on `awg show`
    // for a server with many peers.
    let mut prefixes_by_peer: HashMap<usize, Vec<(IpAddr, u8)>> = HashMap::new();
    for (owner, addr, cidr) in d.peers_by_ip.iter() {
        prefixes_by_peer
            .entry(Arc::as_ptr(owner) as usize)
            .or_default()
            .push((addr, cidr));
    }

    for (k, peer) in d.peers.iter() {
        #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
        let mut p = peer.lock();
        writeln!(writer, "public_key={}", encode_hex(k.as_bytes()));

        if let Some(ref key) = p.preshared_key() {
            writeln!(writer, "preshared_key={}", encode_hex(key));
        }

        if let Some(keepalive) = keepalive_interval_value(p.persistent_keepalive_range()) {
            writeln!(writer, "persistent_keepalive_interval={}", keepalive);
        }

        if let Some(ref addr) = p.endpoint().addr {
            writeln!(writer, "endpoint={}", addr);
        }

        for (ip, cidr) in prefixes_by_peer
            .get(&(Arc::as_ptr(peer) as usize))
            .map_or(&[][..], Vec::as_slice)
        {
            writeln!(writer, "allowed_ip={}/{}", ip, cidr);
        }

        // `last_handshake_time_*` is an absolute wall-clock timestamp in the
        // UAPI, not an age -- `wg`/`awg` subtract it from the current time to
        // render "N seconds ago". Reporting the elapsed duration instead made
        // every peer read as roughly 56 years stale, so any health check or
        // management UI treating a stale handshake as "peer down" saw every
        // peer as permanently dead. Verified against the kernel module, which
        // reports the epoch timestamp here.
        if let Some(elapsed) = p.time_since_last_handshake() {
            if let Ok(now) = SystemTime::now().duration_since(UNIX_EPOCH) {
                let handshake_at = now.saturating_sub(elapsed);
                writeln!(writer, "last_handshake_time_sec={}", handshake_at.as_secs());
                writeln!(
                    writer,
                    "last_handshake_time_nsec={}",
                    handshake_at.subsec_nanos()
                );
            }
        }

        let (_, tx_bytes, rx_bytes, ..) = p.tunnel.stats();

        writeln!(writer, "rx_bytes={}", rx_bytes);
        writeln!(writer, "tx_bytes={}", tx_bytes);

        // Only a peer explicitly opted in has PMTU status; an untouched
        // default peer's output is unchanged.
        #[cfg(target_os = "linux")]
        if p.pmtu.is_some() {
            super::pmtu::write_status(&mut p, d.pmtu.process.now(), writer);
        } else if let Some(e) = d.pmtu.inert.lock().get(k.as_bytes()) {
            // A disabled peer's validated echo, stored inert (D-SEL3).
            super::pmtu::write_inert(e, writer);
        }
    }
    0
}

/// The `set=1` status for a device operation that failed: the OS errno the
/// error carries -- positive, like every other status here -- or EIO when it
/// carries none. Every `listen_port=` and `fwmark=` failure used to be
/// EADDRINUSE, claiming a port collision for a refused SO_MARK or an
/// exhausted descriptor table alike.
fn device_errno(e: &Error) -> i32 {
    match e.raw_os_error() {
        Some(errno) if errno > 0 => errno,
        _ => {
            // No errno to hand back, so the detail goes to the log instead.
            tracing::error!(message = "device operation failed", error = ?e);
            EIO
        }
    }
}

fn api_set(reader: &mut impl BufRead, d: &mut LockReadGuard<Device>) -> i32 {
    // The timer-ordering warning of the AmneziaWG configuration this
    // transaction applies, logged only after `try_writeable` has released the
    // device write lock and lowered its writer intent: a logging subscriber
    // that reads the device would otherwise wait on this transaction, and
    // with it every device worker. It belongs to the configuration actually
    // applied -- including one a later peer section's error does not roll
    // back (the parser applies sections as it reads them) -- so it is logged
    // whatever errno the transaction ends with; a refused merge applies
    // nothing and leaves it empty.
    let mut timer_warning = None;
    let status = d.try_writeable(
        |device| device.trigger_yield(),
        |device| {
            device.cancel_yield();

            let mut cmd = String::new();
            // AmneziaWG keys are validated as a set (`ObfuscationRanges::new`
            // rejects overlapping H ranges), so they are accumulated across the
            // transaction and applied at whichever exit point comes first --
            // including before delegating to a peer section, since peers
            // snapshot the device's settings when they are created.
            let mut awg = AwgParams::default();

            while reader.read_line(&mut cmd).is_ok() {
                cmd.pop(); // remove newline if any
                if cmd.is_empty() {
                    match awg.apply(device) {
                        Ok(warning) => {
                            timer_warning = warning;
                            return 0; // Done
                        }
                        Err(code) => return code,
                    }
                }
                {
                    // Split on the *first* `=` only. Values may legitimately
                    // contain one: `KeyBytes` accepts base64 as well as hex, and
                    // a base64-encoded 32-byte key is 44 characters ending in
                    // `=` padding, which `split('=')` would turn into three
                    // fields and reject as EPROTO.
                    let parsed_cmd: Vec<&str> = cmd.splitn(2, '=').collect();
                    if parsed_cmd.len() != 2 {
                        return EPROTO;
                    }

                    let (key, val) = (parsed_cmd[0], parsed_cmd[1]);

                    match key {
                        "private_key" => match val.parse::<KeyBytes>() {
                            Ok(key_bytes) => {
                                device.set_key(x25519::StaticSecret::from(key_bytes.0))
                            }
                            Err(_) => return EINVAL,
                        },
                        "listen_port" => match val.parse::<u16>() {
                            Ok(port) => match device.open_listen_socket(port) {
                                Ok(()) => {}
                                Err(e) => return device_errno(&e),
                            },
                            Err(_) => return EINVAL,
                        },
                        #[cfg(any(
                            target_os = "android",
                            target_os = "fuchsia",
                            target_os = "linux"
                        ))]
                        "fwmark" => match val.parse::<u32>() {
                            Ok(mark) => match device.set_fwmark(mark) {
                                Ok(()) => {}
                                Err(e) => return device_errno(&e),
                            },
                            Err(_) => return EINVAL,
                        },
                        "replace_peers" => match val.parse::<bool>() {
                            Ok(true) => device.clear_peers(),
                            Ok(false) => {}
                            Err(_) => return EINVAL,
                        },
                        "public_key" => match val.parse::<KeyBytes>() {
                            // Indicates a new peer section
                            Ok(key_bytes) => {
                                // Apply before the first peer is built: peers
                                // snapshot the device's AmneziaWG settings.
                                // Applied now, so warned about even if a peer
                                // line below fails the transaction.
                                match awg.apply(device) {
                                    Ok(warning) => timer_warning = warning,
                                    Err(code) => return code,
                                }
                                return api_set_peer(
                                    reader,
                                    device,
                                    x25519::PublicKey::from(key_bytes.0),
                                );
                            }
                            Err(_) => return EINVAL,
                        },
                        // AmneziaWG device keys. Sizes are `%u`; magic headers
                        // are `%s` and may be a bare value or a `start-end`
                        // range, matching amneziawg-tools' wire format.
                        "jc" | "jmin" | "jmax" | "s1" | "s2" | "s3" | "s4" => {
                            match val.parse::<u16>() {
                                Ok(v) => awg.set_size(key, v),
                                Err(_) => return EINVAL,
                            }
                        }
                        "h1" | "h2" | "h3" | "h4" => match parse_tag_range(val) {
                            Some(range) => awg.set_header(key, range),
                            None => return EINVAL,
                        },
                        // AmneziaWG 3.0 content padding: a `(lo, hi)` range of
                        // zero bytes appended per transport packet. Implemented,
                        // so it is applied rather than warned about.
                        "content_padding_addition" => match parse_uint_range(val) {
                            Some(range) => awg.set_content_padding(range),
                            None => return EINVAL,
                        },
                        // AmneziaWG 3.1 RandomTrailers, applied for real. The
                        // spellings are `strconv.ParseBool`'s, because that is
                        // what amneziawg-go parses it with; anything else fails
                        // the transaction before anything staged is applied.
                        "random_trailers" => match parse_go_bool(val) {
                            Some(on) => awg.set_random_trailers(on),
                            None => return EINVAL,
                        },
                        // AmneziaWG 3.1 DisableCookies, applied for real and
                        // parsed the same way. Staged: whether the result is
                        // acceptable -- cookies back on over an amplifying S3
                        // is not -- is decided in `merged`, for the whole
                        // transaction at once.
                        "disable_cookies" => match parse_go_bool(val) {
                            Some(on) => awg.set_disable_cookies(on),
                            None => return EINVAL,
                        },
                        // AWG 2.0 signature packets. A responder only has to
                        // tolerate these; accept and ignore rather than failing
                        // the whole transaction on a config that carries them.
                        "i1" | "i2" | "i3" | "i4" | "i5" => {}
                        // Both ends must carry the same key: it is not negotiated
                        // and there is no in-band signal, so a mismatch is a
                        // tunnel that never forms rather than one that degrades.
                        // An all-zero key means off, matching amneziawg-go.
                        "header_protection_key" => match val.parse::<KeyBytes>() {
                            Ok(key_bytes) => awg.set_header_protection(key_bytes.0),
                            Err(_) => return EINVAL,
                        },
                        // AmneziaWG 3.0 tunable timers, applied for real. The
                        // kernel module's `awg showconf` prints every unset
                        // timer as `=0`, so `(0, 0)` must mean -- and in
                        // `merged` does mean -- "back to the built-in
                        // constant". The floors live in
                        // `AmneziaConfig::validate`, reached through `merged`,
                        // so a violation fails the transaction with EINVAL and
                        // a log line naming the numbers.
                        "rekey_after_time"
                        | "rekey_timeout"
                        | "reject_after_time"
                        | "keepalive_timeout"
                        | "max_handshake_attempts" => match parse_uint_range(val) {
                            // A key routed here that `set_timer` does not store
                            // fails the transaction rather than panicking the
                            // API thread -- see `set_timer`.
                            Some(range) => {
                                if !awg.set_timer(key, range) {
                                    return EINVAL;
                                }
                            }
                            None => return EINVAL,
                        },
                        // Every AmneziaWG device key amneziawg-go v3.1 emits is
                        // implemented above; anything else fails the
                        // transaction.
                        _ => return EINVAL,
                    }
                }
                cmd.clear();
            }

            0
        },
    );
    let status = status.unwrap_or(EIO);
    // Both the write lock and the writer intent are released here; only this
    // thread's ordinary read guard remains, which other readers share.
    if let Some(warning) = timer_warning {
        warning.emit();
    }
    status
}

/// A boolean in exactly the spellings Go's `strconv.ParseBool` accepts, which
/// is what amneziawg-go parses its v3.1 bool keys -- `random_trailers` and
/// `disable_cookies` -- with, so every value a peer can legally send is one of
/// these twelve, and nothing else is. Narrower would not merely ignore a
/// value: an unrecognised one is EINVAL, which aborts the whole `set=1` and
/// every peer section after it. (Both tools that generate these lines
/// normalise to `0`/`1` first; the rest are for hand-written `set=1`.)
fn parse_go_bool(val: &str) -> Option<bool> {
    match val {
        "0" | "f" | "F" | "false" | "FALSE" | "False" => Some(false),
        "1" | "t" | "T" | "true" | "TRUE" | "True" => Some(true),
        _ => None,
    }
}

/// A peer's `persistent_keepalive_interval`, in seconds, as normalized
/// inclusive bounds; `(0, 0)` is off.
///
/// amneziawg-go stores this as a `UintRange` and re-picks within it each time
/// authenticated traffic rearms the keepalive, so a v3 config may carry
/// `25-35` rather than a bare `25`. This build does the same: the range is
/// kept and `Timers` draws from it per rearm.
///
/// Normalized by [`normalize_persistent_keepalive_range`], WireSock's policy
/// for the edges: both bounds saturate at the 65535 s a peer stores, and
/// unequal bounds draw at least 1 s, because `Timers` reads `(0, 0)` as off
/// and `0-30` taken literally would switch keepalives *off* for a peer that
/// asked for them. amneziawg-go treats `0-30` as on too (`UintRange::IsZero`
/// tests the whole packed range). A bare `0` still means off, as in vanilla
/// WireGuard.
///
/// Capped, not refused: amneziawg-go parses both ends as u32
/// (`UintRange::FromString` uses `ParseUint(_, 10, 32)`) and accepts a bare
/// `70000`, so refusing it would abort the whole `set=1` mid-stream, after
/// `replace_peers` may already have cleared the peer table, over the
/// difference between two intervals far past any NAT mapping lifetime. The u32
/// ceiling and an inverted range are still refusals, the same ones
/// amneziawg-go makes, so the two accept the same configuration lines.
///
/// Note this accepts surrounding whitespace where the previous `parse::<u16>()`
/// did not; no tool emits it, and the shared range parser has to trim for the
/// `min - max` form anyway.
fn parse_keepalive_interval(val: &str) -> Option<(u16, u16)> {
    let (lo, hi) = parse_uint_range(val)?;
    let applied = normalize_persistent_keepalive_range(lo, hi)?;
    if (u32::from(applied.0), u32::from(applied.1)) != (lo, hi) {
        // Report the bounds applied, not a description of how they were
        // chosen: a field carrying the numbers cannot drift from the
        // arithmetic the way a sentence about it can. Silence would be worse:
        // the operator's interval quietly replaced, invisible until someone
        // diffs `get=1` against the config that produced it.
        tracing::warn!(
            message = "the keepalive interval is outside what this build applies;                        it is normalized",
            requested_low = lo,
            requested_high = hi,
            applied_low = applied.0,
            applied_high = applied.1
        );
    }
    Some(applied)
}

/// A peer's configured keepalive bounds as `get=1` reports them, the way
/// amneziawg-go's `UintRange::ToString` prints them -- `n` or `lo-hi` -- and
/// never the interval last drawn; `None` (the line omitted) when off.
fn keepalive_interval_value(range: Option<(u16, u16)>) -> Option<String> {
    match range? {
        (lo, hi) if lo == hi => Some(lo.to_string()),
        (lo, hi) => Some(format!("{}-{}", lo, hi)),
    }
}

/// Apply one accumulated `[Peer]` section.
///
/// `update_only` means "do not create this peer if it does not exist", and the
/// whole section is discarded when it does not -- which is what amneziawg-go
/// does too (it swaps in a dummy peer and drops every remaining line of the
/// block). `Device::update_peer` has no existence check of its own, so without
/// this a stale section from a management plane would re-create a peer that was
/// deliberately revoked, reinstalling its allowed-IPs into `peers_by_ip` and
/// returning success.
fn commit_peer(
    d: &mut Device,
    public_key: x25519::PublicKey,
    sec: &PeerSection,
) -> Result<(), i32> {
    if sec.update_only && !d.peers.contains_key(&public_key) {
        tracing::debug!(
            message = "update_only: no such peer, section ignored",
            peer = encode_hex(public_key.as_bytes()).as_str()
        );
        return Ok(());
    }
    // Every fallible PMTU step -- validation, owner construction, the first
    // opt-in's qualified sockets -- happens before the section changes the
    // peer, so a refused PMTU key leaves the section's peer as it was.
    #[cfg(target_os = "linux")]
    let plan = if sec.remove {
        super::pmtu::Plan::Keep
    } else {
        match d.pmtu_prepare(
            &public_key,
            &sec.pmtu,
            sec.endpoint,
            sec.keepalive,
            sec.preshared_key,
            sec.replace_ips,
            &sec.allowed_ips,
        ) {
            Ok(plan) => plan,
            Err(e) => {
                tracing::error!(
                    message = "refused a peer's DPLPMTUD settings; the section is not applied",
                    peer = encode_hex(public_key.as_bytes()).as_str(),
                    error = ?e
                );
                return Err(EINVAL);
            }
        }
    };
    if let Err(e) = d.update_peer(
        public_key,
        sec.remove,
        sec.replace_ips,
        sec.endpoint,
        sec.allowed_ips.as_slice(),
        sec.keepalive,
        sec.preshared_key,
    ) {
        tracing::error!(
            message = "failed to apply peer",
            peer = encode_hex(public_key.as_bytes()).as_str(),
            error = ?e
        );
        return Err(EIO);
    }
    #[cfg(target_os = "linux")]
    {
        if sec.remove {
            d.pmtu.inert.lock().remove(public_key.as_bytes());
        }
        d.pmtu_apply(&public_key, plan);
        // Any section can move a prefix away from an echo target's peer.
        d.pmtu_recheck_routes();
    }
    Ok(())
}

/// Overwrite a UAPI line that carried a secret and give its buffer back empty.
#[cfg(target_os = "linux")]
fn wipe_line(line: &mut String) {
    use zeroize::Zeroize;
    let mut bytes = std::mem::take(line).into_bytes();
    bytes.as_mut_slice().zeroize();
    bytes.clear();
    // Empty, so valid UTF-8; keeps the capacity.
    *line = String::from_utf8(bytes).unwrap_or_default();
}

fn api_set_peer(reader: &mut impl BufRead, d: &mut Device, pub_key: x25519::PublicKey) -> i32 {
    // Room for the longest secret line, so reading one never leaves a copy in
    // a buffer that grew.
    let mut cmd = String::with_capacity(256);

    let mut public_key = pub_key;
    let mut sec = PeerSection::default();
    while reader.read_line(&mut cmd).is_ok() {
        cmd.pop(); // remove newline if any
        if cmd.is_empty() {
            if let Err(code) = commit_peer(d, public_key, &sec) {
                return code;
            }
            return 0; // Done
        }
        // The responder secret (stage 7.R): decoded into its own wiped
        // storage, then the line is overwritten, accepted or not. The socket's
        // read buffer is not covered (contract section 8.7).
        #[cfg(target_os = "linux")]
        if let Some((super::pmtu::SECRET_KEY, val)) = cmd.split_once('=') {
            let staged = sec.pmtu.parse(super::pmtu::SECRET_KEY, val);
            wipe_line(&mut cmd);
            match staged {
                Some(Ok(())) => continue,
                _ => return EINVAL,
            }
        }
        {
            let parsed_cmd: Vec<&str> = cmd.splitn(2, '=').collect();
            if parsed_cmd.len() != 2 {
                return EPROTO;
            }
            let (key, val) = (parsed_cmd[0], parsed_cmd[1]);
            match key {
                "remove" => match val.parse::<bool>() {
                    Ok(true) => sec.remove = true,
                    Ok(false) => sec.remove = false,
                    Err(_) => return EINVAL,
                },
                "preshared_key" => match val.parse::<KeyBytes>() {
                    Ok(key_bytes) => sec.preshared_key = Some(key_bytes.0),
                    Err(_) => return EINVAL,
                },
                "endpoint" => match val.parse::<SocketAddr>() {
                    Ok(addr) => sec.endpoint = Some(addr),
                    Err(_) => return EINVAL,
                },
                "persistent_keepalive_interval" => match parse_keepalive_interval(val) {
                    Some(interval) => sec.keepalive = Some(interval),
                    None => return EINVAL,
                },
                "replace_allowed_ips" => match val.parse::<bool>() {
                    Ok(true) => sec.replace_ips = true,
                    Ok(false) => sec.replace_ips = false,
                    Err(_) => return EINVAL,
                },
                // A leading `-` is wireguard-go's remove-one-prefix form, which
                // this build does not implement. `AllowedIP::from_str` already
                // rejects it -- an IP address cannot start with `-` -- so the
                // arm below returns EINVAL either way and this one changes no
                // behaviour; it exists only to name the reason in the log,
                // because the errno alone cannot distinguish an unimplemented
                // verb from a malformed prefix.
                //
                // Note what the refusal does and does not buy: it does *not*
                // keep the prefix from staying routable. EINVAL returns before
                // `update_peer`, so the peer keeps every allowed-IP it already
                // had, including the one being revoked -- exactly as if the line
                // had been ignored. What it buys is that the operator's
                // revocation is reported as failed instead of as applied.
                // `replace_allowed_ips=true`, which is what `awg setconf` emits,
                // is supported and does express a revocation.
                "allowed_ip" if val.starts_with('-') => {
                    tracing::error!(
                        message = "removing a single allowed_ip is not implemented; the \
                                   prefix is unchanged and the request fails here; \
                                   anything this request already applied is not rolled back",
                        prefix = &val[1..]
                    );
                    return EINVAL;
                }
                "allowed_ip" => match val.parse::<AllowedIP>() {
                    Ok(ip) => sec.allowed_ips.push(ip),
                    Err(_) => return EINVAL,
                },
                "public_key" => {
                    // Indicates a new peer section. Commit changes for current peer, and continue to next peer
                    if let Err(code) = commit_peer(d, public_key, &sec) {
                        return code;
                    }
                    // Each `[Peer]` block is independent, matching the kernel's
                    // nested-attribute model. Reset every attribute, not just
                    // allowed_ips: carrying `remove` would delete the next peer,
                    // and carrying `preshared_key` would overwrite its key.
                    sec = PeerSection::default();
                    match val.parse::<KeyBytes>() {
                        Ok(key_bytes) => public_key = key_bytes.0.into(),
                        Err(_) => return EINVAL,
                    }
                }
                "protocol_version" => match val.parse::<u32>() {
                    Ok(1) => {} // Only version 1 is legal
                    _ => return EINVAL,
                },
                // "apply this section only if the peer already exists". Neither
                // `wg` nor `awg` has a CLI flag for it; it comes from clients
                // driving the UAPI directly (wgctrl's `PeerConfig.UpdateOnly`,
                // the wireguard-apple/android tunnel libraries) -- that is,
                // from the automated add/revoke control planes where creating a
                // peer that was deliberately revoked matters most. Honoured in
                // `commit_peer` rather than ignored, for that reason.
                //
                // amneziawg-go also rejects any value but "true".
                "update_only" => {
                    if val != "true" {
                        return EINVAL;
                    }
                    sec.update_only = true;
                }
                // Additive, per-peer DPLPMTUD opt-in keys (Linux Device).
                // An invalid value fails the transaction before this
                // section changes anything, like every other key.
                #[cfg(target_os = "linux")]
                k if k.starts_with("pmtu_") => match sec.pmtu.parse(k, val) {
                    Some(Ok(())) => {}
                    _ => return EINVAL,
                },
                _ => return EINVAL,
            }
        }
        cmd.clear();
    }
    0
}

#[cfg(test)]
#[path = "api_transport_tests.rs"]
mod transport_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uapi_socket_paths_have_a_single_separator() {
        assert_eq!(sock_path(SOCK_DIR, "wg0"), "/var/run/wireguard/wg0.sock");
        assert_eq!(
            sock_path(AWG_SOCK_DIR, "wg0"),
            "/var/run/amneziawg/wg0.sock"
        );
        // Whether or not the directory carries its trailing separator.
        assert_eq!(
            sock_path("/var/run/wireguard", "utun7"),
            "/var/run/wireguard/utun7.sock"
        );
    }

    /// The line that carried a secret is overwritten in place and given back
    /// empty, with its buffer.
    #[test]
    #[cfg(target_os = "linux")]
    fn a_secret_line_is_wiped() {
        let mut line = String::with_capacity(256);
        line.push_str("pmtu_secondary_secret=");
        line.push_str(&"ab".repeat(32));
        let (len, at, cap) = (line.len(), line.as_ptr(), line.capacity());
        assert!(len <= 256, "a valid line fits the reserved buffer");
        wipe_line(&mut line);
        assert!(line.is_empty());
        assert_eq!((line.as_ptr(), line.capacity()), (at, cap));
        // The same buffer, still allocated and initialized up to `len`.
        let bytes = unsafe { std::slice::from_raw_parts(line.as_ptr(), len) };
        assert!(bytes.iter().all(|b| *b == 0));
    }

    fn os(errno: i32) -> std::io::Error {
        std::io::Error::from_raw_os_error(errno)
    }

    /// A device failure reaches `set=1` as the errno it carries, exactly --
    /// including errnos that share an `ErrorKind` (EPERM and EACCES are both
    /// PermissionDenied), so the mapping cannot go through the kind.
    #[test]
    fn a_device_failure_reports_its_own_errno() {
        for errno in [
            EPERM,
            EACCES,
            EADDRINUSE,
            EADDRNOTAVAIL,
            EMFILE,
            ENFILE,
            ENOMEM,
            ENOBUFS,
            ENOSPC,
            EINVAL,
            EBADF,
        ] {
            assert_eq!(device_errno(&Error::IoError(os(errno))), errno);
            assert_eq!(device_errno(&Error::EventQueue(os(errno))), errno);
        }
        assert_eq!(device_errno(&Error::Socket(os(EMFILE))), EMFILE);
        assert_eq!(device_errno(&Error::FCntl(os(EBADF))), EBADF);
    }

    /// A failure with no errno to carry is EIO: never 0, which would report
    /// success, never negative, and not the EADDRINUSE every failure used to
    /// be.
    #[test]
    fn a_device_failure_without_an_errno_is_eio() {
        let no_errno = [
            Error::IoError(std::io::Error::other("listener has no inet address")),
            Error::IoError(os(0)),
            Error::Bind("bind".to_owned()),
            Error::SetSockOpt("setsockopt".to_owned()),
            Error::PeerSetup("peer".to_owned()),
            Error::InvalidTunnelName,
        ];
        for e in &no_errno {
            assert_eq!(device_errno(e), EIO, "{:?}", e);
        }
    }

    /// Protocol imitation survives a `set=1` that carries AmneziaWG keys.
    ///
    /// It has no UAPI key of its own — `awg showconf` drops keys it does not
    /// know, so a value set that way would not round-trip — which makes startup
    /// configuration the only way in. If `merged` rebuilt the config instead of
    /// merging over it, every `awg setconf` would silently switch camouflage off
    /// and nothing would say so.
    ///
    /// The comment at the merge site asserted this; nothing tested it. A
    /// cross-module claim in prose is exactly the thing that drifts.
    #[test]
    fn a_set_transaction_preserves_protocol_imitation() {
        use crate::noise::amnezia::{
            AmneziaImitation, AmneziaImitationBrowser, AmneziaImitationProtocol,
        };

        let current = AmneziaConfig::new(1, 1, 1, 1).with_protocol_imitation_browser(
            AmneziaImitationProtocol::Quic,
            Some("example.com".to_owned()),
            AmneziaImitationBrowser::Firefox,
        );
        let expected_imitation = AmneziaImitation::new(
            AmneziaImitationProtocol::Quic,
            Some("example.com".to_owned()),
            AmneziaImitationBrowser::Firefox,
        );

        // A transaction that touches only the S sizes, as `awg setconf` does.
        let mut params = AwgParams::default();
        params.set_size("s1", 120);
        params.set_size("s2", 130);
        // 64 + 1 = 65 <= 92 + 130, so the untouched S3 keeps this clear of the
        // reflection complaint; see the test below, which is the one that
        // exercises it here.

        let (_, merged) = params
            .merged(ObfuscationRanges::default(), &current, 1420)
            .expect("valid parameters");

        assert_eq!(
            merged.imitation, expected_imitation,
            "the S sizes were updated but imitation must be carried over intact"
        );
        assert_eq!(merged.init_packet_junk_size, 120, "s1 applied");
        assert_eq!(merged.response_packet_junk_size, 130, "s2 applied");
        // And the keys the transaction did not mention keep their old values.
        assert_eq!(merged.cookie_packet_junk_size, 1, "s3 untouched");
        assert_eq!(merged.transport_packet_junk_size, 1, "s4 untouched");
    }

    /// The `set=1` door accepts what the C constructor accepts, and warns the
    /// same way.
    ///
    /// `new_tunnel_with_awg_params` builds S1=65/S2=86/S3=120 deliberately: S3
    /// is symmetric and interface-wide, so whoever dials a server is handed it
    /// and cannot lower it without losing the ability to parse that server's
    /// cookie replies -- and a device is exactly as often that client. Neither
    /// door is the reflection guard: `reply_policy::cookie_verdict` and
    /// `Tunn::decapsulate` suppress, per datagram, any cookie reply larger than
    /// the datagram that provoked it (pinned end to end by the privileged
    /// `an_amplification_prone_profile_loads_and_its_cookie_replies_never_amplify`).
    /// So both doors now load it and warn; the divergence `wireguard_ffi.h`
    /// used to state is gone.
    ///
    /// Distinguishes "complaint exists" from "configuration rejected": the
    /// complaint is still there, the transaction still succeeds, and the
    /// parity profile beside it earns no complaint at all.
    #[test]
    fn a_set_transaction_accepts_and_warns_on_the_s3_the_ffi_constructor_accepts() {
        let mut params = AwgParams::default();
        params.set_size("s1", 65);
        params.set_size("s2", 86);
        params.set_size("s3", 120);

        let (_, loaded) = params
            .merged(
                ObfuscationRanges::default(),
                &AmneziaConfig::default(),
                1420,
            )
            .expect("an amplification-prone S3 must load, as it does through the C constructor");
        assert_eq!(
            (
                loaded.init_packet_junk_size,
                loaded.response_packet_junk_size,
                loaded.cookie_packet_junk_size
            ),
            (65, 86, 120),
            "and load as staged"
        );
        assert!(
            loaded.cookie_amplification_complaint().is_some(),
            "64 + 120 > 92 + 86: still diagnosed, only no longer refused"
        );

        // Parity: loads, and nothing to complain about.
        let mut parity = AwgParams::default();
        parity.set_size("s1", 65);
        parity.set_size("s2", 86);
        parity.set_size("s3", 114);
        let (_, clean) = parity
            .merged(
                ObfuscationRanges::default(),
                &AmneziaConfig::default(),
                1420,
            )
            .expect("64 + 114 == 92 + 86 is parity, not amplification");
        assert_eq!(clean.cookie_amplification_complaint(), None);
    }

    #[test]
    fn parse_uint_range_accepts_both_forms_and_rejects_an_inverted_one() {
        // amneziawg-go's UintRange accepts a bare value or `min-max`.
        assert_eq!(parse_uint_range("120"), Some((120, 120)));
        assert_eq!(parse_uint_range(" 120 "), Some((120, 120)));
        assert_eq!(parse_uint_range("100-140"), Some((100, 140)));
        assert_eq!(parse_uint_range(" 100 - 140 "), Some((100, 140)));
        assert_eq!(parse_uint_range("notanumber"), None);
        assert_eq!(parse_uint_range(""), None);
        // Inverted is a hard error in both amneziawg-go (`UintRange::FromString`
        // -> "wrong range specified") and amneziawg-tools
        // (`u16_range_from_string` returns false when hi < lo). Rejecting it in
        // the one shared parser is what keeps the answer from depending on which
        // key it arrived under: it used to abort the transaction on
        // persistent_keepalive_interval and merely warn on reject_after_time.
        assert_eq!(parse_uint_range("140-100"), None, "inverted range");
        // Unlike parse_tag_range, zero is a legal value here -- it is how a
        // peer says "unset" for the 3.0 tunables.
        assert_eq!(parse_uint_range("0"), Some((0, 0)));
        assert_eq!(parse_uint_range("0-5"), Some((0, 5)));
    }

    /// The five tunable timers through a `set=1` merge: each range reaches the
    /// config, an unmentioned key keeps its old value, `(0, 0)` clears back to
    /// unset, and the floors fail the transaction with EINVAL.
    ///
    /// `(0, 0)` clearing is an interop requirement, not a courtesy: the kernel
    /// module's `awg showconf` prints every unset timer as `=0`, so a
    /// reapplied dump sends the zeros verbatim.
    #[test]
    fn tunable_timers_over_the_uapi_apply_and_round_trip() {
        let current = AmneziaConfig::default();

        // Two keys set, three left alone.
        let mut set = AwgParams::default();
        set.set_timer("rekey_after_time", (30, 40));
        set.set_timer("reject_after_time", (60, 80));
        let (_, cfg) = set
            .merged(ObfuscationRanges::default(), &current, 1420)
            .expect("a coherent tuning is valid");
        assert_eq!(cfg.timers.rekey_after_time, (30, 40));
        assert_eq!(cfg.timers.reject_after_time, (60, 80));
        assert_eq!(cfg.timers.rekey_timeout, (0, 0), "unmentioned stays unset");

        // A later transaction that does not mention timers keeps them.
        let mut untouched = AwgParams::default();
        untouched.set_size("s1", 120);
        let (_, kept) = untouched
            .merged(ObfuscationRanges::default(), &cfg, 1420)
            .expect("valid");
        assert_eq!(kept.timers.rekey_after_time, (30, 40), "must survive");

        // `(0, 0)` clears one key and leaves the other. Clearing reject is the
        // direction the floors allow: its 180-second default satisfies every
        // ordering.
        let mut clear = AwgParams::default();
        clear.set_timer("reject_after_time", (0, 0));
        let (_, cleared) = clear
            .merged(ObfuscationRanges::default(), &kept, 1420)
            .expect("valid");
        assert_eq!(cleared.timers.reject_after_time, (0, 0), "must clear");
        assert_eq!(cleared.timers.rekey_after_time, (30, 40), "must remain");

        // The reverse clear resurrects rekey_after_time's 120-second default,
        // under which the kept 60-80 reject can discard keys before the rekey
        // replacing them completes. Since WRS-225 that is a warning, not a
        // refusal: the merge applies exactly what was sent, whether the
        // ordering became unfavourable by clearing or by setting.
        let mut bad_clear = AwgParams::default();
        bad_clear.set_timer("rekey_after_time", (0, 0));
        let (_, unfavourable) = bad_clear
            .merged(ObfuscationRanges::default(), &kept, 1420)
            .expect("an unfavourable ordering loads");
        assert_eq!(unfavourable.timers.rekey_after_time, (0, 0));
        assert_eq!(unfavourable.timers.reject_after_time, (60, 80));
        assert!(unfavourable.timer_ordering_complaint().is_some());

        let mut low = AwgParams::default();
        low.set_timer("reject_after_time", (60, 80));
        let (_, low) = low
            .merged(ObfuscationRanges::default(), &current, 1420)
            .expect("reject 60 under default rekey_after 120 + rekey_timeout 5 loads");
        assert_eq!(low.timers.reject_after_time, (60, 80));
        assert!(low.timer_ordering_complaint().is_some());

        // A zero inside a set range is a zero-second timer, not "unset".
        let mut zero = AwgParams::default();
        zero.set_timer("rekey_timeout", (0, 5));
        assert_eq!(
            zero.merged(ObfuscationRanges::default(), &current, 1420)
                .err(),
            Some(EINVAL),
            "a range containing 0 must be refused"
        );

        // Every key the `api_set` arm routes into `set_timer` must have a field
        // there. These are two hand-maintained lists on the UAPI parse path,
        // and this is what stops them drifting: a sixth tunable added to the
        // caller and forgotten in `set_timer` fails the transaction with the
        // EINVAL an unimplemented key gets, rather than panicking the API
        // thread on `<newkey>=<anything>`.
        let mut routed = AwgParams::default();
        for key in [
            "rekey_after_time",
            "rekey_timeout",
            "reject_after_time",
            "keepalive_timeout",
            "max_handshake_attempts",
        ] {
            assert!(
                routed.set_timer(key, (30, 30)),
                "{} is routed into the timer arm but `set_timer` has no field for it",
                key
            );
        }
        assert!(
            !routed.set_timer("some_future_tunable", (30, 30)),
            "an unmapped key must be reported, not panic and not silently ignored"
        );

        // ...and each key must reach its *own* field. Presence alone is a weak
        // claim: wiring `keepalive_timeout` to `self.rekey_timeout` keeps every
        // assertion above green while `awg set keepalive_timeout=3` silently
        // retunes the handshake retransmission interval instead. One key at a
        // time, each checked against a config where only that field moved.
        for (key, pick) in [
            (
                "rekey_after_time",
                (|t: &AwgTimers| t.rekey_after_time) as fn(&AwgTimers) -> (u32, u32),
            ),
            ("rekey_timeout", |t: &AwgTimers| t.rekey_timeout),
            ("reject_after_time", |t: &AwgTimers| t.reject_after_time),
            ("keepalive_timeout", |t: &AwgTimers| t.keepalive_timeout),
            ("max_handshake_attempts", |t: &AwgTimers| {
                t.max_handshake_attempts
            }),
        ] {
            // `reject_after_time` carries the ordering floors, so it gets a
            // value that clears them; every other key is free to be small.
            let want = if key == "reject_after_time" {
                (700, 900)
            } else {
                (7, 9)
            };
            let mut one = AwgParams::default();
            assert!(one.set_timer(key, want));
            // A permissive base so the floors cannot mask the assertion.
            let base = AmneziaConfig::default().with_tunable_timers(AwgTimers {
                reject_after_time: (900, 900),
                ..AwgTimers::default()
            });
            let (_, cfg) = one
                .merged(ObfuscationRanges::default(), &base, 1420)
                .unwrap_or_else(|e| panic!("{} merge failed: {}", key, e));
            assert_eq!(
                pick(&cfg.timers),
                want,
                "{} did not reach its own field",
                key
            );
            for (other, other_pick) in [
                (
                    "rekey_after_time",
                    (|t: &AwgTimers| t.rekey_after_time) as fn(&AwgTimers) -> (u32, u32),
                ),
                ("rekey_timeout", |t: &AwgTimers| t.rekey_timeout),
                ("keepalive_timeout", |t: &AwgTimers| t.keepalive_timeout),
                ("max_handshake_attempts", |t: &AwgTimers| {
                    t.max_handshake_attempts
                }),
            ] {
                if other != key {
                    assert_eq!(
                        other_pick(&cfg.timers),
                        (0, 0),
                        "setting {} also moved {}",
                        key,
                        other
                    );
                }
            }
        }
    }

    /// `content_padding_addition` through a `set=1` merge applies the range and
    /// the MTU, survives a merge that does not mention it, and clears on `(0,0)`.
    ///
    /// Pins the `set_content_padding` -> `merged` -> `content_padding_mtu`
    /// path: the range reaches the config, the MTU passed to `merged` is
    /// stored, and a later merge that does not mention padding keeps the range
    /// while refreshing the MTU. The `get=1` emit side is pinned separately by
    /// `the_get_emit_grammar_stays_byte_identical_for_a_vanilla_device`.
    #[test]
    fn content_padding_over_the_uapi_applies_and_round_trips() {
        let current = AmneziaConfig::default();

        // A range plus an MTU -> both land on the config.
        let mut set = AwgParams::default();
        set.set_content_padding((8, 24));
        let (_, cfg) = set
            .merged(ObfuscationRanges::default(), &current, 1280)
            .expect("a padding range is valid");
        assert_eq!(cfg.content_padding_addition, (8, 24));
        assert_eq!(cfg.content_padding_mtu, 1280);

        // A later transaction that does not mention padding keeps the range,
        // and refreshes the MTU from whatever the interface now reports.
        let mut untouched = AwgParams::default();
        untouched.set_size("s1", 120);
        let (_, kept) = untouched
            .merged(ObfuscationRanges::default(), &cfg, 1400)
            .expect("valid");
        assert_eq!(kept.content_padding_addition, (8, 24), "range must survive");
        assert_eq!(kept.content_padding_mtu, 1400, "MTU must refresh");

        // (0, 0) clears it.
        let mut cleared = AwgParams::default();
        cleared.set_content_padding((0, 0));
        let (_, off) = cleared
            .merged(ObfuscationRanges::default(), &cfg, 1400)
            .expect("valid");
        assert_eq!(off.content_padding_addition, (0, 0), "must clear to unset");
    }

    /// `random_trailers` over the UAPI: every `strconv.ParseBool` spelling and
    /// nothing else, applied by a merge, kept by a merge that does not mention
    /// it, cleared by an explicit false, and emitted as `random_trailers=1`
    /// only while on -- so a `get=1` dump reapplies to the same configuration.
    #[test]
    fn random_trailers_over_the_uapi_applies_and_round_trips() {
        for val in ["1", "t", "T", "true", "TRUE", "True"] {
            assert_eq!(parse_go_bool(val), Some(true), "{}", val);
        }
        for val in ["0", "f", "F", "false", "FALSE", "False"] {
            assert_eq!(parse_go_bool(val), Some(false), "{}", val);
        }
        for val in ["2", "yes", "on", "", " 1", "tRuE"] {
            assert_eq!(
                parse_go_bool(val),
                None,
                "{:?} must fail the transaction",
                val
            );
        }

        // The MTU is what every merge refreshes it to, so it is not a change.
        let current =
            AmneziaConfig::new(52, 108, 136, 148).with_content_padding_addition(0, 0, 1420);
        let mut on = AwgParams::default();
        on.set_random_trailers(true);
        let (_, cfg) = on
            .merged(ObfuscationRanges::default(), &current, 1420)
            .expect("valid");
        assert!(cfg.random_trailers);
        assert_eq!(
            cfg.clone().with_random_trailers(false),
            current,
            "nothing else moved"
        );

        let mut untouched = AwgParams::default();
        untouched.set_size("s1", 60);
        let (_, kept) = untouched
            .merged(ObfuscationRanges::default(), &cfg, 1420)
            .expect("valid");
        assert!(kept.random_trailers, "omitted means unchanged");

        let mut off = AwgParams::default();
        off.set_random_trailers(false);
        let (_, cleared) = off
            .merged(ObfuscationRanges::default(), &cfg, 1420)
            .expect("valid");
        assert!(!cleared.random_trailers, "an explicit false clears it");

        // The emit side, and back.
        let emit = |a: &AmneziaConfig| {
            let mut out = Vec::new();
            write_awg_interface_params(&mut out, &ObfuscationRanges::default(), a);
            String::from_utf8(out).expect("utf8")
        };
        assert!(emit(&cfg).contains("random_trailers=1\n"), "{}", emit(&cfg));
        assert!(
            !emit(&cleared).contains("random_trailers"),
            "{}",
            emit(&cleared)
        );
        let line = emit(&cfg)
            .lines()
            .find(|l| l.starts_with("random_trailers="))
            .map(|l| l["random_trailers=".len()..].to_owned())
            .unwrap();
        let mut reapplied = AwgParams::default();
        reapplied.set_random_trailers(parse_go_bool(&line).unwrap());
        let (_, again) = reapplied
            .merged(ObfuscationRanges::default(), &current, 1420)
            .expect("valid");
        assert_eq!(again, cfg);
    }

    /// `disable_cookies` over the UAPI: the `strconv.ParseBool` spellings
    /// `random_trailers` takes, applied by a merge, kept by a merge that does
    /// not mention it, cleared by an explicit false, and emitted as
    /// `disable_cookies=1` only while on -- so a `get=1` dump reapplies. It
    /// moves nothing else, RandomTrailers included.
    #[test]
    fn disable_cookies_over_the_uapi_applies_and_round_trips() {
        let current = AmneziaConfig::new(52, 108, 136, 148)
            .with_random_trailers(true)
            .with_content_padding_addition(0, 0, 1420);
        let mut on = AwgParams::default();
        on.set_disable_cookies(parse_go_bool("true").unwrap());
        let (_, cfg) = on
            .merged(ObfuscationRanges::default(), &current, 1420)
            .expect("valid");
        assert!(cfg.disable_cookies);
        assert!(cfg.random_trailers, "RandomTrailers is its own key");
        assert_eq!(
            cfg.clone().with_disable_cookies(false),
            current,
            "nothing else moved"
        );

        let mut untouched = AwgParams::default();
        untouched.set_size("s1", 60);
        let (_, kept) = untouched
            .merged(ObfuscationRanges::default(), &cfg, 1420)
            .expect("valid");
        assert!(kept.disable_cookies, "omitted means unchanged");

        let mut trailers_off = AwgParams::default();
        trailers_off.set_random_trailers(false);
        let (_, kept) = trailers_off
            .merged(ObfuscationRanges::default(), &cfg, 1420)
            .expect("valid");
        assert!(kept.disable_cookies && !kept.random_trailers);

        let mut off = AwgParams::default();
        off.set_disable_cookies(parse_go_bool("0").unwrap());
        let (_, cleared) = off
            .merged(ObfuscationRanges::default(), &cfg, 1420)
            .expect("valid");
        assert!(!cleared.disable_cookies, "an explicit false clears it");

        let emit = |a: &AmneziaConfig| {
            let mut out = Vec::new();
            write_awg_interface_params(&mut out, &ObfuscationRanges::default(), a);
            String::from_utf8(out).expect("utf8")
        };
        assert!(emit(&cfg).contains("disable_cookies=1\n"), "{}", emit(&cfg));
        assert!(
            !emit(&cleared).contains("disable_cookies"),
            "{}",
            emit(&cleared)
        );
        let line = emit(&cfg)
            .lines()
            .find(|l| l.starts_with("disable_cookies="))
            .map(|l| l["disable_cookies=".len()..].to_owned())
            .unwrap();
        let mut reapplied = AwgParams::default();
        reapplied.set_disable_cookies(parse_go_bool(&line).unwrap());
        let (_, again) = reapplied
            .merged(ObfuscationRanges::default(), &current, 1420)
            .expect("valid");
        assert_eq!(again, cfg);

        // amneziawg-go's dump carries `disable_cookies=0` unconditionally; it
        // reads as the off it is.
        let mut go_dump = AwgParams::default();
        go_dump.set_disable_cookies(parse_go_bool("0").unwrap());
        let (_, from_go) = go_dump
            .merged(ObfuscationRanges::default(), &current, 1420)
            .expect("valid");
        assert_eq!(from_go, current);
    }

    /// Turning cookies back on over an amplification-prone S3 is applied, in
    /// one step, with nothing else disturbed.
    ///
    /// The complaint is judged on the configuration a transaction would leave
    /// and only ever warns: the per-datagram guards are what keep a cookie
    /// reply from outgrowing its request, whatever the configuration. So
    /// re-enabling cookies over such an S3 yields exactly the staged result --
    /// cookies on, every other field as it was -- and raising S3 into that
    /// range with cookies on does too. What still fails the transaction is
    /// universal invalidity, with cookies on or off.
    #[test]
    fn cookies_can_be_turned_back_on_over_an_amplification_prone_s3() {
        let obf = ObfuscationRanges::default();
        // S1 = S2 = S4 = 12 (the header-protection nonce minimum), S3 = 100: a
        // 164-byte cookie reply to a 160-byte initiation and a 104-byte
        // response.
        let amplifying = AmneziaConfig::new(12, 12, 100, 12)
            .with_content_padding_addition(0, 0, 1420)
            .with_random_trailers(true)
            .with_header_protection([0x5a; 32]);
        let dc_on = amplifying.clone().with_disable_cookies(true);
        assert_eq!(dc_on.cookie_amplification_complaint(), None);

        // Re-enable alone: applied. The result is the old configuration with
        // exactly one field changed -- the complaint changes nothing staged.
        let mut reenable = AwgParams::default();
        reenable.set_disable_cookies(false);
        let (merged_obf, reenabled) = reenable
            .merged(obf, &dc_on, 1420)
            .expect("an amplification-prone S3 must not block re-enabling cookies");
        assert_eq!(merged_obf, obf);
        assert!(
            !reenabled.disable_cookies,
            "cookies must actually be back on"
        );
        assert_eq!(
            reenabled, amplifying,
            "nothing but DisableCookies may change: S sizes, header protection, \
             RandomTrailers and padding stay as staged"
        );
        assert!(
            reenabled.cookie_amplification_complaint().is_some(),
            "and it is still diagnosed -- accepted is not the same as unreported"
        );

        // An unrelated key over the same device: cookies stay off.
        let mut unrelated = AwgParams::default();
        unrelated.set_random_trailers(false);
        let (_, still_off) = unrelated.merged(obf, &dc_on, 1420).expect("valid");
        assert!(still_off.disable_cookies);

        // S3 raised into the amplification-prone range: accepted with cookies
        // off and with them on alike.
        let safe = AmneziaConfig::new(0, 0, 20, 0).with_content_padding_addition(0, 0, 1420);
        let mut raise = AwgParams::default();
        raise.set_size("s3", 100);
        for base in [safe.clone().with_disable_cookies(true), safe.clone()] {
            let (_, raised) = raise
                .merged(obf, &base, 1420)
                .expect("an amplification-prone S3 loads, cookies on or off");
            assert_eq!(raised.cookie_packet_junk_size, 100);
            assert_eq!(raised.disable_cookies, base.disable_cookies);
        }

        // One transaction touching both is judged once, on the result,
        // whatever order its lines came in.
        let mut both = AwgParams::default();
        both.set_size("s3", 100);
        both.set_disable_cookies(false);
        let (_, both_applied) = both.merged(obf, &dc_on, 1420).expect("valid");
        assert!(!both_applied.disable_cookies);
        let mut both_reordered = AwgParams::default();
        both_reordered.set_disable_cookies(false);
        both_reordered.set_size("s3", 100);
        assert_eq!(
            both_reordered.merged(obf, &dc_on, 1420),
            Ok((obf, both_applied))
        );

        // Universal validity does not relax, with cookies on or off: an S3
        // that cannot frame a cookie reply still fails the transaction. This
        // is the guard against turning *every* refusal into a warning.
        let mut unframable = AwgParams::default();
        unframable.set_size("s3", u16::MAX);
        assert_eq!(unframable.merged(obf, &dc_on, 1420), Err(EINVAL));
        assert_eq!(unframable.merged(obf, &safe, 1420), Err(EINVAL));
        let mut unframable_reenable = AwgParams::default();
        unframable_reenable.set_size("s3", u16::MAX);
        unframable_reenable.set_disable_cookies(false);
        assert_eq!(unframable_reenable.merged(obf, &dc_on, 1420), Err(EINVAL));
    }

    /// Accepting an amplification-prone profile is not silent: `merged` logs
    /// the complaint at WARN, once per application, and only while cookies are
    /// on.
    ///
    /// Having stopped refusing, the WARN is the whole operator-visible signal
    /// at `set=1`, so it is pinned the way the C door's is
    /// (`ffi::tests::an_amplifying_s3_warns_and_leaves_the_error_slot_empty`):
    /// deleting the `warn!` must turn this red. Three applications share one
    /// subscriber scope -- the stock profile with cookies on, the same with
    /// DisableCookies on, and a parity profile -- and exactly one warning may
    /// result, so the silent two are proved against a capture that demonstrably
    /// works. The bounded retry is the C door's, for the same reason: tracing's
    /// process-global interest cache can drop an event under test churn, which
    /// can only lose a warning, never invent one.
    #[test]
    fn an_amplification_prone_set_warns_with_the_complaint_and_only_then() {
        let _serialized = crate::tracing_test_lock();
        use std::sync::{Arc, Mutex as StdMutex};
        use tracing::field::{Field, Visit};
        use tracing::Subscriber;
        use tracing_subscriber::layer::{Context, Layer};
        use tracing_subscriber::prelude::*;

        #[derive(Default)]
        struct Captured {
            level: String,
            message: String,
            detail: String,
        }
        impl Visit for Captured {
            fn record_str(&mut self, field: &Field, value: &str) {
                match field.name() {
                    "message" => self.message = value.to_owned(),
                    "detail" => self.detail = value.to_owned(),
                    _ => {}
                }
            }
            fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
                let slot = match field.name() {
                    "message" => &mut self.message,
                    "detail" => &mut self.detail,
                    _ => return,
                };
                if slot.is_empty() {
                    *slot = format!("{:?}", value);
                }
            }
        }
        struct Capture(Arc<StdMutex<Vec<Captured>>>);
        impl<S: Subscriber> Layer<S> for Capture {
            fn on_event(&self, event: &tracing::Event<'_>, _: Context<'_, S>) {
                let mut c = Captured {
                    level: event.metadata().level().to_string(),
                    ..Default::default()
                };
                event.record(&mut c);
                self.0.lock().unwrap().push(c);
            }
        }

        let apply = |s2: u16, s3: u16, disable_cookies: bool| {
            let mut p = AwgParams::default();
            p.set_size("s1", 136);
            p.set_size("s2", s2);
            p.set_size("s3", s3);
            p.set_size("s4", 16);
            p.set_disable_cookies(disable_cookies);
            p.merged(
                ObfuscationRanges::default(),
                &AmneziaConfig::default(),
                1420,
            )
            .expect("every one of these loads")
        };
        let run = || -> Vec<Captured> {
            let events: Arc<StdMutex<Vec<Captured>>> = Arc::new(StdMutex::new(Vec::new()));
            {
                let subscriber = tracing_subscriber::registry().with(Capture(Arc::clone(&events)));
                tracing::subscriber::with_default(subscriber, || {
                    apply(59, 149, false); // stock, cookies on: warns
                    apply(59, 149, true); // stock, cookies off: silent
                    apply(59, 87, false); // parity: silent
                });
            }
            let captured = std::mem::take(&mut *events.lock().unwrap());
            captured
        };

        let mut captured = Vec::new();
        for attempt in 0..5 {
            if attempt > 0 {
                tracing::callsite::rebuild_interest_cache();
            }
            captured = run();
            if captured
                .iter()
                .any(|c| c.detail.contains("makes a cookie reply"))
            {
                break;
            }
        }
        let complaints: Vec<&Captured> = captured
            .iter()
            .filter(|c| c.detail.contains("makes a cookie reply"))
            .collect();
        assert_eq!(
            complaints.len(),
            1,
            "exactly the cookies-on stock application warns; captured: {:?}",
            captured
                .iter()
                .map(|c| (&c.level, &c.message, &c.detail))
                .collect::<Vec<_>>()
        );
        let warned = complaints[0];
        assert_eq!(
            warned.level, "WARN",
            "a warning, not an error: nothing was rejected"
        );
        assert!(
            warned.message.contains("suppressed") && warned.message.contains("reflection"),
            "the message says replies are suppressed, not sent: {}",
            warned.message
        );
        assert!(
            warned.detail.contains("S2 = 59") && warned.detail.contains("151"),
            "and carries the arithmetic: {}",
            warned.detail
        );
        assert!(
            !captured.iter().any(|c| c.level == "ERROR"),
            "no rejection may be logged for a configuration that loads"
        );
    }

    /// The stock amneziawg-install profile loads with cookies on, and the
    /// complaint boundaries it sits beside are still diagnosed exactly --
    /// diagnosed, not refused.
    ///
    /// S1 = 136, S2 = 59, S3 = 149, S4 = 16 is what the installer generated for
    /// the live Raspberry Pi run: a 213-byte cookie reply against a 151-byte
    /// response and a 284-byte initiation. The kernel module runs it; this
    /// device used to fail the whole `set=1` with EINVAL unless DisableCookies
    /// was on, which removed the cookie defence altogether. The boundaries are
    /// the ones the complaint advises: S3 = 87 is parity against the 151-byte
    /// response, 88 one byte over; with S3 = 149, S2 = 121 is parity and 120
    /// one under. Every one of them now loads; the complaint alone tells them
    /// apart.
    #[test]
    fn the_stock_installer_profile_and_its_complaint_boundaries_load_with_cookies_on() {
        let stock_obf = ObfuscationRanges::new(
            21806348, 121806347, 880390969, 980390968, 1131164401, 1231164400, 1662290386,
            1762290385,
        )
        .expect("the installer's H ranges are disjoint");
        let stock = |s1: u16, s2: u16, s3: u16| {
            let mut p = AwgParams::default();
            for (k, v) in [
                ("jc", 4),
                ("jmin", 50),
                ("jmax", 1000),
                ("s1", s1),
                ("s2", s2),
            ] {
                p.set_size(k, v);
            }
            p.set_size("s3", s3);
            p.set_size("s4", 16);
            p.set_header("h1", (21806348, 121806347));
            p.set_header("h2", (880390969, 980390968));
            p.set_header("h3", (1131164401, 1231164400));
            p.set_header("h4", (1662290386, 1762290385));
            p.set_header_protection([0x42; 32]);
            p.set_content_padding((10, 100));
            p.set_random_trailers(true);
            p.set_disable_cookies(false);
            p
        };

        let (obf, loaded) = stock(136, 59, 149)
            .merged(
                ObfuscationRanges::default(),
                &AmneziaConfig::default(),
                1420,
            )
            .expect("the stock installer profile must load with DisableCookies off");
        assert_eq!(obf, stock_obf);
        assert_eq!(
            (
                loaded.init_packet_junk_size,
                loaded.response_packet_junk_size,
                loaded.cookie_packet_junk_size,
                loaded.transport_packet_junk_size,
            ),
            (136, 59, 149, 16)
        );
        assert!(!loaded.disable_cookies && loaded.random_trailers);
        assert!(loaded.header_protection_enabled());
        assert!(
            loaded
                .cookie_amplification_complaint()
                .is_some_and(|c| c.contains("handshake response (151 bytes)")),
            "loaded, and diagnosed on the response bound"
        );

        // (s2, s3, complaint expected). Each is loaded; the complaint decides
        // nothing about that.
        for (s2, s3, complains) in [
            (59, 87, false),
            (59, 88, true),
            (121, 149, false),
            (120, 149, true),
        ] {
            let (_, cfg) = stock(136, s2, s3)
                .merged(
                    ObfuscationRanges::default(),
                    &AmneziaConfig::default(),
                    1420,
                )
                .unwrap_or_else(|e| panic!("S2={} S3={}: must load, got errno {}", s2, s3, e));
            assert_eq!(
                cfg.cookie_amplification_complaint().is_some(),
                complains,
                "S2={} S3={}: 64 + S3 vs 92 + S2 = {} vs {}",
                s2,
                s3,
                64 + s3 as usize,
                92 + s2 as usize
            );
        }
    }

    /// The `get=1` emit grammar, pinned against a plain buffer.
    ///
    /// The emit half of the feature previously had no coverage at all -- the
    /// merge test's doc admitted it. Two claims carry the interop story: a
    /// vanilla device emits *nothing* (its `get=1` output stays byte-identical
    /// to upstream boringtun, however much runtime state -- the learned MTU --
    /// it carries), and a configured one emits each key in the one spelling
    /// its tools reapply: bare value when the range is degenerate, `lo-hi`
    /// otherwise, absent when unset (amneziawg-go's `IpcGetOperation` omits
    /// every zero 3.0 tunable; the kernel tools print them at `=0` and our set
    /// side reads that back as unset).
    #[test]
    fn the_get_emit_grammar_stays_byte_identical_for_a_vanilla_device() {
        // Vanilla with a learned MTU: nothing at all.
        let mut out = Vec::new();
        let vanilla = AmneziaConfig::default().with_content_padding_addition(0, 0, 1420);
        write_awg_interface_params(&mut out, &ObfuscationRanges::default(), &vanilla);
        assert!(
            out.is_empty(),
            "a vanilla device's get=1 output grew: {:?}",
            String::from_utf8_lossy(&out)
        );

        // A configured device: sizes as %u, ranges in mh_genspec spelling.
        let mut out = Vec::new();
        let obf = ObfuscationRanges::new(
            169887817, 269887816, 390382747, 890382746, 1033691040, 1033691040, 1526332224,
            2026332223,
        )
        .expect("valid ranges");
        let cfg = AmneziaConfig::new(120, 130, 110, 80)
            .with_header_protection([0xab; 32])
            .with_content_padding_addition(8, 24, 1420);
        write_awg_interface_params(&mut out, &obf, &cfg);
        let text = String::from_utf8(out).expect("utf8");
        for line in [
            "s1=120\n",
            "s2=130\n",
            "s3=110\n",
            "s4=80\n",
            &format!("header_protection_key={}\n", "ab".repeat(32)),
            "h1=169887817-269887816\n",
            // A degenerate range is a bare value, matching `mh_genspec` and
            // amneziawg-go's `UintRange.ToString`.
            "h3=1033691040\n",
            "content_padding_addition=8-24\n",
        ] {
            assert!(text.contains(line), "missing {:?} in:\n{}", line, text);
        }
        assert!(
            !text.contains("content_padding_mtu"),
            "the MTU is a runtime clamp, not a UAPI value:\n{}",
            text
        );

        // A degenerate padding range is a bare value too, never `16-16`.
        let mut out = Vec::new();
        let cfg = AmneziaConfig::default().with_content_padding_addition(16, 16, 0);
        write_awg_interface_params(&mut out, &ObfuscationRanges::default(), &cfg);
        let text = String::from_utf8(out).expect("utf8");
        assert!(text.contains("content_padding_addition=16\n"), "{}", text);
        assert!(!text.contains("16-16"), "{}", text);

        // Set timers emit in the same grammar; unset ones stay absent, and so
        // do the two bool keys amneziawg-go v3.1 emits unconditionally --
        // each appears only when on -- so a vanilla device's output does not
        // grow.
        let mut out = Vec::new();
        let cfg = AmneziaConfig::default().with_tunable_timers(AwgTimers {
            rekey_after_time: (30, 40),
            reject_after_time: (60, 60),
            ..AwgTimers::default()
        });
        write_awg_interface_params(&mut out, &ObfuscationRanges::default(), &cfg);
        let text = String::from_utf8(out).expect("utf8");
        assert!(text.contains("rekey_after_time=30-40\n"), "{}", text);
        assert!(text.contains("reject_after_time=60\n"), "{}", text);
        for absent in [
            "rekey_timeout",
            "keepalive_timeout",
            "max_handshake_attempts",
            "random_trailers",
            "disable_cookies",
        ] {
            assert!(
                !text.contains(absent),
                "{} leaked into get=1:\n{}",
                absent,
                text
            );
        }
    }

    /// An all-zero header-protection key means "off", not "reject".
    ///
    /// amneziawg-go accepts the key -- its `FromHex` is a length-checked hex
    /// decode with no zero test -- and then builds no cipher from it, so a peer
    /// sending 32 zero bytes has protection off and interoperates with a build
    /// that has it off too. Refusing the line would abort the whole `set=1`
    /// transaction mid-stream over a configuration that asks nothing of us.
    ///
    /// It is also the only way to turn protection off over UAPI, since `set=1`
    /// is seeded from the live device and an omitted key preserves the old one.
    /// So this pins two things at once: the zero key parses, and the merge that
    /// applies it leaves protection disabled rather than storing a "key" that
    /// masks with an all-zero keystream.
    #[test]
    fn a_zeroed_header_protection_key_means_off_not_a_key() {
        let current = AmneziaConfig::default();

        // A live key needs every junk size at or above `NONCE_SIZE`, because
        // the nonce is read out of the junk prefix. The default sizes are below
        // it, so a live key must be configured together with them.
        let mut live = AwgParams::default();
        live.set_size("s1", 16);
        live.set_size("s2", 16);
        live.set_size("s3", 16);
        live.set_size("s4", 16);
        live.set_header_protection([0xab; 32]);
        let (_, with_key) = live
            .merged(ObfuscationRanges::default(), &current, 1420)
            .expect("a live key with junk sizes >= NONCE_SIZE is valid");
        assert!(
            with_key.header_protection_enabled(),
            "precondition: a live key must enable protection, or the zero case \
             below proves nothing"
        );

        // The zero key carries no junk sizes at all, and is still accepted --
        // the nonce requirement applies only when protection is on, which is
        // also why amneziawg-go's UAPI skips that check for a zero key. If the
        // zero key were treated as set, this would fail the merge with EINVAL.
        let mut zeroed = AwgParams::default();
        zeroed.set_header_protection([0u8; 32]);
        let (_, merged) = zeroed
            .merged(ObfuscationRanges::default(), &current, 1420)
            .expect("an all-zero key does not require junk sizes");
        assert!(
            !merged.header_protection_enabled(),
            "32 zero bytes is amneziawg-go's 'off', not a key"
        );

        // And it clears a key the device already had -- the UAPI's only way to
        // turn protection off, since an omitted key preserves the old value.
        let (_, cleared) = zeroed
            .merged(ObfuscationRanges::default(), &with_key, 1420)
            .expect("an all-zero key does not require junk sizes");
        assert!(
            !cleared.header_protection_enabled(),
            "an all-zero key must clear a live one, not be ignored as 'unset'"
        );
    }

    /// The warning must report the bounds it applied, not describe them, and
    /// only when they differ from the request. Since WRS-225 a range is
    /// applied as a range -- amneziawg-go re-picks inside it, and so does
    /// `Timers` -- so `25-35` is applied verbatim and silently; the parent
    /// narrowed it to 25 with a "not implemented" warning.
    #[test]
    fn the_keepalive_warning_reports_the_interval_it_applied() {
        let _serialized = crate::tracing_test_lock();
        use std::sync::{Arc, Mutex};
        use tracing::field::{Field, Visit};
        use tracing::Subscriber;
        use tracing_subscriber::layer::{Context, Layer};
        use tracing_subscriber::prelude::*;

        #[derive(Default)]
        struct Captured {
            message: String,
            applied_low: Option<u64>,
            applied_high: Option<u64>,
        }

        impl Visit for Captured {
            fn record_u64(&mut self, field: &Field, value: u64) {
                match field.name() {
                    "applied_low" => self.applied_low = Some(value),
                    "applied_high" => self.applied_high = Some(value),
                    _ => {}
                }
            }
            fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
                if field.name() == "message" {
                    self.message = format!("{:?}", value);
                }
            }
        }

        struct Capture(Arc<Mutex<Vec<Captured>>>);
        impl<S: Subscriber> Layer<S> for Capture {
            fn on_event(&self, event: &tracing::Event<'_>, _: Context<'_, S>) {
                let mut c = Captured::default();
                event.record(&mut c);
                self.0.lock().unwrap().push(c);
            }
        }

        let capture = |val: &str| {
            let events = Arc::new(Mutex::new(Vec::new()));
            let subscriber = tracing_subscriber::registry().with(Capture(Arc::clone(&events)));
            let applied =
                tracing::subscriber::with_default(subscriber, || parse_keepalive_interval(val));
            let captured = std::mem::take(&mut *events.lock().unwrap());
            (applied, captured)
        };

        // (the value as it arrives over the UAPI, the bounds applied, the
        // number of warnings the log gets)
        let cases: &[(&str, Option<(u16, u16)>, usize)] = &[
            // A range we can apply verbatim is applied verbatim, silently.
            ("25-35", Some((25, 35)), 0),
            // The positive floor changes the operator's numbers, so it says so.
            ("0-30", Some((1, 30)), 1),
            // A bare value we can store is applied verbatim and silently. A
            // warning on the common case is a warning that gets tuned out.
            ("25", Some((25, 25)), 0),
            ("0", Some((0, 0)), 0),
            ("65535", Some((65535, 65535)), 0),
            // A value we cannot store is capped, and says so.
            ("65536", Some((65535, 65535)), 1),
            ("70000", Some((65535, 65535)), 1),
            ("70000-80000", Some((65535, 65535)), 1),
        ];

        for &(val, expected, warnings) in cases {
            let (applied, events) = capture(val);
            assert_eq!(applied, expected, "{} applied the wrong interval", val);
            let messages: Vec<&str> = events.iter().map(|e| e.message.as_str()).collect();
            assert_eq!(
                events.len(),
                warnings,
                "{} logged the wrong number of warnings: {:?}",
                val,
                messages
            );
            if warnings == 0 {
                continue;
            }
            let (lo, hi) = expected.unwrap();
            assert_eq!(
                (events[0].applied_low, events[0].applied_high),
                (Some(u64::from(lo)), Some(u64::from(hi))),
                "{}: the warning must carry the bounds actually applied",
                val
            );
            assert!(
                !events[0].message.contains("not implemented"),
                "{}: {}",
                val,
                events[0].message
            );
        }
    }

    /// The WireSock normalization table (WRS-225), through the UAPI parser.
    /// A range is kept as a range; the edges are this build's policy, not a
    /// claim about amneziawg-go's: both bounds saturate at the 65535 s a peer
    /// stores, unequal bounds draw at least 1 s (`0-30` must not read as
    /// off), the order is checked before saturating, and the u32 ceiling and
    /// an inverted range are refusals, as amneziawg-go refuses them.
    #[test]
    fn a_keepalive_range_never_silently_disables_the_keepalive() {
        assert_eq!(parse_keepalive_interval("25"), Some((25, 25)));
        assert_eq!(parse_keepalive_interval("25-25"), Some((25, 25)));
        assert_eq!(parse_keepalive_interval("0"), Some((0, 0)));
        assert_eq!(
            parse_keepalive_interval("0-0"),
            Some((0, 0)),
            "0-0 is still off"
        );
        assert_eq!(parse_keepalive_interval("65535"), Some((65535, 65535)));
        assert_eq!(parse_keepalive_interval("25-35"), Some((25, 35)));
        assert_eq!(parse_keepalive_interval("0-30"), Some((1, 30)));
        assert_eq!(parse_keepalive_interval("0-1"), Some((1, 1)));
        // Capped, not cast: `65536 as u16` is 0 -- the keepalive off for a
        // peer that asked for one, which is what this test is named after.
        assert_eq!(parse_keepalive_interval("70000"), Some((65535, 65535)));
        assert_eq!(parse_keepalive_interval("65536"), Some((65535, 65535)));
        assert_eq!(
            parse_keepalive_interval(&u32::MAX.to_string()),
            Some((65535, 65535))
        );
        assert_eq!(parse_keepalive_interval("25-70000"), Some((25, 65535)));
        assert_eq!(parse_keepalive_interval("0-70000"), Some((1, 65535)));
        assert_eq!(
            parse_keepalive_interval(&format!("65535-{}", u32::MAX)),
            Some((65535, 65535))
        );
        assert_eq!(
            parse_keepalive_interval("65536-70000"),
            Some((65535, 65535))
        );
        assert_eq!(
            parse_keepalive_interval("70000-80000"),
            Some((65535, 65535))
        );
        assert_eq!(parse_keepalive_interval("4294967296"), None);
        assert_eq!(parse_keepalive_interval("25-4294967296"), None);
        assert_eq!(parse_keepalive_interval("35-25"), None, "inverted range");
        assert_eq!(
            parse_keepalive_interval("80000-70000"),
            None,
            "inverted before the cap"
        );
        assert_eq!(parse_keepalive_interval("-5"), None, "negative");
        assert_eq!(parse_keepalive_interval("notanumber"), None);
        assert_eq!(parse_keepalive_interval(""), None);
    }

    /// What `set=1` accepts, `get=1` reports back as the configured bounds:
    /// a range round-trips as a range, a bare value as itself, off as an
    /// omitted line, and an edge the normalization moved as what is applied.
    #[test]
    fn a_keepalive_range_round_trips_through_get() {
        for (set, get) in [
            ("25-35", Some("25-35")),
            ("25", Some("25")),
            ("25-25", Some("25")),
            ("0", None),
            ("0-0", None),
            ("0-30", Some("1-30")),
            ("70000-80000", Some("65535")),
        ] {
            let applied = parse_keepalive_interval(set).expect(set);
            let range = if applied.1 > 0 { Some(applied) } else { None };
            assert_eq!(keepalive_interval_value(range).as_deref(), get, "{}", set);
        }
    }

    #[test]
    fn parse_tag_range_accepts_bare_values_and_ranges() {
        // A bare value is a degenerate range, matching the kernel module's
        // mh_genspec, so single-value AmneziaWG configs map across unchanged.
        assert_eq!(parse_tag_range("1"), Some((1, 1)));
        assert_eq!(parse_tag_range("342871004"), Some((342871004, 342871004)));
        assert_eq!(
            parse_tag_range("342871004-442871003"),
            Some((342871004, 442871003))
        );
        assert_eq!(parse_tag_range(" 7 - 9 "), Some((7, 9)));
        assert_eq!(
            parse_tag_range(&u32::MAX.to_string()),
            Some((u32::MAX, u32::MAX))
        );
    }

    #[test]
    fn uapi_line_split_keeps_padding_in_base64_values() {
        // A base64-encoded 32-byte key is 44 chars ending in `=` padding.
        // Splitting on every `=` yields three fields and is rejected as EPROTO,
        // even though KeyBytes documents base64 as an accepted form.
        let key = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
        let line = format!("private_key={}", key);

        let parts: Vec<&str> = line.splitn(2, '=').collect();
        assert_eq!(parts.len(), 2, "must split into exactly key and value");
        assert_eq!(parts[0], "private_key");
        assert_eq!(parts[1], key, "padding must survive intact");
        assert!(
            parts[1].parse::<KeyBytes>().is_ok(),
            "value must still parse"
        );

        // A line with no separator is still rejected.
        assert_eq!("no_separator".splitn(2, '=').count(), 1);
    }

    #[test]
    fn parse_tag_range_rejects_malformed_input() {
        assert_eq!(parse_tag_range(""), None);
        assert_eq!(parse_tag_range("abc"), None);
        assert_eq!(parse_tag_range("9-7"), None, "inverted range");
        assert_eq!(parse_tag_range("1-"), None);
        assert_eq!(parse_tag_range("-1"), None);
        assert_eq!(parse_tag_range("4294967296"), None, "overflows u32");
        assert_eq!(parse_tag_range("1-2-3"), None);
    }

    #[test]
    fn parse_tag_range_rejects_zero_rather_than_silently_disabling() {
        // ObfuscationRanges::new treats an all-zero range as "unset" and
        // substitutes the vanilla WireGuard message type. Accepting h1=0 would
        // therefore turn obfuscation *off* for that packet kind while reporting
        // success -- the opposite of what the operator asked for.
        assert_eq!(parse_tag_range("0"), None);
        assert_eq!(parse_tag_range("0-0"), None);
        assert_eq!(parse_tag_range("0-5"), None);
        // Non-zero starts are unaffected.
        assert_eq!(parse_tag_range("1"), Some((1, 1)));
        assert_eq!(parse_tag_range("1-5"), Some((1, 5)));
    }

    /// `set=1` applies the header-protection policy under protocol imitation.
    /// Imitation reaches a device only at startup (boringtun-cli's
    /// `--imitate-protocol`) and the key only over the UAPI, so the merge is
    /// what first sees the two together: shaped SIP is EINVAL whether the
    /// transaction carries the sizes or only the key; any single S at 31 is
    /// enough and every S at 30 is not; QUIC, STUN and DNS load, imitation
    /// intact.
    #[test]
    fn set_refuses_header_protection_over_shaped_sip_and_loads_the_rest() {
        use crate::noise::amnezia::AmneziaImitationProtocol as P;
        const KEY: [u8; 32] = [0x6b; 32];
        let startup = |protocol| AmneziaConfig::default().with_protocol_imitation(protocol, None);
        let merge = |protocol, s: [u16; 4]| {
            let mut p = AwgParams::default();
            for (key, size) in ["s1", "s2", "s3", "s4"].iter().zip(s.iter()) {
                p.set_size(key, *size);
            }
            p.set_header_protection(KEY);
            p.merged(ObfuscationRanges::default(), &startup(protocol), 1420)
        };

        assert_eq!(merge(P::Sip, [136, 59, 149, 16]).map(|_| ()), Err(EINVAL));
        for field in 0..4 {
            let mut s = [30; 4];
            s[field] = 31;
            assert_eq!(merge(P::Sip, s).map(|_| ()), Err(EINVAL), "{:?}", s);
        }
        merge(P::Sip, [30; 4]).expect("every S at 30: a random SIP prefix");

        // The CLI's order: sizes already set, then a transaction with the key.
        let running = AmneziaConfig::new(136, 59, 149, 16).with_protocol_imitation(P::Sip, None);
        let mut key_only = AwgParams::default();
        key_only.set_header_protection(KEY);
        assert_eq!(
            key_only
                .merged(ObfuscationRanges::default(), &running, 1420)
                .map(|_| ()),
            Err(EINVAL)
        );

        for protocol in [P::None, P::Quic, P::Stun, P::Dns] {
            let (_, loaded) = merge(protocol, [136, 59, 149, 16])
                .unwrap_or_else(|e| panic!("{:?} must load: errno {}", protocol, e));
            assert_eq!(loaded.imitation.protocol, protocol);
            assert!(loaded.header_protection_enabled());
        }
    }

    /// The warnings reach the log from `set=1`: STUN's and DNS's, each naming
    /// its protocol, at WARN, and nothing for QUIC. All three applications
    /// share one subscriber scope, so the warned two prove the capture worked
    /// for the silent one; the retry is the tracing-cache one of
    /// `an_amplification_prone_set_warns_with_the_complaint_and_only_then`.
    #[test]
    fn set_warns_about_stun_and_dns_header_protection_and_not_quic() {
        let _serialized = crate::tracing_test_lock();
        use crate::noise::amnezia::AmneziaImitationProtocol as P;
        use std::sync::{Arc, Mutex as StdMutex};
        use tracing::field::{Field, Visit};
        use tracing::Subscriber;
        use tracing_subscriber::layer::{Context, Layer};
        use tracing_subscriber::prelude::*;

        #[derive(Default)]
        struct Captured {
            level: String,
            fields: String,
        }
        impl Visit for Captured {
            fn record_str(&mut self, field: &Field, value: &str) {
                self.fields += &format!("{}={} ", field.name(), value);
            }
            fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
                self.fields += &format!("{}={:?} ", field.name(), value);
            }
        }
        struct Capture(Arc<StdMutex<Vec<Captured>>>);
        impl<S: Subscriber> Layer<S> for Capture {
            fn on_event(&self, event: &tracing::Event<'_>, _: Context<'_, S>) {
                let mut c = Captured {
                    level: event.metadata().level().to_string(),
                    ..Default::default()
                };
                event.record(&mut c);
                self.0.lock().unwrap().push(c);
            }
        }

        let apply = |protocol| {
            let mut p = AwgParams::default();
            // Parity sizes (64 + 88 = 152 <= 92 + 60), so no cookie warning
            // shares the capture.
            for (key, size) in [("s1", 88), ("s2", 60), ("s3", 88), ("s4", 16)] {
                p.set_size(key, size);
            }
            p.set_header_protection([0x6b; 32]);
            p.merged(
                ObfuscationRanges::default(),
                &AmneziaConfig::default().with_protocol_imitation(protocol, None),
                1420,
            )
            .expect("loads")
        };
        let run = || -> Vec<Captured> {
            let events: Arc<StdMutex<Vec<Captured>>> = Arc::new(StdMutex::new(Vec::new()));
            {
                let subscriber = tracing_subscriber::registry().with(Capture(Arc::clone(&events)));
                tracing::subscriber::with_default(subscriber, || {
                    apply(P::Quic);
                    apply(P::Stun);
                    apply(P::Dns);
                });
            }
            let captured = std::mem::take(&mut *events.lock().unwrap());
            captured
        };
        let warned = |c: &[Captured], protocol: &str| {
            c.iter()
                .filter(|c| c.fields.contains("header-protection nonce"))
                .filter(|c| c.fields.contains(&format!("protocol={}", protocol)))
                .count()
        };

        let mut captured = Vec::new();
        for attempt in 0..5 {
            if attempt > 0 {
                tracing::callsite::rebuild_interest_cache();
            }
            captured = run();
            if warned(&captured, "stun") == 1 && warned(&captured, "dns") == 1 {
                break;
            }
        }
        let all: Vec<(&String, &String)> = captured.iter().map(|c| (&c.level, &c.fields)).collect();
        assert_eq!(warned(&captured, "stun"), 1, "STUN warns once: {:?}", all);
        assert_eq!(warned(&captured, "dns"), 1, "DNS warns once: {:?}", all);
        assert_eq!(warned(&captured, "quic"), 0, "QUIC does not: {:?}", all);
        assert!(
            captured
                .iter()
                .filter(|c| c.fields.contains("header-protection nonce"))
                .all(|c| c.level == "WARN"),
            "warnings, not errors: {:?}",
            all
        );
        assert!(
            captured
                .iter()
                .any(|c| c.fields.contains("protocol=dns") && c.fields.contains("16-bit")),
            "the DNS warning carries its detail: {:?}",
            all
        );
    }

    /// WARN events while `f` runs, as `(message, detail)`, rerun under the
    /// tracing-cache retry until `done` accepts them, at most five times.
    fn capture_warnings(
        mut f: impl FnMut(),
        done: impl Fn(&[(String, String)]) -> bool,
    ) -> Vec<(String, String)> {
        let _serialized = crate::tracing_test_lock();
        use std::sync::{Arc, Mutex as StdMutex};
        use tracing::field::{Field, Visit};
        use tracing::Subscriber;
        use tracing_subscriber::layer::{Context, Layer};
        use tracing_subscriber::prelude::*;

        #[derive(Default)]
        struct Captured(String, String);
        impl Visit for Captured {
            fn record_str(&mut self, field: &Field, value: &str) {
                match field.name() {
                    "message" => self.0 = value.to_owned(),
                    "detail" => self.1 = value.to_owned(),
                    _ => {}
                }
            }
            fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
                let slot = match field.name() {
                    "message" => &mut self.0,
                    "detail" => &mut self.1,
                    _ => return,
                };
                if slot.is_empty() {
                    *slot = format!("{:?}", value);
                }
            }
        }
        struct Capture(Arc<StdMutex<Vec<(String, String)>>>);
        impl<S: Subscriber> Layer<S> for Capture {
            fn on_event(&self, event: &tracing::Event<'_>, _: Context<'_, S>) {
                if *event.metadata().level() != tracing::Level::WARN {
                    return;
                }
                let mut c = Captured::default();
                event.record(&mut c);
                self.0.lock().unwrap().push((c.0, c.1));
            }
        }

        let mut captured = Vec::new();
        for attempt in 0..5 {
            if attempt > 0 {
                tracing::callsite::rebuild_interest_cache();
            }
            let events = Arc::new(StdMutex::new(Vec::new()));
            {
                let subscriber = tracing_subscriber::registry().with(Capture(Arc::clone(&events)));
                tracing::subscriber::with_default(subscriber, &mut f);
            }
            captured = std::mem::take(&mut *events.lock().unwrap());
            if done(&captured) {
                break;
            }
        }
        captured
    }

    /// The `set=1` lines of the owner's WRS-225 reproducer
    /// (`ContentPaddingAddition = 18-80`, `RekeyAfterTime = 92-137`,
    /// `RekeyTimeout = 8-12`, `RejectAfterTime = 97-127`,
    /// `KeepaliveTimeout = 8-22`, `MaxHandshakeAttempts = 24-30`), parsed by
    /// the shared range parser the `api_set` arms use.
    fn wrs225_set(reject: &str) -> AwgParams {
        let mut p = AwgParams::default();
        p.set_content_padding(parse_uint_range("18-80").unwrap());
        for (key, val) in [
            ("rekey_after_time", "92-137"),
            ("rekey_timeout", "8-12"),
            ("reject_after_time", reject),
            ("keepalive_timeout", "8-22"),
            ("max_handshake_attempts", "24-30"),
        ] {
            assert!(p.set_timer(key, parse_uint_range(val).unwrap()), "{}", key);
        }
        p
    }

    const TIMER_ORDERING_WARNING: &str = "their order can expire a session before it is renewed";

    fn timer_warnings(c: &[(String, String)]) -> Vec<&String> {
        c.iter()
            .filter(|(m, _)| m.contains(TIMER_ORDERING_WARNING))
            .map(|(_, d)| d)
            .collect()
    }

    /// The merge that `set=1` runs under the device write lock is silent: it
    /// returns the reproducer's values unchanged and the warning its
    /// configuration earns, prepared as owned text, and logs nothing -- the
    /// warning is logged by `api_set` after the lock is released
    /// (`timer_warnings_follow_the_configuration_a_set_applies`). A malformed
    /// timer still fails the merge. The parent refused the reproducer here
    /// with EINVAL at `97 < 137 + 12`.
    #[test]
    fn the_wrs225_timer_reproducer_merges_unchanged_and_silently() {
        let mut applied = Vec::new();
        let captured = capture_warnings(
            || {
                applied.clear();
                for reject in ["97-127", "149-180"] {
                    let (_, cfg) = wrs225_set(reject)
                        .merged(
                            ObfuscationRanges::default(),
                            &AmneziaConfig::default(),
                            1420,
                        )
                        .expect("loads");
                    applied.push(cfg);
                }
            },
            |_| true,
        );
        let t = applied[0].timers;
        assert_eq!(t.rekey_after_time, (92, 137));
        assert_eq!(t.rekey_timeout, (8, 12));
        assert_eq!(t.reject_after_time, (97, 127));
        assert_eq!(t.keepalive_timeout, (8, 22));
        assert_eq!(t.max_handshake_attempts, (24, 30));
        assert_eq!(applied[0].content_padding_addition, (18, 80));
        assert_eq!(applied[1].timers.reject_after_time, (149, 180));
        assert!(
            timer_warnings(&captured).is_empty(),
            "the merge logs nothing: {:?}",
            captured
        );
        let prepared = applied[0]
            .timer_ordering_warning()
            .expect("the reproducer earns the warning");
        assert_eq!(
            prepared,
            applied[0].timer_ordering_warning().unwrap(),
            "value only"
        );
        assert_eq!(applied[1].timer_ordering_warning(), None, "coherent");

        // Malformed timer input still fails the transaction.
        assert_eq!(parse_uint_range("127-97"), None, "inverted");
        let mut zero = wrs225_set("97-127");
        zero.set_timer("rekey_timeout", (0, 12));
        assert_eq!(
            zero.merged(
                ObfuscationRanges::default(),
                &AmneziaConfig::default(),
                1420
            )
            .err(),
            Some(EINVAL)
        );
    }

    /// A `Device` on local socket pairs -- no TUN, root or traffic -- for the
    /// real `api_set` / `api_get` paths, with its UAPI fd kept open.
    #[cfg(target_os = "linux")]
    fn socket_device() -> (
        crate::device::dev_lock::Lock<Device>,
        std::os::unix::net::UnixDatagram,
        UnixStream,
    ) {
        use std::os::fd::IntoRawFd;
        let (tun, tun_peer) = std::os::unix::net::UnixDatagram::pair().unwrap();
        let (api, api_peer) = UnixStream::pair().unwrap();
        let config = crate::device::DeviceConfig {
            n_threads: 1,
            use_connected_socket: false,
            use_multi_queue: false,
            uapi_fd: api.into_raw_fd(),
            ..Default::default()
        };
        let device = Device::new(&tun.into_raw_fd().to_string(), config).unwrap();
        (
            crate::device::dev_lock::Lock::new(device),
            tun_peer,
            api_peer,
        )
    }

    /// One `set=1` transaction body through the production `api_set`, under
    /// an ordinary device read guard as the UAPI handlers hold one.
    #[cfg(target_os = "linux")]
    fn uapi_set(d: &crate::device::dev_lock::Lock<Device>, request: &str) -> i32 {
        let (server, mut client) = UnixStream::pair().unwrap();
        client.write_all(request.as_bytes()).unwrap();
        drop(client);
        let mut reader = BufReader::new(&server);
        api_set(&mut reader, &mut d.read())
    }

    /// Replacing connected peers must retire their sockets and event closures,
    /// including when the same keys and endpoints are immediately re-added.
    /// Uses an inherited datagram fd as the TUN: no privileges or host routes.
    #[test]
    #[cfg(target_os = "linux")]
    fn replacing_connected_peers_releases_old_events_and_restores_traffic() {
        use crate::device::{DeviceConfig, DeviceHandle};
        use crate::noise::{Tunn, TunnResult};
        use std::net::UdpSocket;
        use std::os::fd::IntoRawFd;
        use std::os::unix::net::UnixDatagram;
        use std::time::{Duration, Instant};

        let (tun, tun_peer) = UnixDatagram::pair().unwrap();
        tun_peer
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let (api, mut control) = UnixStream::pair().unwrap();
        control
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut device = DeviceHandle::new(
            &tun.into_raw_fd().to_string(),
            DeviceConfig {
                n_threads: 2,
                use_multi_queue: false,
                use_connected_socket: true,
                uapi_fd: api.into_raw_fd(),
                ..Default::default()
            },
        )
        .unwrap();
        let port = device.device.read().listen_port;
        let secret = x25519::StaticSecret::from([1; 32]);
        let public = x25519::PublicKey::from(&secret);
        let mut config = format!(
            "private_key={}\nreplace_peers=true\n",
            encode_hex(secret.to_bytes())
        );
        let mut peers = Vec::new();
        for id in [2u8, 3] {
            let key = x25519::StaticSecret::from([id; 32]);
            let public_key = x25519::PublicKey::from(&key);
            let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
            socket.connect(("127.0.0.1", port)).unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            config.push_str(&format!(
                "public_key={}\nendpoint={}\nallowed_ip=10.0.0.{}/32\n",
                encode_hex(public_key.as_bytes()),
                socket.local_addr().unwrap(),
                id,
            ));
            peers.push((id, key, public_key, socket));
        }
        let mut reader = BufReader::new(control.try_clone().unwrap());
        let mut retired = Vec::new();
        let baseline = device.device.read().queue.registered_count();
        for round in 0..4 {
            write!(control, "set=1\n{}\n", config).unwrap();
            let mut reply = String::new();
            reader.read_line(&mut reply).unwrap();
            reader.read_line(&mut reply).unwrap();
            assert_eq!(reply, "errno=0\n\n");

            // Send immediately after the UAPI reply: waiting for the old
            // handlers here would hide a shutdown-to-reclamation blackhole.
            let old_peers = std::mem::take(&mut retired);
            for (id, key, public_key, socket) in &peers {
                let mut client = Tunn::new_with_obfuscation(
                    key.clone(),
                    public,
                    None,
                    None,
                    1,
                    None,
                    Default::default(),
                    Default::default(),
                )
                .unwrap();
                let mut buf = [0u8; 2048];
                let mut rx = [0u8; 2048];
                let TunnResult::WriteToNetwork(init) =
                    client.format_handshake_initiation(&mut buf, false)
                else {
                    panic!("no initiation")
                };
                socket.send(init).unwrap();
                let n = socket
                    .recv(&mut rx)
                    .expect("replacement peer did not handshake");
                let TunnResult::WriteToNetwork(keepalive) =
                    client.decapsulate(None, &rx[..n], &mut buf)
                else {
                    panic!("no handshake response")
                };
                socket.send(keepalive).unwrap();
                let packet = [
                    0x45, 0, 0, 20, 0, 0, 0, 0, 64, 1, 0, 0, 10, 0, 0, *id, 10, 0, 0, 1,
                ];
                let TunnResult::WriteToNetwork(data) = client.encapsulate(&packet, &mut buf) else {
                    panic!("no transport packet")
                };
                socket.send(data).unwrap();
                let n = tun_peer
                    .recv(&mut rx)
                    .expect("replacement peer did not deliver data");
                assert_eq!(&rx[..n], &packet);
                let d = device.device.read();
                let peer = &d.peers[public_key];
                assert!(peer.lock().endpoint().conn.is_some());
                retired.push(Arc::downgrade(peer));
            }
            // Reclamation is asynchronous, but must not gate the traffic above.
            let deadline = Instant::now() + Duration::from_secs(2);
            while old_peers.iter().any(
                |p: &std::sync::Weak<parking_lot::Mutex<super::super::Peer>>| p.upgrade().is_some(),
            ) && Instant::now() < deadline
            {
                std::thread::sleep(Duration::from_millis(1));
            }
            assert!(
                old_peers.iter().all(|p| p.upgrade().is_none()),
                "round {} leaked retired peers",
                round
            );
            assert_eq!(
                device.device.read().queue.registered_count(),
                baseline + peers.len()
            );
        }
        device.device.read().trigger_exit();
        device.wait();
    }

    /// WRS-225 review finding 1. A subscriber that reads the device while
    /// handling the timer-ordering warning must not wait on the `set=1` that
    /// logged it. Each warning's callback starts a device reader and waits up
    /// to two seconds for it:
    ///
    /// 1. the production path: `api_set` with `reject_after_time=60-80` --
    ///    the reader must finish (the parent blocked it until the callback
    ///    returned: the warning was logged under the write lock);
    /// 2. outside-lock control: the same prepared warning emitted with no
    ///    device lock held -- the reader finishes;
    /// 3. inside-lock control: the same warning emitted inside
    ///    `try_writeable`'s mutation -- the reader is blocked, which shows the
    ///    probe detects the dependency rather than passing on timing alone.
    ///
    /// Every reader thread is joined before any assertion.
    #[test]
    #[cfg(target_os = "linux")]
    fn the_timer_warning_is_logged_after_the_device_lock_is_released() {
        use std::sync::{mpsc, Mutex as StdMutex};
        use tracing::field::{Field, Visit};
        use tracing::Subscriber;
        use tracing_subscriber::layer::{Context, Layer};
        use tracing_subscriber::prelude::*;
        let _serialized = crate::tracing_test_lock();

        #[derive(Default)]
        struct Message(String);
        impl Visit for Message {
            fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
                if field.name() == "message" {
                    self.0 = format!("{:?}", value);
                }
            }
        }
        struct Probe {
            device: Arc<crate::device::dev_lock::Lock<Device>>,
            blocked: Arc<StdMutex<Vec<bool>>>,
            readers: Arc<StdMutex<Vec<std::thread::JoinHandle<()>>>>,
        }
        impl<S: Subscriber> Layer<S> for Probe {
            fn on_event(&self, event: &tracing::Event<'_>, _: Context<'_, S>) {
                let mut message = Message::default();
                event.record(&mut message);
                if !message.0.contains(TIMER_ORDERING_WARNING) {
                    return;
                }
                let device = Arc::clone(&self.device);
                let (started_tx, started_rx) = mpsc::channel();
                let (done_tx, done_rx) = mpsc::channel();
                let reader = std::thread::spawn(move || {
                    started_tx.send(()).unwrap();
                    let _guard = device.read();
                    let _ = done_tx.send(());
                });
                started_rx.recv().unwrap();
                let blocked = done_rx
                    .recv_timeout(std::time::Duration::from_secs(2))
                    .is_err();
                self.blocked.lock().unwrap().push(blocked);
                self.readers.lock().unwrap().push(reader);
            }
        }

        let (device, _tun_peer, _api_peer) = socket_device();
        let device = Arc::new(device);
        let blocked = Arc::new(StdMutex::new(Vec::new()));
        let readers = Arc::new(StdMutex::new(Vec::new()));
        let subscriber = tracing_subscriber::registry().with(Probe {
            device: Arc::clone(&device),
            blocked: Arc::clone(&blocked),
            readers: Arc::clone(&readers),
        });
        let errno = tracing::subscriber::with_default(subscriber, || {
            let errno = uapi_set(&device, "reject_after_time=60-80\n\n");
            let prepared = || {
                device
                    .read()
                    .config
                    .amnezia
                    .timer_ordering_warning()
                    .expect("the applied configuration earns the warning")
            };
            let outside = prepared();
            outside.emit();
            let inside = prepared();
            let mut guard = device.read();
            guard.try_writeable(|_| {}, move |_| inside.emit());
            drop(guard);
            errno
        });
        for reader in std::mem::take(&mut *readers.lock().unwrap()) {
            reader.join().unwrap();
        }
        let blocked = blocked.lock().unwrap();
        assert_eq!(errno, 0);
        assert_eq!(
            &*blocked,
            &[false, false, true],
            "[api_set, outside-lock control, inside-lock control]: the reader \
             started by the warning callback was blocked"
        );
        assert_eq!(
            device.read().config.amnezia.timers.reject_after_time,
            (60, 80)
        );
    }

    /// The warning belongs to the configuration a `set=1` actually applies,
    /// through the production `api_set`, one per application:
    ///
    /// - unfavourable timers applied: errno 0, one warning (reject 60);
    /// - coherent timers applied: errno 0, none;
    /// - malformed timers (a 0 in a set range): EINVAL, nothing applied, none;
    /// - timers applied, then a peer line fails: EINVAL -- the parser applies
    ///   the AmneziaWG settings before the peer section and does not roll them
    ///   back -- and one warning for those applied timers (reject 50);
    /// - a peer-only transaction over unfavourable stored timers: errno 0 and
    ///   none: the warning is not rebuilt from the device's state;
    /// - timer ticks and `get=1` afterwards: none.
    #[test]
    #[cfg(target_os = "linux")]
    fn timer_warnings_follow_the_configuration_a_set_applies() {
        let public = "02".repeat(32);
        let (device, _tun_peer, _api_peer) = socket_device();
        assert_eq!(
            uapi_set(&device, &format!("private_key={}\n\n", "01".repeat(32))),
            0,
            "[SETUP]"
        );
        let mut steps = Vec::new();
        let captured = capture_warnings(
            || {
                steps.clear();
                let mut step = |name: &'static str, request: String| {
                    let errno = uapi_set(&device, &request);
                    let reject = device.read().config.amnezia.timers.reject_after_time;
                    steps.push((name, errno, reject));
                };
                step("unfavourable", "reject_after_time=60-80\n\n".into());
                step("coherent", "reject_after_time=200-220\n\n".into());
                step(
                    "malformed",
                    "reject_after_time=60-80\nrekey_timeout=0-2\n\n".into(),
                );
                step(
                    "applied then failed",
                    format!(
                        "reject_after_time=50-80\npublic_key={}\nallowed_ip=invalid\n\n",
                        public
                    ),
                );
                step(
                    "peer only",
                    format!(
                        "public_key={}\npersistent_keepalive_interval=25\n\n",
                        public
                    ),
                );
                let d = device.read();
                let mut out = vec![0u8; 2048];
                for peer in d.peers.values() {
                    for _ in 0..5 {
                        let _ = peer.lock().tunnel.update_timers(&mut out);
                    }
                }
                drop(d);
                let (server, _client) = UnixStream::pair().unwrap();
                let mut writer = BufWriter::new(&server);
                assert_eq!(api_get(&mut writer, &device.read()), 0);
            },
            |c| timer_warnings(c).len() >= 2,
        );
        assert_eq!(
            steps,
            vec![
                ("unfavourable", 0, (60, 80)),
                ("coherent", 0, (200, 220)),
                ("malformed", EINVAL, (200, 220)),
                ("applied then failed", EINVAL, (50, 80)),
                ("peer only", 0, (50, 80)),
            ],
            "errno and stored values"
        );
        let warnings = timer_warnings(&captured);
        assert_eq!(warnings.len(), 2, "{:?}", captured);
        assert!(warnings[0].contains("60s"), "{}", warnings[0]);
        assert!(warnings[1].contains("50s"), "{}", warnings[1]);
    }

    /// A refused DPLPMTUD key refuses its whole peer section before anything
    /// in it changes: the section's endpoint, allowed IP and preshared key
    /// are not applied, the peer's PMTU settings and owner stay, no owner
    /// identity is spent, and a refused new peer is not created. The
    /// connection's earlier sections stay applied (whole-connection UAPI
    /// semantics are unchanged; atomicity is per section).
    #[test]
    #[cfg(target_os = "linux")]
    fn pmtu_refused_section_changes_nothing_in_it() {
        let (device, _tun_peer, _api_peer) = socket_device();
        // Owner identities come from the Device's process resources, which
        // are process-wide by default: give this Device its own, so that the
        // identity checks below see only its sections, not parallel tests.
        device
            .read()
            .try_writeable(
                |_| {},
                |d| d.set_pmtu_process(Arc::new(crate::device::pmtu::ProcessPmtu::new())),
            )
            .unwrap();
        let peer = x25519::PublicKey::from(&x25519::StaticSecret::from([2; 32]));
        let other = x25519::PublicKey::from(&x25519::StaticSecret::from([3; 32]));
        let (k, o) = (encode_hex(peer.as_bytes()), encode_hex(other.as_bytes()));
        assert_eq!(
            uapi_set(
                &device,
                &format!(
                    "private_key={}\npublic_key={k}\nendpoint=127.0.0.1:1111\n\
                     allowed_ip=10.0.0.2/32\npreshared_key={}\n\
                     pmtu_policy=endpoint_preferred\n\n",
                    "01".repeat(32),
                    "07".repeat(32)
                )
            ),
            0,
            "[SETUP]"
        );
        let snapshot = |d: &Device| {
            let p = d.peers.get(&peer).unwrap().lock();
            let o = p.pmtu.as_ref().expect("enabled");
            let addr = p.endpoint().addr;
            let snapshot = (
                addr,
                p.preshared_key().copied(),
                o.id(),
                o.settings(),
                d.peers_by_ip.find("10.0.0.2".parse().unwrap()).is_some(),
                d.peers_by_ip.find("10.0.0.9".parse().unwrap()).is_some(),
            );
            snapshot
        };
        let before = snapshot(&device.read());
        let next_owner = device.read().pmtu.process.peek_owner_id();
        for refused in [
            // Below the profile's mandatory sizes.
            "pmtu_bootstrap_u=100",
            // An invalid outer cap for the bootstrap.
            "pmtu_bootstrap_u=1400\npmtu_max_outer=1000",
        ] {
            let errno = uapi_set(
                &device,
                &format!(
                    "public_key={k}\nendpoint=127.0.0.1:2222\nreplace_allowed_ips=true\n\
                     allowed_ip=10.0.0.9/32\npreshared_key={}\n{refused}\n\n",
                    "08".repeat(32)
                ),
            );
            assert_ne!(errno, 0, "{}", refused);
            assert_eq!(snapshot(&device.read()), before, "{}", refused);
        }
        // A refused new peer is not created and spends no owner identity.
        let errno = uapi_set(
            &device,
            &format!(
                "public_key={o}\nendpoint=127.0.0.1:3333\nallowed_ip=10.0.0.3/32\n\
                 pmtu_policy=endpoint_required\npmtu_bootstrap_u=100\n\n"
            ),
        );
        assert_ne!(errno, 0);
        assert!(!device.read().peers.contains_key(&other));
        assert!(device
            .read()
            .peers_by_ip
            .find("10.0.0.3".parse().unwrap())
            .is_none());
        assert_eq!(device.read().pmtu.process.peek_owner_id(), next_owner);
        // An imitation profile with no provable mandatory bound refuses the
        // opt-in the same way; the device profile itself is unchanged.
        let set_profile = |amnezia: AmneziaConfig| {
            device
                .read()
                .try_writeable(|_| {}, |d| d.config.amnezia = amnezia)
                .unwrap();
        };
        let plain = device.read().config.amnezia.clone();
        set_profile(plain.clone().with_protocol_imitation(
            crate::noise::amnezia::AmneziaImitationProtocol::Quic,
            Some("example.com".to_owned()),
        ));
        let errno = uapi_set(
            &device,
            &format!("public_key={o}\nallowed_ip=10.0.0.3/32\npmtu_policy=endpoint_preferred\n\n"),
        );
        assert_ne!(errno, 0);
        assert!(!device.read().peers.contains_key(&other));
        assert_eq!(device.read().pmtu.process.peek_owner_id(), next_owner);
        // A valid update in the same shape applies every field.
        set_profile(plain);
        let errno = uapi_set(
            &device,
            &format!(
                "public_key={k}\nendpoint=127.0.0.1:2222\nreplace_allowed_ips=true\n\
                 allowed_ip=10.0.0.9/32\npmtu_bootstrap_u=1000\n\n"
            ),
        );
        assert_eq!(errno, 0);
        let after = snapshot(&device.read());
        assert_eq!(after.0, Some("127.0.0.1:2222".parse().unwrap()));
        assert_eq!((after.4, after.5), (false, true));
        assert_eq!(after.2, before.2, "the same owner, updated in place");
        assert_eq!(after.3.bootstrap_u, Some(1000));
    }

    /// A worker's thread data for driving a Device's production dispatch.
    #[cfg(target_os = "linux")]
    fn thread_data(d: &Device) -> Box<crate::device::ThreadData> {
        use rand_core::SeedableRng;
        Box::new(crate::device::ThreadData {
            src_buf: [0u8; crate::device::MAX_UDP_SIZE],
            dst_buf: [0u8; crate::device::MAX_UDP_SIZE],
            junk_rng: rand_chacha::ChaCha8Rng::seed_from_u64(1),
            probe_rng: rand_chacha::ChaCha8Rng::seed_from_u64(2),
            iface: Arc::clone(&d.iface),
        })
    }

    /// Writable waits through a real Device's production paths -- the
    /// timer round's service and follow-up, the poller registration and the
    /// event loop's dispatch body: blocked outputs arm one coalesced,
    /// owned registration per socket; readiness resends the identical bytes
    /// with nothing canceled; missing readiness is released with the peer,
    /// a replaced socket pair or an explicit disable; clone, registration
    /// and capacity failures cancel the blocked output visibly once; and
    /// registrations, descriptors and peer references return to baseline.
    #[test]
    #[cfg(all(target_os = "linux", feature = "mock-instant"))]
    fn pmtu_writable_waits_are_owned_coalesced_and_released() {
        // Each arm below starts a fresh WireGuard handshake; mock time moves
        // past REKEY_TIMEOUT between them instead of sleeping.
        let rekey =
            || mock_instant::thread_local::MockClock::advance(std::time::Duration::from_secs(6));
        use crate::device::udp_diagnostics::{FaultRule, Op, Site, Step};
        use crate::device::{dispatch_one, pmtu, Flow};
        let _diag = crate::device::udp_diagnostics::diag_lock();
        let (device, _tun_peer, _api_peer) = socket_device();
        let sink = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        sink.set_nonblocking(true).unwrap();
        let key = x25519::PublicKey::from(&x25519::StaticSecret::from([2; 32]));
        let k = encode_hex(key.as_bytes());
        let add_peer = || {
            assert_eq!(
                uapi_set(
                    &device,
                    &format!(
                        "public_key={k}\nendpoint={}\nallowed_ip=10.0.0.2/32\n\
                         pmtu_policy=endpoint_preferred\npmtu_activate=true\n\n",
                        sink.local_addr().unwrap()
                    )
                ),
                0
            );
        };
        assert_eq!(
            uapi_set(
                &device,
                &format!("private_key={}\nlisten_port=0\n\n", "01".repeat(32))
            ),
            0,
            "[SETUP]"
        );
        add_peer();
        let baseline = device.read().queue.registered_count();
        let block_next_send = |d: &Device| {
            d.udp_diag.plan(vec![FaultRule {
                op: Op::Send,
                site: Some(Site::PmtuShared),
                socket: None,
                dest: None,
                script: vec![Step::Fail(libc::EAGAIN)],
            }]);
        };
        let peer = || device.read().peers.get(&key).cloned().unwrap();
        let blocked = |d: &Device| {
            let p = d.peers.get(&key).unwrap().lock();
            let o = p.pmtu.as_ref().unwrap();
            IntoIterator::into_iter([
                pmtu::Class::Initiated,
                pmtu::Class::Response,
                pmtu::Class::Ordinary,
            ])
            .find_map(|c| {
                o.output_blocked(c)
                    .then(|| o.output_bytes(c).unwrap().to_vec())
            })
        };
        // The timer round services the activated owner: its handshake send
        // would block, and the follow-up arms one registration.
        let held = {
            let d = device.read();
            block_next_send(&d);
            let mut t = thread_data(&d);
            d.pmtu_service_round(&mut t);
            blocked(&d).expect("a blocked output")
        };
        let socket = peer()
            .lock()
            .pmtu
            .as_ref()
            .unwrap()
            .pinned_socket()
            .unwrap();
        {
            let d = device.read();
            assert_eq!(d.pmtu.waits.lock().len(), 1);
            assert_eq!(d.queue.registered_count(), baseline + 1);
            // Repeated EAGAIN and re-arms coalesce: one registration, one
            // waiter, one registration.
            let p = peer();
            for _ in 0..50 {
                d.arm_pmtu_writable(&p, &mut p.lock(), socket);
            }
            assert_eq!(d.pmtu.waits.lock().len(), 1);
            assert_eq!(d.pmtu.waits.lock().waiters(socket.sem()), 1);
            assert_eq!(d.queue.registered_count(), baseline + 1);
        }
        let canceled = peer().lock().pmtu.as_ref().unwrap().counters().canceled;
        // Readiness through the event loop's dispatch body: the identical
        // bytes go out once, nothing is canceled, the registration closes.
        {
            let mut d = device.read();
            let queue = Arc::clone(&d.queue);
            let mut t = thread_data(&d);
            for _ in 0..200 {
                if d.pmtu.waits.lock().len() == 0 {
                    break;
                }
                assert!(matches!(
                    dispatch_one(&queue, &mut d, &mut t, -1),
                    Flow::Continue
                ));
            }
            assert_eq!(d.pmtu.waits.lock().len(), 0, "readiness never dispatched");
            assert_eq!(d.queue.registered_count(), baseline);
        }
        let mut got = [0u8; 2048];
        let (n, _) = sink.recv_from(&mut got).expect("the retried datagram");
        assert_eq!(&got[..n], &held[..], "identical bytes on the retry");
        assert_eq!(
            peer().lock().pmtu.as_ref().unwrap().counters().canceled,
            canceled,
            "zero canceled sends"
        );

        // Missing readiness, then peer removal: released, and the poller
        // holds no reference to the peer.
        let arm = || {
            rekey();
            let d = device.read();
            block_next_send(&d);
            let p = peer();
            let mut g = p.lock();
            g.pmtu.as_mut().unwrap().activate(d.pmtu.process.now());
            drop(g);
            let mut t = thread_data(&d);
            d.pmtu_service_round(&mut t);
        };
        while sink.recv_from(&mut got).is_ok() {}
        arm();
        let removed = peer();
        assert_eq!(device.read().pmtu.waits.lock().len(), 1, "armed again");
        assert_eq!(
            uapi_set(&device, &format!("public_key={k}\nremove=true\n\n")),
            0
        );
        assert_eq!(device.read().pmtu.waits.lock().len(), 0);
        assert_eq!(device.read().queue.registered_count(), baseline);
        assert_eq!(Arc::strong_count(&removed), 1, "no captured peer reference");
        drop(removed);

        // Missing readiness, then an explicit disable, then a replaced pair.
        add_peer();
        let baseline = device.read().queue.registered_count();
        arm();
        assert_eq!(device.read().pmtu.waits.lock().len(), 1);
        assert_eq!(
            uapi_set(
                &device,
                &format!("public_key={k}\npmtu_policy=disabled\n\n")
            ),
            0
        );
        assert_eq!(device.read().pmtu.waits.lock().len(), 0);
        assert_eq!(device.read().queue.registered_count(), baseline);
        assert_eq!(
            uapi_set(
                &device,
                &format!("public_key={k}\npmtu_policy=endpoint_preferred\n\n")
            ),
            0
        );
        arm();
        let stale = peer()
            .lock()
            .pmtu
            .as_ref()
            .unwrap()
            .pinned_socket()
            .unwrap();
        assert_eq!(device.read().pmtu.waits.lock().waiters(stale.sem()), 1);
        assert_eq!(uapi_set(&device, "listen_port=0\n\n"), 0, "rebind");
        assert_eq!(
            device.read().pmtu.waits.lock().len(),
            0,
            "retired socket reaped"
        );
        assert_eq!(device.read().queue.registered_count(), baseline);
        // A stale wake for the retired socket sends nothing: the owner's
        // entry re-pins first and the wake no longer names its socket.
        {
            let d = device.read();
            let attempts = d.udp_diag.attempts(Site::PmtuShared);
            let tun = d.pmtu.tun.lock().clone();
            let process = &d.pmtu.process;
            let clock = || process.now();
            let env = d.pmtu.env(&d.udp_diag, d.fwmark, &*d.iface, &tun, &clock);
            let f = pmtu::writable(&mut peer().lock(), &env, stale, process.now());
            assert!(f.arm_writable.is_none());
            assert_eq!(
                d.udp_diag.attempts(Site::PmtuShared),
                attempts,
                "stale resend"
            );
            assert_ne!(
                peer().lock().pmtu.as_ref().unwrap().pinned_socket(),
                Some(stale)
            );
        }

        // Clone failure, registration failure and the bound: each cancels
        // the blocked output once, visibly, and arms nothing.
        for fault in 0..3 {
            let d = device.read();
            match fault {
                0 => d.pmtu.waits.lock().fail_clone = true,
                1 => d.queue.fail_next_registration(),
                _ => d.pmtu.waits.lock().cap = Some(0),
            }
            let failures = d.pmtu.waits.lock().failures;
            let before = peer().lock().pmtu.as_ref().unwrap().counters();
            drop(d);
            arm();
            let d = device.read();
            let after = peer().lock().pmtu.as_ref().unwrap().counters();
            assert_eq!(
                d.pmtu.waits.lock().failures,
                failures + 1,
                "fault {}",
                fault
            );
            assert_eq!(after.wait_failed, before.wait_failed + 1, "fault {}", fault);
            assert!(blocked(&d).is_none(), "fault {}: output retained", fault);
            assert_eq!(d.pmtu.waits.lock().len(), 0);
            assert_eq!(d.queue.registered_count(), baseline, "fault {}", fault);
            let mut w = d.pmtu.waits.lock();
            w.fail_clone = false;
            w.cap = None;
        }
    }

    /// A hang-up on a writable registration's duplicate (its connected
    /// socket was shut down by a roam or connection expiry) cancels the
    /// handler without running it, so the registry entry outlives it until
    /// the reaper. The duplicate still closes at once, and an unrelated
    /// registration that reuses its descriptor number before the reap is
    /// left untouched by it.
    ///
    /// Runs in a child process: between the close and the move below, any
    /// other test in this process could take the freed number.
    #[test]
    #[cfg(all(target_os = "linux", feature = "mock-instant"))]
    fn pmtu_canceled_writable_registration_spares_a_reused_number() {
        use crate::device::integration_tests::pmtu::{isolated, SCENARIO_LIMIT};
        isolated(
            module_path!(),
            "pmtu_canceled_writable_registration_spares_a_reused_number",
            SCENARIO_LIMIT,
            canceled_writable_registration_body,
        );
    }

    /// A Device whose opted-in peer's owner is blocked on its shared
    /// socket (an EAGAIN send), with one writable registration armed for it.
    /// The caller holds the diagnostics lock.
    #[cfg(all(target_os = "linux", feature = "mock-instant"))]
    #[allow(clippy::type_complexity)]
    fn armed_writable_wait() -> (
        crate::device::dev_lock::Lock<Device>,
        (
            std::os::unix::net::UnixDatagram,
            UnixStream,
            std::net::UdpSocket,
        ),
        x25519::PublicKey,
        usize,
        crate::device::udp_diagnostics::PmtuSocket,
    ) {
        use crate::device::udp_diagnostics::{FaultRule, Op, Site, Step};
        let (device, tun_peer, api_peer) = socket_device();
        let sink = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let key = x25519::PublicKey::from(&x25519::StaticSecret::from([2; 32]));
        let k = encode_hex(key.as_bytes());
        assert_eq!(
            uapi_set(
                &device,
                &format!(
                    "private_key={}\nlisten_port=0\npublic_key={k}\nendpoint={}\n\
                     allowed_ip=10.0.0.2/32\npmtu_policy=endpoint_preferred\n\
                     pmtu_activate=true\n\n",
                    "01".repeat(32),
                    sink.local_addr().unwrap()
                )
            ),
            0,
            "[SETUP]"
        );
        let baseline = device.read().queue.registered_count();
        let socket = {
            let d = device.read();
            d.udp_diag.plan(vec![FaultRule {
                op: Op::Send,
                site: Some(Site::PmtuShared),
                socket: None,
                dest: None,
                script: vec![Step::Fail(libc::EAGAIN)],
            }]);
            let mut t = thread_data(&d);
            d.pmtu_service_round(&mut t);
            let socket = d
                .peers
                .get(&key)
                .unwrap()
                .lock()
                .pmtu
                .as_ref()
                .unwrap()
                .pinned_socket()
                .unwrap();
            assert_eq!(d.queue.registered_count(), baseline + 1, "armed");
            socket
        };
        (device, (tun_peer, api_peer, sink), key, baseline, socket)
    }

    #[cfg(all(target_os = "linux", feature = "mock-instant"))]
    fn canceled_writable_registration_body() {
        use crate::device::Action;
        use std::os::unix::io::AsRawFd;
        let _diag = crate::device::udp_diagnostics::diag_lock();
        let (device, _keep, key, baseline, socket) = armed_writable_wait();
        let k = encode_hex(key.as_bytes());
        let fd = device.read().pmtu.waits.lock().fd(socket.sem()).unwrap();
        let other = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        assert_ne!(other.as_raw_fd(), fd);
        // What the event loop does on EPOLLHUP: cancel, without the handler.
        unsafe { device.read().queue.clear_event_by_fd(fd) };
        assert_eq!(device.read().queue.registered_count(), baseline);
        assert_eq!(device.read().pmtu.waits.lock().len(), 1, "entry survives");
        assert_eq!(
            unsafe { libc::fcntl(fd, libc::F_GETFD) },
            -1,
            "the canceled duplicate closes at once"
        );
        // An unrelated socket (opened before, so on another number) is moved
        // onto exactly that number before the reap; its registration
        // survives the reap.
        assert_eq!(unsafe { libc::dup2(other.as_raw_fd(), fd) }, fd);
        let handler: crate::device::Handler = Box::new(|_, _| Action::Continue);
        device.read().queue.new_event(fd, handler).unwrap();
        assert_eq!(device.read().queue.registered_count(), baseline + 1);
        assert_eq!(
            uapi_set(&device, &format!("public_key={k}\nremove=true\n\n")),
            0
        );
        assert_eq!(device.read().pmtu.waits.lock().len(), 0, "reaped");
        assert_eq!(
            device.read().queue.registered_count(),
            baseline + 1,
            "the unrelated registration survives the reap"
        );
        unsafe {
            device.read().queue.clear_event_by_fd(fd);
            libc::close(fd);
        }
        drop(other);
    }

    /// An owner that blocks again on a socket whose writable registration
    /// was canceled without running (a hang-up) gets a fresh registration;
    /// joining the dead entry would leave nothing to wake it.
    #[test]
    #[cfg(all(target_os = "linux", feature = "mock-instant"))]
    fn pmtu_rearm_after_canceled_writable_registration_registers_anew() {
        let _diag = crate::device::udp_diagnostics::diag_lock();
        let (device, _keep, key, baseline, socket) = armed_writable_wait();
        let k = encode_hex(key.as_bytes());
        let canceled = device.read().pmtu.waits.lock().fd(socket.sem()).unwrap();
        // What the event loop does on EPOLLHUP: cancel, without the handler.
        unsafe { device.read().queue.clear_event_by_fd(canceled) };
        assert_eq!(device.read().queue.registered_count(), baseline);
        {
            let d = device.read();
            let peer = Arc::clone(d.peers.get(&key).unwrap());
            let mut p = peer.lock();
            d.arm_pmtu_writable(&peer, &mut p, socket);
        }
        let d = device.read();
        assert_eq!(d.queue.registered_count(), baseline + 1, "registered anew");
        assert_eq!(d.pmtu.waits.lock().len(), 1);
        let fresh = d.pmtu.waits.lock().fd(socket.sem()).unwrap();
        assert_ne!(
            unsafe { libc::fcntl(fresh, libc::F_GETFD) },
            -1,
            "the fresh registration's duplicate is open"
        );
        drop(d);
        // The fresh registration is the entry's: removing the peer reaps it.
        assert_eq!(
            uapi_set(&device, &format!("public_key={k}\nremove=true\n\n")),
            0
        );
        assert_eq!(device.read().pmtu.waits.lock().len(), 0, "reaped");
        assert_eq!(device.read().queue.registered_count(), baseline);
    }

    // Coordinator diagnostics of the 255b9a0 recheck, committed verbatim.

    #[test]
    #[cfg(target_os = "linux")]
    fn coordinator_valid_mixed_keepalive_and_pmtu_update() {
        let (device, _tun_peer, _api_peer) = socket_device();
        let key = x25519::PublicKey::from(&x25519::StaticSecret::from([2; 32]));
        let k = encode_hex(key.as_bytes());
        assert_eq!(uapi_set(&device, &format!(
            "private_key={}\npublic_key={k}\nendpoint=127.0.0.1:1111\npmtu_policy=endpoint_preferred\n\n", "01".repeat(32))), 0);
        let before = device
            .read()
            .peers
            .get(&key)
            .unwrap()
            .lock()
            .pmtu
            .as_ref()
            .unwrap()
            .profile_generation();
        assert_eq!(
            uapi_set(
                &device,
                &format!(
                    "public_key={k}\npersistent_keepalive_interval=10\npmtu_max_outer=1400\n\n"
                )
            ),
            0
        );
        let d = device.read();
        let p = d.peers.get(&key).unwrap().lock();
        let o = p.pmtu.as_ref().unwrap();
        assert_eq!(
            o.profile_generation(),
            before + 1,
            "one atomic profile transition"
        );
        assert_eq!(
            o.controller_status().binding.profile,
            o.profile_generation()
        );
        assert_eq!(o.settings().max_outer, 1400);
        assert_eq!(o.controller_status().configured.get(), 1372);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn coordinator_valid_mixed_psk_and_pmtu_update() {
        let (device, _tun_peer, _api_peer) = socket_device();
        let key = x25519::PublicKey::from(&x25519::StaticSecret::from([2; 32]));
        let k = encode_hex(key.as_bytes());
        assert_eq!(uapi_set(&device, &format!(
            "private_key={}\npublic_key={k}\nendpoint=127.0.0.1:1111\npmtu_policy=endpoint_preferred\n\n", "01".repeat(32))), 0);
        assert_eq!(
            uapi_set(
                &device,
                &format!(
                    "public_key={k}\npreshared_key={}\npmtu_max_outer=1400\n\n",
                    "09".repeat(32)
                )
            ),
            0
        );
        let d = device.read();
        let p = d.peers.get(&key).unwrap().lock();
        let o = p.pmtu.as_ref().unwrap();
        assert_eq!(o.settings().max_outer, 1400);
        assert_eq!(o.controller_status().configured.get(), 1372);
    }

    #[test]
    #[cfg(all(target_os = "linux", feature = "mock-instant"))]
    fn coordinator_expired_output_releases_writable_wait() {
        use crate::device::{
            pmtu,
            udp_diagnostics::{FaultRule, Op, Site, Step},
        };
        let _diag = crate::device::udp_diagnostics::diag_lock();
        let (device, _tun_peer, _api_peer) = socket_device();
        let process = Arc::new(pmtu::ProcessPmtu::with_manual_clock(0));
        device
            .read()
            .try_writeable(|_| {}, |d| d.set_pmtu_process(Arc::clone(&process)))
            .unwrap();
        let sink = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let key = x25519::PublicKey::from(&x25519::StaticSecret::from([2; 32]));
        let k = encode_hex(key.as_bytes());
        assert_eq!(
            uapi_set(
                &device,
                &format!("private_key={}\nlisten_port=0\n\n", "01".repeat(32))
            ),
            0
        );
        assert_eq!(uapi_set(&device,&format!("public_key={k}\nendpoint={}\npmtu_policy=endpoint_preferred\npmtu_activate=true\n\n",sink.local_addr().unwrap())),0);
        {
            let d = device.read();
            d.udp_diag.plan(vec![FaultRule {
                op: Op::Send,
                site: Some(Site::PmtuShared),
                socket: None,
                dest: None,
                script: vec![Step::Fail(libc::EAGAIN)],
            }]);
            d.pmtu_service_round(&mut thread_data(&d));
            assert_eq!(d.pmtu.waits.lock().len(), 1);
            assert!(d
                .peers
                .get(&key)
                .unwrap()
                .lock()
                .pmtu
                .as_ref()
                .unwrap()
                .output_blocked(pmtu::Class::Ordinary));
        }
        process.advance_manual(16_001);
        {
            let d = device.read();
            d.pmtu_service_round(&mut thread_data(&d));
            assert!(!d
                .peers
                .get(&key)
                .unwrap()
                .lock()
                .pmtu
                .as_ref()
                .unwrap()
                .output_blocked(pmtu::Class::Ordinary));
        }
        // Even explicitly running the existing reaper cannot release a wait
        // when the peer and socket remain live but its last output expired.
        device
            .read()
            .try_writeable(|_| {}, |d| d.reap_pmtu_waits())
            .unwrap();
        assert_eq!(
            device.read().pmtu.waits.lock().len(),
            0,
            "expired output left an unused writable registration on its live socket"
        );
    }

    // Follow-up R1/R2 regressions through the real UAPI and Device paths.

    /// One opted-in peer's state as the section transitions see it:
    /// (profile generation, controller-bound generation, settings,
    /// configured U, keepalive, pre-shared key, endpoint, routes to
    /// (10.0.0.2, 10.0.0.9), E disabled).
    #[cfg(target_os = "linux")]
    type MixedState = (
        u64,
        u64,
        crate::device::pmtu::PmtuSettings,
        u32,
        Option<(u16, u16)>,
        Option<[u8; 32]>,
        Option<SocketAddr>,
        (bool, bool),
        bool,
    );

    #[cfg(target_os = "linux")]
    fn mixed_state(d: &Device, key: &x25519::PublicKey) -> MixedState {
        let p = d.peers.get(key).unwrap().lock();
        let o = p.pmtu.as_ref().unwrap();
        let s = o.controller_status();
        let addr = p.endpoint().addr;
        let state = (
            o.profile_generation(),
            s.binding.profile,
            o.settings(),
            s.configured.get(),
            p.persistent_keepalive_range(),
            p.preshared_key().copied(),
            addr,
            (
                d.peers_by_ip.find("10.0.0.2".parse().unwrap()).is_some(),
                d.peers_by_ip.find("10.0.0.9".parse().unwrap()).is_some(),
            ),
            s.state == crate::pmtu::State::Disabled,
        );
        state
    }

    /// A section that changes ordinary fields (keepalive, pre-shared key,
    /// endpoint, allowed IPs) together with PMTU settings is one coherent
    /// profile transition: one generation step, the controller bound to it,
    /// settings, controller configuration and codec in agreement, E still
    /// enabled. Unchanged ordinary values repeated beside a genuine PMTU
    /// change add nothing; a wholly unchanged reload is inert; an ordinary
    /// change alone is one transition; a refused section changes none of
    /// its fields.
    #[test]
    #[cfg(target_os = "linux")]
    fn mixed_section_transitions_are_coherent() {
        let (device, _tun_peer, _api_peer) = socket_device();
        let key = x25519::PublicKey::from(&x25519::StaticSecret::from([2; 32]));
        let k = encode_hex(key.as_bytes());
        assert_eq!(
            uapi_set(
                &device,
                &format!(
                    "private_key={}\npublic_key={k}\nendpoint=127.0.0.1:1111\n\
                     allowed_ip=10.0.0.2/32\npmtu_policy=endpoint_preferred\n\n",
                    "01".repeat(32)
                )
            ),
            0,
            "[SETUP]"
        );
        let state = || mixed_state(&device.read(), &key);
        let step = |section: &str, errno_ok: bool, generations: u64| {
            let before = state();
            let errno = uapi_set(&device, &format!("public_key={k}\n{section}\n\n"));
            assert_eq!(errno == 0, errno_ok, "{}: errno {}", section, errno);
            let after = state();
            assert_eq!(after.0, before.0 + generations, "{}", section);
            assert_eq!(
                after.1, after.0,
                "{}: controller bound to the generation",
                section
            );
            assert!(!after.8, "{}: E disabled", section);
            let codec = device
                .read()
                .peers
                .get(&key)
                .unwrap()
                .lock()
                .pmtu
                .as_ref()
                .unwrap()
                .codec_sizes();
            assert_eq!(codec.receive_max_u, after.2.receive_max_u, "{}", section);
            assert_eq!(
                after.3,
                after.2.max_outer - 28,
                "{}: controller configuration follows the settings",
                section
            );
            (before, after)
        };
        let psk = |b: u8| format!("{:02x}", b).repeat(32);
        // Keepalive + pre-shared key + outer cap: one transition, U 1372.
        let (_, s) = step(
            &format!(
                "persistent_keepalive_interval=10\npreshared_key={}\npmtu_max_outer=1400",
                psk(9)
            ),
            true,
            1,
        );
        assert_eq!((s.2.max_outer, s.3), (1400, 1372));
        assert_eq!(s.4, Some((10, 10)));
        assert_eq!(s.5, Some([9u8; 32]));
        // The same ordinary values repeated beside a genuine PMTU change.
        let (_, s) = step(
            &format!(
                "persistent_keepalive_interval=10\npreshared_key={}\npmtu_bootstrap_u=1000",
                psk(9)
            ),
            true,
            1,
        );
        assert_eq!(s.2.bootstrap_u, Some(1000));
        // A wholly unchanged reload is inert.
        step(
            &format!(
                "persistent_keepalive_interval=10\npreshared_key={}\npmtu_bootstrap_u=1000",
                psk(9)
            ),
            true,
            0,
        );
        // An ordinary change alone is one transition; repeating it is none.
        step("persistent_keepalive_interval=20", true, 1);
        step("persistent_keepalive_interval=20", true, 0);
        step(&format!("preshared_key={}", psk(10)), true, 1);
        step(&format!("preshared_key={}", psk(10)), true, 0);
        // Policy and receive allowance with a keepalive change.
        let (_, s) = step(
            "pmtu_policy=endpoint_required\npmtu_receive_max_u=1300\npersistent_keepalive_interval=25",
            true,
            1,
        );
        assert_eq!(
            (s.2.policy, s.2.receive_max_u, s.4),
            (crate::pmtu::Policy::Required, 1300, Some((25, 25)))
        );
        // Endpoint and allowed IPs with a key and an outer cap.
        let (_, s) = step(
            &format!(
                "endpoint=127.0.0.1:2222\nreplace_allowed_ips=true\nallowed_ip=10.0.0.9/32\n\
                 preshared_key={}\npmtu_max_outer=1300",
                psk(11)
            ),
            true,
            1,
        );
        assert_eq!(s.6, Some("127.0.0.1:2222".parse().unwrap()));
        assert_eq!(s.7, (false, true));
        assert_eq!(s.3, 1272);
        // A refused section changes none of its fields.
        let (before, after) = step(
            &format!(
                "persistent_keepalive_interval=30\npreshared_key={}\nendpoint=127.0.0.1:3333\n\
                 replace_allowed_ips=true\nallowed_ip=10.0.0.2/32\npmtu_bootstrap_u=100",
                psk(12)
            ),
            false,
            0,
        );
        assert_eq!(after, before);
    }

    /// Writable waits end with the blocked work they serve, on a real Device:
    /// a registration shared by two owners survives the first owner's
    /// disable and loses that waiter; T-1 keeps it; local expiry at T gives
    /// the wait up and the due tick's reaper retires it with no readiness
    /// and no configuration write; an owner that blocks again before the
    /// reap rejoins the same registration; a late readiness after the last
    /// waiter left sends nothing; a profile-change section retires it; and
    /// no strong peer reference is retained.
    #[test]
    #[cfg(all(target_os = "linux", feature = "mock-instant"))]
    fn pmtu_writable_waits_end_with_their_blocked_work() {
        use crate::device::udp_diagnostics::{FaultRule, Op, Site, Step};
        use crate::device::{dispatch_one, pmtu, Flow};
        let _diag = crate::device::udp_diagnostics::diag_lock();
        let (device, _tun_peer, _api_peer) = socket_device();
        let process = Arc::new(pmtu::ProcessPmtu::with_manual_clock(0));
        device
            .read()
            .try_writeable(|_| {}, |d| d.set_pmtu_process(Arc::clone(&process)))
            .unwrap();
        let sink = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        sink.set_nonblocking(true).unwrap();
        let keys: Vec<_> = [2u8, 3]
            .iter()
            .map(|b| x25519::PublicKey::from(&x25519::StaticSecret::from([*b; 32])))
            .collect();
        assert_eq!(
            uapi_set(
                &device,
                &format!("private_key={}\nlisten_port=0\n\n", "01".repeat(32))
            ),
            0
        );
        let add = |key: &x25519::PublicKey| {
            assert_eq!(
                uapi_set(
                    &device,
                    &format!(
                        "public_key={}\nendpoint={}\npmtu_policy=endpoint_preferred\npmtu_activate=true\n\n",
                        encode_hex(key.as_bytes()),
                        sink.local_addr().unwrap()
                    )
                ),
                0
            );
        };
        add(&keys[0]);
        add(&keys[1]);
        let baseline = device.read().queue.registered_count();
        let block_only = |n: usize, only: &[&x25519::PublicKey]| {
            mock_instant::thread_local::MockClock::advance(std::time::Duration::from_secs(6));
            let d = device.read();
            d.udp_diag.plan(vec![FaultRule {
                op: Op::Send,
                site: Some(Site::PmtuShared),
                socket: None,
                dest: None,
                script: vec![Step::Fail(libc::EAGAIN); n],
            }]);
            for key in only {
                if let Some(p) = d.peers.get(*key) {
                    if let Some(o) = p.lock().pmtu.as_mut() {
                        o.activate(process.now());
                    }
                }
            }
            d.pmtu_service_round(&mut thread_data(&d));
        };
        let block = |n: usize| block_only(n, &[&keys[0], &keys[1]]);
        let service = |dt: u64| {
            process.advance_manual(dt);
            let d = device.read();
            d.pmtu_service_round(&mut thread_data(&d));
        };
        let blocked = |key: &x25519::PublicKey| {
            device
                .read()
                .peers
                .get(key)
                .unwrap()
                .lock()
                .pmtu
                .as_ref()
                .unwrap()
                .output_blocked(pmtu::Class::Ordinary)
        };
        let held = |key: &x25519::PublicKey| {
            device
                .read()
                .peers
                .get(key)
                .unwrap()
                .lock()
                .pmtu
                .as_ref()
                .unwrap()
                .output_bytes(pmtu::Class::Ordinary)
                .map(<[u8]>::to_vec)
        };
        let shared_sem = device.read().pmtu.shared4.as_ref().unwrap().sem;
        let waits = || {
            let d = device.read();
            let w = d.pmtu.waits.lock();
            (
                w.len(),
                w.waiters(shared_sem),
                w.reap_wanted,
                d.queue.registered_count() - baseline,
            )
        };
        let reap_due = || pmtu::reap_wanted_waits(&mut device.read());
        let received = || {
            let mut got = Vec::new();
            let mut buf = [0u8; 2048];
            while let Ok((n, _)) = sink.recv_from(&mut buf) {
                got.push(buf[..n].to_vec());
            }
            got
        };

        // Two owners blocked on the one shared socket: one registration.
        block(2);
        assert!(blocked(&keys[0]) && blocked(&keys[1]));
        assert_eq!(waits(), (1, 2, false, 1));
        // Disabling the first keeps the registration for the second.
        assert_eq!(
            uapi_set(
                &device,
                &format!(
                    "public_key={}\npmtu_policy=disabled\n\n",
                    encode_hex(keys[0].as_bytes())
                )
            ),
            0
        );
        assert_eq!(waits(), (1, 1, false, 1));
        // T-1 keeps the wait; T gives it up; the due tick's reaper retires
        // the registration without readiness or a configuration write.
        let expired = held(&keys[1]).unwrap();
        service(15_999);
        assert!(blocked(&keys[1]));
        assert_eq!(waits(), (1, 1, false, 1));
        service(1);
        assert!(!blocked(&keys[1]));
        assert_eq!(waits(), (1, 0, true, 1), "given up, awaiting the reap");
        reap_due();
        assert_eq!(waits(), (0, 0, false, 0), "retired, exactly once");
        reap_due();
        assert_eq!(waits(), (0, 0, false, 0));
        // Blocking again before the reap rejoins the same registration.
        block(1);
        assert_eq!(waits(), (1, 1, false, 1));
        service(16_000);
        assert_eq!(waits(), (1, 0, true, 1));
        block(1);
        assert_eq!(waits(), (1, 1, true, 1), "rejoined, no second registration");
        reap_due();
        assert_eq!(waits(), (1, 1, false, 1), "kept while it is needed");
        // A late readiness after the last waiter left sends nothing.
        let held_again = held(&keys[1]).unwrap();
        service(16_000);
        assert_eq!(waits(), (1, 0, true, 1));
        {
            let mut d = device.read();
            let queue = Arc::clone(&d.queue);
            let mut t = thread_data(&d);
            for _ in 0..200 {
                if d.pmtu.waits.lock().len() == 0 {
                    break;
                }
                assert!(matches!(
                    dispatch_one(&queue, &mut d, &mut t, -1),
                    Flow::Continue
                ));
            }
        }
        reap_due();
        assert_eq!(waits(), (0, 0, false, 0));
        let got = received();
        assert!(
            !got.iter().any(|g| *g == expired || *g == held_again),
            "canceled bytes reached the wire"
        );
        // A profile-change section retires the wait of the output it cancels.
        block(1);
        assert_eq!(waits(), (1, 1, false, 1));
        assert_eq!(
            uapi_set(
                &device,
                &format!(
                    "public_key={}\npmtu_bootstrap_u=1000\n\n",
                    encode_hex(keys[1].as_bytes())
                )
            ),
            0
        );
        assert!(!blocked(&keys[1]));
        assert_eq!(waits(), (0, 0, false, 0));
        // Two owners blocked at different times on the same socket: the
        // first one's expiry takes only its waiter; the registration stays
        // for the second until it too ends.
        assert_eq!(
            uapi_set(
                &device,
                &format!(
                    "public_key={}
pmtu_policy=endpoint_preferred

",
                    encode_hex(keys[0].as_bytes())
                )
            ),
            0
        );
        block_only(1, &[&keys[0]]);
        service(5_000);
        block_only(1, &[&keys[1]]);
        assert!(blocked(&keys[0]) && blocked(&keys[1]));
        assert_eq!(waits(), (1, 2, false, 1));
        service(11_000);
        assert!(!blocked(&keys[0]) && blocked(&keys[1]));
        assert_eq!(
            waits(),
            (1, 1, false, 1),
            "the second owner keeps the registration"
        );
        reap_due();
        assert_eq!(waits(), (1, 1, false, 1));
        service(5_000);
        assert!(!blocked(&keys[1]));
        assert_eq!(waits(), (1, 0, true, 1));
        reap_due();
        assert_eq!(waits(), (0, 0, false, 0));
        // Removal: nothing of the peer is retained by the poller.
        block(1);
        let peer = device.read().peers.get(&keys[1]).cloned().unwrap();
        assert_eq!(
            uapi_set(
                &device,
                &format!(
                    "public_key={}\nremove=true\n\n",
                    encode_hex(keys[1].as_bytes())
                )
            ),
            0
        );
        assert_eq!(waits(), (0, 0, false, 0));
        assert_eq!(Arc::strong_count(&peer), 1);
    }

    /// Mandatory WG response admission through the real Device: UAPI, the
    /// shared socket's event dispatch and the production anonymous ingress.
    /// While the Device's response to a remote initiation is blocked and owns
    /// the response class, a second remote initiation is refused before its
    /// commit (counted, the owned response's bytes untouched, nothing sent);
    /// once the blocked response leaves, the identical second initiation is
    /// answered exactly once and completes the remote's handshake -- it was
    /// never consumed.
    #[test]
    #[cfg(target_os = "linux")]
    fn pmtu_wg_response_device_dispatch_retry() {
        use crate::device::udp_diagnostics::{FaultRule, Op, Site, Step};
        use crate::device::{dispatch_one, pmtu, Flow};
        use crate::noise::{Tunn, TunnResult};
        let _diag = crate::device::udp_diagnostics::diag_lock();
        let (device, _tun_peer, _api_peer) = socket_device();
        let process = Arc::new(pmtu::ProcessPmtu::with_manual_clock(1_000));
        device
            .read()
            .try_writeable(|_| {}, |d| d.set_pmtu_process(Arc::clone(&process)))
            .unwrap();
        let device_public = x25519::PublicKey::from(&x25519::StaticSecret::from([1u8; 32]));
        let remote_secret = x25519::StaticSecret::from([2u8; 32]);
        let remote_public = x25519::PublicKey::from(&remote_secret);
        let remote = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        remote.set_nonblocking(true).unwrap();
        assert_eq!(
            uapi_set(
                &device,
                &format!("private_key={}\nlisten_port=0\n\n", "01".repeat(32))
            ),
            0
        );
        assert_eq!(
            uapi_set(
                &device,
                &format!(
                    "public_key={}\nendpoint={}\npmtu_policy=endpoint_preferred\n\n",
                    encode_hex(remote_public.as_bytes()),
                    remote.local_addr().unwrap()
                )
            ),
            0
        );
        let to = std::net::SocketAddr::from(([127, 0, 0, 1], device.read().listen_port));
        let mut tunn = Tunn::new_with_obfuscation(
            remote_secret,
            device_public,
            None,
            None,
            9,
            None,
            Default::default(),
            Default::default(),
        )
        .unwrap();
        // Each initiation is stamped later than the last (the handshake reads
        // the mock clock, which only the tests move).
        let initiation = |tunn: &mut Tunn| {
            #[cfg(feature = "mock-instant")]
            mock_instant::thread_local::MockClock::advance(std::time::Duration::from_millis(1));
            let mut buf = vec![0u8; 2048];
            match tunn.format_handshake_initiation(&mut buf, true) {
                TunnResult::WriteToNetwork(p) => p.to_vec(),
                other => panic!("{:?}", other),
            }
        };
        let with_owner = |d: &Device, f: &dyn Fn(&pmtu::PeerPmtu) -> bool| {
            f(d.peers
                .get(&remote_public)
                .unwrap()
                .lock()
                .pmtu
                .as_ref()
                .unwrap())
        };
        let state = || {
            let d = device.read();
            let p = d.peers.get(&remote_public).unwrap().lock();
            let o = p.pmtu.as_ref().unwrap();
            (
                o.counters(),
                o.output_bytes(pmtu::Class::Response).map(<[u8]>::to_vec),
                o.emitted
                    .iter()
                    .filter(|(k, _)| *k == pmtu::Kind::WgResponse)
                    .count(),
            )
        };
        let dispatch_until = |done: &dyn Fn(&Device) -> bool| {
            let mut d = device.read();
            let queue = Arc::clone(&d.queue);
            let mut t = thread_data(&d);
            for _ in 0..500 {
                if done(&d) {
                    return true;
                }
                assert!(matches!(
                    dispatch_one(&queue, &mut d, &mut t, -1),
                    Flow::Continue
                ));
            }
            done(&d)
        };
        let received = || {
            let mut got = Vec::new();
            let mut buf = [0u8; 2048];
            while let Ok((n, _)) = remote.recv_from(&mut buf) {
                got.push(buf[..n].to_vec());
            }
            got
        };
        // The Device's response to the first initiation blocks (every PMTU
        // send fails with EAGAIN): it owns the response class.
        device.read().udp_diag.plan(vec![FaultRule {
            op: Op::Send,
            site: Some(Site::PmtuShared),
            socket: None,
            dest: None,
            script: vec![Step::Fail(libc::EAGAIN); 1_000],
        }]);
        remote.send_to(&initiation(&mut tunn), to).unwrap();
        assert!(dispatch_until(
            &|d| with_owner(d, &|o| o.output_blocked(pmtu::Class::Response))
        ));
        let (_, held, responses) = state();
        assert_eq!(responses, 1);
        // The second initiation is refused before its commit.
        let second = initiation(&mut tunn);
        remote.send_to(&second, to).unwrap();
        assert!(dispatch_until(&|d| with_owner(d, &|o| o
            .counters()
            .response_refused
            == 1)));
        let (counters, bytes, responses) = state();
        assert_eq!(bytes, held, "the owned response is untouched");
        assert_eq!((responses, counters.response_dropped), (1, 0));
        assert!(received().is_empty(), "nothing was sent");
        // The blocked response leaves once the sends succeed.
        device.read().udp_diag.plan(Vec::new());
        assert!(dispatch_until(
            &|d| !with_owner(d, &|o| o.output_blocked(pmtu::Class::Response))
        ));
        let got = received();
        assert_eq!(got, vec![held.clone().unwrap()]);
        // The identical second initiation is answered exactly once.
        remote.send_to(&second, to).unwrap();
        assert!(dispatch_until(&|d| with_owner(d, &|o| o
            .emitted
            .iter()
            .filter(|(k, _)| *k == pmtu::Kind::WgResponse)
            .count()
            == 2)));
        let mut answer = Vec::new();
        for _ in 0..100 {
            answer.extend(received());
            if !answer.is_empty() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert_eq!(answer.len(), 1, "exactly one answer");
        let mut buf = vec![0u8; 2048];
        assert!(
            matches!(
                tunn.decapsulate(None, &answer[0], &mut buf),
                TunnResult::WriteToNetwork(_)
            ),
            "the answer completes the remote's current handshake"
        );
        let (counters, _, responses) = state();
        assert_eq!(
            (
                responses,
                counters.response_refused,
                counters.response_dropped
            ),
            (2, 1, 0)
        );
    }
}
