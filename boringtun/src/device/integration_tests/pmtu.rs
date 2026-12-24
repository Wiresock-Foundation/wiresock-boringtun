// Copyright (c) 2026 Vadim Smirnov (doing business as WireSock). All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

//! DPLPMTUD Task 6 integration scenarios through two production Devices.
//!
//! Each scenario runs two whole Devices -- UAPI `set=1`/`get=1`, TUN, the
//! shared or connected receive handlers, the 250 ms timer round, the 10 ms due
//! tick and the qualified socket factory -- on socketpair TUN and UAPI
//! descriptors, without root. Their UDP path is a loopback relay owned by the
//! test. The relay is the network: it forwards whole datagrams, drops any
//! datagram above its per-direction ceiling without a word (all outer ICMP
//! "blocked": nothing ever reports the drop), and applies scripted or seeded
//! loss, duplication, reordering and replay. It logs every datagram's length,
//! WireGuard message type, direction, time and verdict. That log is the
//! independent observation: it never parses product state, so a sizing,
//! counting or delivery claim is checked against what actually crossed it.
//!
//! Time is one manual process clock shared by every worker (`ProcessPmtu`'s
//! test clock), advanced by the test in steps of at most one second, so the
//! profile's real 16/30/600-second timers are exercised unchanged without
//! waiting for them. Nothing here mints evidence or touches a controller: a
//! confirmation only ever comes from the other Device's authenticated answer
//! to a datagram that crossed the relay.
//!
//! Every test prints `T6OBS` lines (one JSON object each) for the Task 6
//! matrix harness (`tests/pmtu/task6_matrix.py`), which evaluates them
//! against `tests/pmtu/task6_scenarios.json`. The assertions here are the
//! in-process gate; the harness keeps the per-cell record.
//!
//! Clock domains. The scenarios advance only the PMTU process clock, by up
//! to tens of minutes per test, while WireGuard's own timers must not run:
//! with `mock-instant` they read per-thread mock time, frozen in the
//! Device workers. Without it the two clocks diverge and the scenarios are
//! meaningless, so they are compiled only with `mock-instant`. The native
//! fixture tests at the end use one real clock for both and run in every
//! Device build.
//!
//! Resources. Each scenario runs its body in a child process of this test
//! binary (`isolated`), under a watchdog: whatever the child holds dies with
//! it, the parent's descriptor table and the rest of a parallel suite are
//! untouched, and a hang is a bounded, recorded failure instead of a stuck
//! suite. (The event queue's own timer and notification descriptors are
//! closed when a Device is dropped; `task6_native_fixture_lifecycle` checks
//! that.)

#![cfg_attr(not(feature = "mock-instant"), allow(dead_code))]

use crate::device::pmtu::ProcessPmtu;
use crate::device::{DeviceConfig, DeviceHandle};
use crate::x25519::{PublicKey, StaticSecret};
use hex::encode;
use rand_core::OsRng;
use std::collections::HashMap;
use std::fmt::Write as _;
use std::io::{BufRead, BufReader, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::os::unix::io::IntoRawFd;
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const UAPI_OK: &str = "errno=0\n\n";
const MAX_DATAGRAM: usize = 65535;

/// Plain WireGuard sizes the relay recognizes from the wire contract alone
/// (S1-S4 zero): U of a CAP_REQ (128-byte plaintext) and of a CAP_ACK or
/// PROBE_ACK (104), the empty keepalive, and a padded 100-byte data packet.
const CAP_REQ_U: usize = 128 + 32;
const ACK_U: usize = 104 + 32;
const KEEPALIVE_U: usize = 32;
/// Inner length the scenarios use for small application data: its padded
/// plaintext (112) gives U 144, which no E message has.
const SMALL_INNER: usize = 100;
const SMALL_U: usize = 112 + 32;

/// Profile 1 timers, as the plan's bounds use them.
const T_MS: u64 = 16_000;
const TICK_MS: u64 = 1_000;

// ---------------------------------------------------------------- devices

/// One production Device on socketpair TUN and UAPI descriptors.
pub(super) struct Dev {
    handle: DeviceHandle,
    tun: UnixDatagram,
    uapi: UnixStream,
    pub(super) public: PublicKey,
}

impl Dev {
    fn new(connected: bool, process: &Arc<ProcessPmtu>) -> Dev {
        Dev::with_setting(connected, process, "")
    }

    /// A Device whose first `set=1` also carries `device_setting` (AmneziaWG
    /// device keys); `None` when that section is refused.
    fn try_with_setting(
        connected: bool,
        process: &Arc<ProcessPmtu>,
        device_setting: &str,
    ) -> Result<Dev, String> {
        let (device_end, tun) = UnixDatagram::pair().unwrap();
        let (uapi_end, uapi) = UnixStream::pair().unwrap();
        uapi.set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        uapi.set_write_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        tun.set_read_timeout(Some(Duration::from_millis(2)))
            .unwrap();
        // A Device that stops reading its TUN cannot block the test thread.
        tun.set_write_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let handle = DeviceHandle::new(
            &device_end.into_raw_fd().to_string(),
            DeviceConfig {
                n_threads: 2,
                use_connected_socket: connected,
                use_multi_queue: false,
                uapi_fd: uapi_end.into_raw_fd(),
                ..Default::default()
            },
        )
        .unwrap();
        install_process(&handle, process);
        let secret = StaticSecret::random_from_rng(OsRng);
        let public = PublicKey::from(&secret);
        let mut dev = Dev {
            handle,
            tun,
            uapi,
            public,
        };
        let setting = format!(
            "private_key={}\nlisten_port=0\n{}",
            encode(secret.to_bytes()),
            device_setting
        );
        let reply = dev.set(setting.trim_end());
        if reply != UAPI_OK {
            return Err(reply);
        }
        Ok(dev)
    }

    fn with_setting(connected: bool, process: &Arc<ProcessPmtu>, device_setting: &str) -> Dev {
        Dev::try_with_setting(connected, process, device_setting).unwrap()
    }

    fn port(&self) -> u16 {
        self.handle.device.read().listen_port
    }

    fn set(&mut self, setting: &str) -> String {
        write!(self.uapi, "set=1\n{}\n\n", setting).unwrap();
        self.reply()
    }

    fn reply(&mut self) -> String {
        let mut reader = BufReader::new(&self.uapi);
        let mut reply = String::new();
        while !reply.ends_with("\n\n") {
            if reader.read_line(&mut reply).unwrap() == 0 {
                break;
            }
        }
        reply
    }

    /// `get=1` over the production UAPI stream.
    fn get(&mut self) -> String {
        write!(self.uapi, "get=1\n\n").unwrap();
        self.reply()
    }

    /// The `pmtu_*` lines of the peer block naming `peer`.
    fn status(&mut self, peer: &PublicKey) -> Status {
        let reply = self.get();
        let key = format!("public_key={}", encode(peer.as_bytes()));
        let mut lines = HashMap::new();
        let mut inside = false;
        for line in reply.lines() {
            if line.starts_with("public_key=") {
                inside = line == key;
                continue;
            }
            if inside {
                if let Some((k, v)) = line.split_once('=') {
                    lines.insert(k.to_owned(), v.to_owned());
                }
            }
        }
        Status { lines }
    }

    /// The next packet this Device wrote to its TUN, if any is queued.
    fn tun_recv(&self) -> Option<Vec<u8>> {
        let mut buf = vec![0u8; MAX_DATAGRAM];
        self.tun.recv(&mut buf).ok().map(|n| buf[..n].to_vec())
    }

    fn tun_send(&self, packet: &[u8]) {
        self.tun.send(packet).unwrap();
    }
}

/// Give a running Device the test's process PMTU state. Its workers are
/// already in their event loops, each holding the read lock while it waits
/// for events, so the write upgrade must ask them to yield (and withdraw
/// the request once it holds the lock), exactly as the UAPI handlers do. An
/// upgrade that does not ask waits forever for a worker that never wakes
/// (`task6_native_fixture_upgrade_with_running_workers`).
fn install_process(handle: &DeviceHandle, process: &Arc<ProcessPmtu>) {
    handle
        .device
        .read()
        .try_writeable(
            |d| d.trigger_yield(),
            |d| {
                d.cancel_yield();
                d.set_pmtu_process(Arc::clone(process))
            },
        )
        .unwrap();
}

/// Give a Device the TUN facts of tunnel addresses `v4`/`v6` (/24, /64).
pub(super) fn install_tun(dev: &Dev, v4: Ipv4Addr, v6: Ipv6Addr) {
    let facts = tun_facts(v4, v6);
    let d = dev.handle.device.read();
    *d.pmtu.tun_override.lock() = Some(facts.clone());
    *d.pmtu.tun.lock() = facts;
}

/// The facts a named TUN with tunnel addresses `v4`/`v6` (/24, /64)
/// reports.
fn tun_facts(v4: Ipv4Addr, v6: Ipv6Addr) -> crate::device::pmtu::TunFacts {
    let o = v4.octets();
    crate::device::pmtu::TunFacts {
        ipv4: Some(v4),
        ipv6: Some(v6),
        ipv4_broadcasts: vec![Ipv4Addr::new(o[0], o[1], o[2], 255)],
        ipv6_prefixes: vec![(v6, 64)],
        ipv6_anycast: Vec::new(),
        known: true,
        all: vec![v4.into(), v6.into()],
    }
}

impl Drop for Dev {
    /// Stop the workers and wait for them, so a Device never outlives its
    /// fixture (its sockets and threads are released here, in order, also
    /// on unwind). The workers leave at the exit notification; their TUN
    /// and UAPI peers are this fixture's own sockets, never blocking I/O.
    fn drop(&mut self) {
        self.handle.device.read().trigger_exit();
        self.handle.wait();
    }
}

/// One peer's parsed `pmtu_*` status lines.
#[derive(Clone, Debug, Default)]
pub(super) struct Status {
    lines: HashMap<String, String>,
}

impl Status {
    fn get(&self, key: &str) -> Option<&str> {
        self.lines.get(key).map(String::as_str)
    }

    fn u(&self, key: &str) -> Option<u32> {
        self.get(key).and_then(|v| v.parse().ok())
    }

    fn state(&self) -> &str {
        self.get("pmtu_state").unwrap_or("absent")
    }

    fn is(&self, key: &str, value: &str) -> bool {
        self.get(key) == Some(value)
    }

    /// A named counter inside a comma-separated `name:value` line.
    fn counter(&self, line: &str, name: &str) -> u64 {
        self.get(line)
            .and_then(|l| {
                l.split(',').find_map(|f| {
                    let (k, v) = f.split_once(':')?;
                    (k == name).then(|| v.parse().ok())?
                })
            })
            .unwrap_or(0)
    }

    fn summary(&self) -> String {
        let mut keys: Vec<_> = self
            .lines
            .keys()
            .filter(|k| k.starts_with("pmtu_"))
            .collect();
        keys.sort();
        let mut s = String::new();
        for k in keys {
            let _ = write!(s, "{}={} ", k, self.lines[k]);
        }
        s
    }
}

// ---------------------------------------------------------------- isolation

/// The watchdog limit of one isolated scenario.
pub(in crate::device) const SCENARIO_LIMIT: Duration = Duration::from_secs(1800);

/// Run `body` in a child process of this test binary, under a watchdog.
///
/// The parent re-executes its own test (`module::name`, exactly, one
/// thread) with `T6_CHILD` naming it; the child runs `body`. The parent
/// forwards the child's output except libtest's own framing lines, so its
/// single `test result:` stays the only one, and fails unless the child
/// exits successfully. On the deadline it records each child thread's name,
/// wait channel and kernel stack, then kills only the child.
pub(in crate::device) fn isolated(module: &str, name: &str, limit: Duration, body: impl FnOnce()) {
    if std::env::var("T6_CHILD").ok().as_deref() == Some(name) {
        body();
        return;
    }
    let path = format!(
        "{}::{}",
        module.strip_prefix("boringtun::").unwrap_or(module),
        name
    );
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([path.as_str(), "--exact", "--nocapture", "--test-threads=1"])
        .env("T6_CHILD", name)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn the isolated scenario");
    let forward = |stream: Box<dyn std::io::Read + Send>, err: bool| {
        thread::spawn(move || {
            for line in BufReader::new(stream).lines().map_while(Result::ok) {
                let framing = line.starts_with("test result:")
                    || (line.starts_with("running ") && line.ends_with(" test"))
                    || (line.starts_with("running ") && line.ends_with(" tests"));
                if framing {
                    continue;
                }
                if err {
                    eprintln!("{}", line);
                } else {
                    println!("{}", line);
                }
            }
        })
    };
    let out = forward(Box::new(child.stdout.take().unwrap()), false);
    let err = forward(Box::new(child.stderr.take().unwrap()), true);
    let deadline = Instant::now() + limit;
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break Some(status);
        }
        if Instant::now() >= deadline {
            break None;
        }
        thread::sleep(Duration::from_millis(100));
    };
    let status = match status {
        Some(status) => status,
        None => {
            let pid = child.id();
            let mut states = String::new();
            if let Ok(tasks) = std::fs::read_dir(format!("/proc/{}/task", pid)) {
                for t in tasks.flatten() {
                    let read = |f: &str| {
                        std::fs::read_to_string(t.path().join(f)).unwrap_or_else(|e| e.to_string())
                    };
                    let _ = writeln!(
                        states,
                        "== {:?} {} {}\n{}",
                        t.file_name(),
                        read("comm").trim(),
                        read("wchan").trim(),
                        read("stack").trim()
                    );
                }
            }
            let _ = child.kill();
            let _ = child.wait();
            let _ = out.join();
            let _ = err.join();
            panic!(
                "{}: the isolated scenario did not finish within {:?}; child thread states:\n{}",
                name, limit, states
            );
        }
    };
    let _ = out.join();
    let _ = err.join();
    assert!(
        status.success(),
        "{}: the isolated scenario failed: {}",
        name,
        status
    );
}

// ---------------------------------------------------------------- relay

/// Direction across the relay.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Dir {
    AtoB = 0,
    BtoA = 1,
}

/// What the relay did with one datagram.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Verdict {
    Forwarded,
    /// Above the direction's ceiling: a silent black hole.
    Oversize,
    /// A scripted or seeded loss.
    Lost,
    /// Dropped by a length filter (for example, every ACK).
    Filtered,
    /// Held back and released after the next datagram.
    Held,
    /// Forwarded twice.
    Duplicated,
}

/// One logged datagram.
#[derive(Clone, Copy, Debug)]
pub(super) struct Record {
    pub(super) at: u64,
    pub(super) dir: Dir,
    pub(super) len: usize,
    /// The first byte: WireGuard's message type when no H1-H4 remap applies.
    pub(super) kind: u8,
    /// A transport message's receiver index (bytes 4..8): which session
    /// it was sealed on. `None` for other message types.
    pub(super) receiver: Option<u32>,
    pub(super) verdict: Verdict,
}

/// A deterministic xorshift generator: seeded schedules are reproducible
/// and retained by seed alone.
#[derive(Clone, Copy, Debug)]
pub(super) struct Rng(u64);

impl Rng {
    pub(super) fn new(seed: u64) -> Rng {
        Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1)
    }

    pub(super) fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    /// True with probability `percent`/100.
    pub(super) fn chance(&mut self, percent: u64) -> bool {
        self.next() % 100 < percent
    }
}

/// One direction's network behavior.
#[derive(Clone, Debug)]
pub(super) struct Path {
    /// The largest UDP payload that crosses; larger ones vanish.
    pub(super) max_u: usize,
    /// Every datagram of one of these lengths is dropped.
    pub(super) drop_lens: Vec<usize>,
    /// The next `n` datagrams of this length are dropped, then it passes.
    pub(super) drop_next: Vec<(usize, u32)>,
    /// Seeded impairment, if any.
    pub(super) impair: Option<Impair>,
}

/// Seeded independent loss with optional two-packet bursts, duplication
/// and one-deep reordering.
#[derive(Clone, Debug)]
pub(super) struct Impair {
    pub(super) rng: Rng,
    pub(super) loss_percent: u64,
    /// After a loss, also drop the next datagram (a two-packet burst).
    pub(super) burst: bool,
    pub(super) dup_percent: u64,
    pub(super) reorder_percent: u64,
    pub(super) burst_pending: bool,
}

impl Path {
    fn open(max_u: usize) -> Path {
        Path {
            max_u,
            drop_lens: Vec::new(),
            drop_next: Vec::new(),
            impair: None,
        }
    }
}

struct RelayState {
    paths: [Path; 2],
    log: Vec<Record>,
    /// A held datagram per direction, released after the next one.
    held: [Option<Vec<u8>>; 2],
    /// Datagrams the test asked to retain, by direction, for later replay.
    keep: [Vec<(u64, Vec<u8>)>; 2],
    keep_lens: Vec<(Dir, usize)>,
}

/// A loopback UDP relay between two Devices. A sends to `to_b` and B sees
/// the datagram from `to_a`; B sends to `to_a` and A sees it from `to_b`.
pub(super) struct Relay {
    pub(super) to_b: SocketAddr,
    pub(super) to_a: SocketAddr,
    state: Arc<Mutex<RelayState>>,
    stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
    /// Socket facing A (A's datagrams arrive here, B's leave here to A).
    face_a: Arc<UdpSocket>,
    face_b: Arc<UdpSocket>,
    a_addr: SocketAddr,
    b_addr: SocketAddr,
    process: Arc<ProcessPmtu>,
}

impl Relay {
    fn new(ipv6: bool, a_port: u16, b_port: u16, process: &Arc<ProcessPmtu>) -> Relay {
        let host: IpAddr = if ipv6 {
            Ipv6Addr::LOCALHOST.into()
        } else {
            Ipv4Addr::LOCALHOST.into()
        };
        let face_a = Arc::new(UdpSocket::bind(SocketAddr::new(host, 0)).unwrap());
        let face_b = Arc::new(UdpSocket::bind(SocketAddr::new(host, 0)).unwrap());
        for s in [&face_a, &face_b] {
            s.set_read_timeout(Some(Duration::from_millis(5))).unwrap();
        }
        let state = Arc::new(Mutex::new(RelayState {
            paths: [Path::open(MAX_DATAGRAM), Path::open(MAX_DATAGRAM)],
            log: Vec::new(),
            held: [None, None],
            keep: [Vec::new(), Vec::new()],
            keep_lens: Vec::new(),
        }));
        let mut relay = Relay {
            to_b: face_a.local_addr().unwrap(),
            to_a: face_b.local_addr().unwrap(),
            state,
            stop: Arc::new(AtomicBool::new(false)),
            threads: Vec::new(),
            face_a,
            face_b,
            a_addr: SocketAddr::new(host, a_port),
            b_addr: SocketAddr::new(host, b_port),
            process: Arc::clone(process),
        };
        relay.spawn(Dir::AtoB);
        relay.spawn(Dir::BtoA);
        relay
    }

    fn spawn(&mut self, dir: Dir) {
        let (from, to, dst) = match dir {
            Dir::AtoB => (
                Arc::clone(&self.face_a),
                Arc::clone(&self.face_b),
                self.b_addr,
            ),
            Dir::BtoA => (
                Arc::clone(&self.face_b),
                Arc::clone(&self.face_a),
                self.a_addr,
            ),
        };
        let state = Arc::clone(&self.state);
        let stop = Arc::clone(&self.stop);
        let process = Arc::clone(&self.process);
        self.threads.push(thread::spawn(move || {
            let mut buf = vec![0u8; MAX_DATAGRAM];
            while !stop.load(Ordering::Relaxed) {
                let n = match from.recv_from(&mut buf) {
                    Ok((n, _)) => n,
                    Err(_) => continue,
                };
                let at = process.now().0;
                let datagram = buf[..n].to_vec();
                let sends = {
                    let mut st = state.lock().unwrap();
                    st.judge(dir, at, datagram)
                };
                for d in sends {
                    let _ = to.send_to(&d, dst);
                }
            }
        }));
    }

    fn with<R>(&self, f: impl FnOnce(&mut RelayState) -> R) -> R {
        f(&mut self.state.lock().unwrap())
    }

    pub(super) fn set_path(&self, dir: Dir, path: Path) {
        self.with(|s| s.paths[dir as usize] = path);
    }

    pub(super) fn set_max(&self, dir: Dir, max_u: usize) {
        self.with(|s| s.paths[dir as usize].max_u = max_u);
    }

    pub(super) fn log(&self) -> Vec<Record> {
        self.with(|s| s.log.clone())
    }

    /// Retain every future datagram of `len` crossing `dir`, for replay.
    pub(super) fn keep(&self, dir: Dir, len: usize) {
        self.with(|s| s.keep_lens.push((dir, len)));
    }

    pub(super) fn kept(&self, dir: Dir) -> Vec<(u64, Vec<u8>)> {
        self.with(|s| s.keep[dir as usize].clone())
    }

    /// Send raw bytes to `dir`'s destination from the relay's own face,
    /// bypassing the path (a replay, an injection or a truncation).
    pub(super) fn inject(&self, dir: Dir, bytes: &[u8]) {
        let (sock, dst) = match dir {
            Dir::AtoB => (&self.face_b, self.b_addr),
            Dir::BtoA => (&self.face_a, self.a_addr),
        };
        sock.send_to(bytes, dst).unwrap();
    }
}

impl RelayState {
    fn judge(&mut self, dir: Dir, at: u64, datagram: Vec<u8>) -> Vec<Vec<u8>> {
        let len = datagram.len();
        let kind = datagram.first().copied().unwrap_or(0);
        if self.keep_lens.contains(&(dir, len)) {
            self.keep[dir as usize].push((at, datagram.clone()));
        }
        let path = &mut self.paths[dir as usize];
        let mut verdict = Verdict::Forwarded;
        if len > path.max_u {
            verdict = Verdict::Oversize;
        } else if path.drop_lens.contains(&len) {
            verdict = Verdict::Filtered;
        } else if let Some(entry) = path.drop_next.iter_mut().find(|(l, n)| *l == len && *n > 0) {
            entry.1 -= 1;
            verdict = Verdict::Lost;
        } else if let Some(imp) = path.impair.as_mut() {
            if imp.burst_pending {
                imp.burst_pending = false;
                verdict = Verdict::Lost;
            } else if imp.rng.chance(imp.loss_percent) {
                imp.burst_pending = imp.burst;
                verdict = Verdict::Lost;
            } else if imp.rng.chance(imp.dup_percent) {
                verdict = Verdict::Duplicated;
            } else if imp.rng.chance(imp.reorder_percent) {
                verdict = Verdict::Held;
            }
        }
        let receiver = (kind == 4 && len >= 16)
            .then(|| u32::from_le_bytes([datagram[4], datagram[5], datagram[6], datagram[7]]));
        self.log.push(Record {
            at,
            dir,
            len,
            kind,
            receiver,
            verdict,
        });
        let mut out = Vec::new();
        match verdict {
            Verdict::Forwarded => {
                out.push(datagram);
                // A held datagram is released after the next one passes:
                // one-deep reordering.
                if let Some(h) = self.held[dir as usize].take() {
                    out.push(h);
                }
            }
            Verdict::Duplicated => {
                out.push(datagram.clone());
                out.push(datagram);
            }
            Verdict::Held => {
                if let Some(h) = self.held[dir as usize].replace(datagram) {
                    out.push(h);
                }
            }
            Verdict::Oversize | Verdict::Lost | Verdict::Filtered => {}
        }
        out
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
    }
}

// ---------------------------------------------------------------- packets

/// An IPv4 packet of exactly `len` bytes: protocol 253 (experimentation),
/// DF as given, `tag` in the identification and the payload.
pub(super) fn packet_v4(src: Ipv4Addr, dst: Ipv4Addr, len: usize, tag: u16, df: bool) -> Vec<u8> {
    let mut p = vec![0u8; len];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(len as u16).to_be_bytes());
    p[4..6].copy_from_slice(&tag.to_be_bytes());
    if df {
        p[6] = 0x40;
    }
    p[8] = 64;
    p[9] = 253;
    p[12..16].copy_from_slice(&src.octets());
    p[16..20].copy_from_slice(&dst.octets());
    let sum = checksum(&p[..20]);
    p[10..12].copy_from_slice(&sum.to_be_bytes());
    for (i, b) in p[20..].iter_mut().enumerate() {
        *b = (i as u16).wrapping_mul(7).wrapping_add(tag) as u8;
    }
    p
}

/// An IPv6 packet of exactly `len` bytes (next header 253).
pub(super) fn packet_v6(src: Ipv6Addr, dst: Ipv6Addr, len: usize, tag: u16) -> Vec<u8> {
    let mut p = vec![0u8; len];
    p[0] = 0x60;
    p[4..6].copy_from_slice(&((len - 40) as u16).to_be_bytes());
    p[6] = 253;
    p[7] = 64;
    p[8..24].copy_from_slice(&src.octets());
    p[24..40].copy_from_slice(&dst.octets());
    for (i, b) in p[40..].iter_mut().enumerate() {
        *b = (i as u16).wrapping_mul(7).wrapping_add(tag) as u8;
    }
    p
}

fn checksum(header: &[u8]) -> u16 {
    let mut sum: u32 = header
        .chunks(2)
        .map(|w| u32::from(u16::from_be_bytes([w[0], w[1].min(255)])))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

// ---------------------------------------------------------------- pair

/// Inner addresses of the pair.
const IP_A: Ipv4Addr = Ipv4Addr::new(10, 96, 0, 1);
const IP_B: Ipv4Addr = Ipv4Addr::new(10, 96, 0, 2);
const IP6_A: Ipv6Addr = Ipv6Addr::new(0xfd96, 0, 0, 0, 0, 0, 0, 1);
const IP6_B: Ipv6Addr = Ipv6Addr::new(0xfd96, 0, 0, 0, 0, 0, 0, 2);

/// Two Devices joined through a relay.
pub(super) struct Pair {
    pub(super) process: Arc<ProcessPmtu>,
    pub(super) a: Dev,
    pub(super) b: Dev,
    pub(super) relay: Relay,
    tag: u16,
    /// Every inner packet the test put into A's TUN, by tag.
    pub(super) sent_by_a: Vec<(u16, Vec<u8>)>,
    /// Everything each Device wrote to its TUN, in order.
    pub(super) a_inbox: Vec<Vec<u8>>,
    pub(super) b_inbox: Vec<Vec<u8>>,
    /// Period of A's (B's) background application packets, if any.
    pub(super) traffic: Option<u64>,
    last_traffic: u64,
    pub(super) traffic_b: Option<u64>,
    last_traffic_b: u64,
    /// Inner length of the background packets.
    pub(super) traffic_len: usize,
    /// Clock steps between status checks in `run_until`.
    pub(super) every: u64,
}

/// Per-peer PMTU keys for one side.
#[derive(Clone, Debug)]
pub(super) struct Side {
    pub(super) policy: &'static str,
    pub(super) extra: String,
    pub(super) activate: bool,
}

impl Side {
    pub(super) fn policy(policy: &'static str) -> Side {
        Side {
            policy,
            extra: String::new(),
            activate: false,
        }
    }

    pub(super) fn activated(mut self) -> Side {
        self.activate = true;
        self
    }

    pub(super) fn with(mut self, line: &str) -> Side {
        self.extra.push_str(line);
        self.extra.push('\n');
        self
    }

    /// The PMTU keys of this side's peer section. An activation is not among
    /// them: `Pair::on_process` applies it once both peers are configured.
    fn keys(&self) -> String {
        let mut s = String::new();
        if self.policy != "legacy" {
            let _ = writeln!(s, "pmtu_policy={}", self.policy);
        }
        s.push_str(&self.extra);
        s
    }
}

impl Pair {
    /// Two Devices, both on `ipv6` loopback when asked, with the relay
    /// between them and both directions open.
    pub(super) fn new(ipv6: bool, connected: bool, a: Side, b: Side) -> Pair {
        Pair::with_devices(ipv6, connected, a, b, "")
    }

    pub(super) fn with_devices(
        ipv6: bool,
        connected: bool,
        a: Side,
        b: Side,
        device_setting: &str,
    ) -> Pair {
        let process = Arc::new(ProcessPmtu::with_manual_clock(1));
        Pair::on_process(process, ipv6, connected, a, b, device_setting)
    }

    /// As `with_devices`, on `process` (a real clock for native tests).
    pub(super) fn on_process(
        process: Arc<ProcessPmtu>,
        ipv6: bool,
        connected: bool,
        a: Side,
        b: Side,
        device_setting: &str,
    ) -> Pair {
        Pair::on_process_tun(process, ipv6, connected, a, b, device_setting, false)
    }

    /// As `on_process`; with `tun`, each Device's TUN facts (its tunnel
    /// addresses, which a socketpair TUN cannot report) are installed
    /// before any peer section, as a named TUN's would be read.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn on_process_tun(
        process: Arc<ProcessPmtu>,
        ipv6: bool,
        connected: bool,
        a: Side,
        b: Side,
        device_setting: &str,
        tun: bool,
    ) -> Pair {
        let mut dev_a = Dev::with_setting(connected, &process, device_setting);
        let mut dev_b = Dev::with_setting(connected, &process, device_setting);
        if tun {
            install_tun(&dev_a, IP_A, IP6_A);
            install_tun(&dev_b, IP_B, IP6_B);
        }
        let relay = Relay::new(ipv6, dev_a.port(), dev_b.port(), &process);
        let peer_b = format!(
            "public_key={}\nendpoint={}\nallowed_ip={}/32\nallowed_ip={}/128\n{}",
            encode(dev_b.public.as_bytes()),
            relay.to_b,
            IP_B,
            IP6_B,
            a.keys()
        );
        assert_eq!(dev_a.set(peer_b.trim_end()), UAPI_OK, "A's peer section");
        let peer_a = format!(
            "public_key={}\nendpoint={}\nallowed_ip={}/32\nallowed_ip={}/128\n{}",
            encode(dev_a.public.as_bytes()),
            relay.to_a,
            IP_A,
            IP6_A,
            b.keys()
        );
        assert_eq!(dev_b.set(peer_a.trim_end()), UAPI_OK, "B's peer section");
        // An explicit activation asks for a WireGuard handshake at once, sent
        // by a Device worker at its next due tick. It is applied only after
        // both peer sections: an initiation that reaches a Device that does not
        // know its sender yet is dropped, and under mock time the workers'
        // Noise clocks never advance, so it would never be retransmitted (on
        // the native clock Noise resends it after REKEY_TIMEOUT).
        let activate = |dev: &mut Dev, side: &Side, peer: &PublicKey, name: &str| {
            if side.activate {
                let section = format!("public_key={}\npmtu_activate=true", encode(peer.as_bytes()));
                assert_eq!(dev.set(&section), UAPI_OK, "{}'s activation", name);
            }
        };
        let (public_a, public_b) = (dev_a.public, dev_b.public);
        activate(&mut dev_a, &a, &public_b, "A");
        activate(&mut dev_b, &b, &public_a, "B");
        Pair {
            process,
            a: dev_a,
            b: dev_b,
            relay,
            tag: 0,
            sent_by_a: Vec::new(),
            a_inbox: Vec::new(),
            b_inbox: Vec::new(),
            traffic: None,
            last_traffic: 0,
            traffic_b: None,
            last_traffic_b: 0,
            traffic_len: SMALL_INNER,
            every: 4,
        }
    }

    pub(super) fn now(&self) -> u64 {
        self.process.now().0
    }

    /// A's status of its peer B.
    pub(super) fn a_status(&mut self) -> Status {
        let b = self.b.public;
        self.a.status(&b)
    }

    pub(super) fn b_status(&mut self) -> Status {
        let a = self.a.public;
        self.b.status(&a)
    }

    pub(super) fn next_tag(&mut self) -> u16 {
        self.tag = self.tag.wrapping_add(1);
        self.tag
    }

    /// Put an inner IPv4 packet A -> B into A's TUN.
    pub(super) fn a_sends(&mut self, len: usize, df: bool) -> Vec<u8> {
        let tag = self.next_tag();
        let p = packet_v4(IP_A, IP_B, len, tag, df);
        self.a.tun_send(&p);
        self.sent_by_a.push((tag, p.clone()));
        p
    }

    pub(super) fn a_sends_v6(&mut self, len: usize) -> Vec<u8> {
        let tag = self.next_tag();
        let p = packet_v6(IP6_A, IP6_B, len, tag);
        self.a.tun_send(&p);
        self.sent_by_a.push((tag, p.clone()));
        p
    }

    pub(super) fn b_sends(&mut self, len: usize) -> Vec<u8> {
        let tag = self.next_tag();
        let p = packet_v4(IP_B, IP_A, len, tag, false);
        self.b.tun_send(&p);
        p
    }

    /// Advance the shared clock by `step` ms and give the workers a moment.
    pub(super) fn step(&self, step: u64) {
        self.process.advance_manual(step);
        thread::sleep(Duration::from_millis(2));
    }

    /// Advance in `step`-ms increments until `done` (checked on a fresh A
    /// status every `self.every` steps) or `limit_ms` of clock time passes.
    /// While running, both TUNs are drained into the inboxes and, if
    /// `traffic` (`traffic_b`) is set, A (B) sends one small application
    /// packet every that many ms: real application activity, which
    /// discovery needs to keep searching.
    pub(super) fn run_until(
        &mut self,
        limit_ms: u64,
        step: u64,
        done: impl FnMut(&mut Pair, &Status) -> bool,
    ) -> Option<Status> {
        self.run_until_on(false, limit_ms, step, done)
    }

    /// As `run_until`, watching B's status of A when `watch_b`.
    pub(super) fn run_until_on(
        &mut self,
        watch_b: bool,
        limit_ms: u64,
        step: u64,
        mut done: impl FnMut(&mut Pair, &Status) -> bool,
    ) -> Option<Status> {
        assert!(
            step * self.every <= TICK_MS,
            "a timely tick is at most one second"
        );
        let end = self.now() + limit_ms;
        loop {
            self.drain();
            self.background();
            let s = if watch_b {
                self.b_status()
            } else {
                self.a_status()
            };
            if done(self, &s) {
                return Some(s);
            }
            if self.now() >= end {
                return None;
            }
            for _ in 0..self.every {
                self.step(step);
            }
        }
    }

    /// The background application packets that are due.
    fn background(&mut self) {
        let now = self.now();
        if let Some(every) = self.traffic {
            if now >= self.last_traffic + every {
                self.last_traffic = now;
                let len = self.traffic_len;
                self.a_sends(len, false);
            }
        }
        if let Some(every) = self.traffic_b {
            if now >= self.last_traffic_b + every {
                self.last_traffic_b = now;
                let len = self.traffic_len;
                self.b_sends(len);
            }
        }
    }

    /// Move everything both Devices wrote to their TUNs into the inboxes.
    pub(super) fn drain(&mut self) {
        while let Some(p) = self.b.tun_recv() {
            self.b_inbox.push(p);
        }
        while let Some(p) = self.a.tun_recv() {
            self.a_inbox.push(p);
        }
    }

    /// Step the clock `steps` times by 10 ms, draining the TUNs.
    pub(super) fn settle(&mut self, steps: usize) {
        for _ in 0..steps {
            self.drain();
            self.step(10);
        }
        self.drain();
    }

    /// Whether B received exactly `p`, and how many times.
    pub(super) fn b_got(&self, p: &[u8]) -> usize {
        self.b_inbox.iter().filter(|q| q.as_slice() == p).count()
    }

    /// A's datagrams of an oversize length were E requests, never ordinary
    /// output: each distinct dropped length was attempted at most
    /// `per_length` times (three attempts per candidate) and none of them
    /// is a length the scenario's data used.
    pub(super) fn oversize_drops_are_probes(&self, dir: Dir, per_length: usize) -> Vec<usize> {
        let log = self.relay.log();
        let mut by_len: HashMap<usize, usize> = HashMap::new();
        for r in log
            .iter()
            .filter(|r| r.dir == dir && r.verdict == Verdict::Oversize)
        {
            *by_len.entry(r.len).or_default() += 1;
        }
        for (len, n) in &by_len {
            assert!(
                *n <= per_length,
                "{:?}: {} oversize datagrams of U {} (only a probe may exceed the cap)",
                dir,
                n,
                len
            );
            assert_ne!(*len, SMALL_U, "small data exceeded the path");
        }
        let mut lens: Vec<_> = by_len.into_keys().collect();
        lens.sort_unstable();
        lens
    }
}

/// One `T6OBS` observation line for the matrix harness.
pub(super) fn observe(row: &str, subcase: &str, fields: &[(&str, String)]) {
    let mut s = format!("T6OBS {{\"row\":\"{}\",\"subcase\":\"{}\"", row, subcase);
    for (k, v) in fields {
        let quoted = v.parse::<i64>().is_err() && v != "true" && v != "false";
        if quoted {
            let _ = write!(s, ",\"{}\":\"{}\"", k, v.replace('"', "'"));
        } else {
            let _ = write!(s, ",\"{}\":{}", k, v);
        }
    }
    s.push('}');
    println!("{}", s);
}

/// Datagram counts by (direction, length) and verdict, for failure messages.
fn histogram(log: &[Record]) -> String {
    let mut by: std::collections::BTreeMap<(u8, usize, String), usize> = Default::default();
    for r in log {
        *by.entry((r.dir as u8, r.len, format!("{:?}", r.verdict)))
            .or_default() += 1;
    }
    format!("{:?}", by)
}

/// A's capability requests (A -> B, U `CAP_REQ_U`) by WireGuard session.
#[derive(Debug)]
pub(super) struct Cycles {
    /// (receiver index, requests) per session, in order of first request.
    pub(super) sessions: Vec<(u32, usize)>,
    /// Requests in the last session's cycle.
    pub(super) final_cycle: usize,
    /// Milliseconds between consecutive requests, across sessions.
    pub(super) gaps: Vec<u64>,
}

/// Capability cycles of a legacy-peer run, or why they break the rules. A
/// session change (a second handshake: A's own activation can start one
/// before the responder session it just made is confirmed by the peer's
/// first data) ends a cycle and starts a new one with three attempts of its
/// own. So: at most three requests per session, sessions not interleaved
/// (a cycle is abandoned only by the next session), and every two
/// consecutive requests at least 1 s apart, also across sessions.
pub(super) fn request_cycles(log: &[Record]) -> Result<Cycles, String> {
    let reqs: Vec<&Record> = log
        .iter()
        .filter(|r| r.dir == Dir::AtoB && r.len == CAP_REQ_U)
        .collect();
    let mut sessions: Vec<(u32, usize)> = Vec::new();
    let mut last: Option<u32> = None;
    for r in &reqs {
        let rx = r
            .receiver
            .ok_or("a request that is not a transport message")?;
        if last != Some(rx) && sessions.iter().any(|(s, _)| *s == rx) {
            return Err(format!("sessions interleave: {:?}", sessions));
        }
        last = Some(rx);
        match sessions.iter_mut().find(|(s, _)| *s == rx) {
            Some(e) => e.1 += 1,
            None => sessions.push((rx, 1)),
        }
    }
    if let Some(e) = sessions.iter().find(|e| e.1 > 3) {
        return Err(format!("{} requests in session {:08x}", e.1, e.0));
    }
    let gaps: Vec<u64> = reqs.windows(2).map(|w| w[1].at - w[0].at).collect();
    if let Some(g) = gaps.iter().find(|g| **g < 1000) {
        return Err(format!("requests {} ms apart: {:?}", g, gaps));
    }
    Ok(Cycles {
        final_cycle: sessions.last().map_or(0, |e| e.1),
        sessions,
        gaps,
    })
}

/// `request_cycles` on traces with known identities: the session change
/// observed in the parallel suite (one request on the first session at
/// 751 ms, then a full cycle on the second) passes; four requests on one
/// session, a request under 1 s after the previous one in another session,
/// and interleaved sessions do not.
#[test]
fn task6_legacy_request_cycles_by_session() {
    let req = |at: u64, rx: u32| Record {
        at,
        dir: Dir::AtoB,
        len: CAP_REQ_U,
        kind: 4,
        receiver: Some(rx),
        verdict: Verdict::Forwarded,
    };
    let observed = [req(751, 1), req(2001, 2), req(20001, 2), req(40001, 2)];
    let c = request_cycles(&observed).expect("a session change restarts the cycle");
    assert_eq!((c.sessions, c.final_cycle), (vec![(1, 1), (2, 3)], 3));
    assert_eq!(c.gaps, vec![1250, 18000, 20000]);
    let one = [req(1, 1), req(17001, 1), req(35001, 1)];
    assert_eq!(request_cycles(&one).unwrap().final_cycle, 3);
    let four = [req(1, 1), req(17001, 1), req(35001, 1), req(53001, 1)];
    assert!(request_cycles(&four).unwrap_err().contains("4 requests"));
    let fast = [req(751, 1), req(1750, 2), req(20001, 2), req(40001, 2)];
    assert!(request_cycles(&fast).unwrap_err().contains("999 ms"));
    let interleaved = [req(1, 1), req(2001, 2), req(20001, 1)];
    assert!(request_cycles(&interleaved)
        .unwrap_err()
        .contains("interleave"));
    let short = [req(751, 1), req(2001, 2), req(20001, 2)];
    assert_eq!(
        request_cycles(&short).unwrap().final_cycle,
        2,
        "the caller requires 3"
    );
}

/// The E requests A sent that crossed (or reached) the relay: every A -> B
/// transport datagram that is not keepalive or the scenario's own small
/// data. Accepted sends, observed on the wire, not proposed outputs.
pub(super) fn requests_a(log: &[Record], data_lens: &[usize]) -> Vec<Record> {
    log.iter()
        .filter(|r| {
            r.dir == Dir::AtoB
                && r.kind == 4
                && r.len != KEEPALIVE_U
                && r.len != ACK_U
                && !data_lens.contains(&r.len)
        })
        .copied()
        .collect()
}

// ---------------------------------------------------------------- scenarios

/// The admissible U for an outer MTU on a direct path with standard
/// headers: 20 (IPv4) or 40 (IPv6) bytes of IP, 8 of UDP.
pub(super) fn ceiling_u(ipv6: bool, mtu: usize) -> usize {
    mtu - if ipv6 { 48 } else { 28 }
}

/// What one search to completion observed.
pub(super) struct Search {
    pub(super) status: Status,
    /// Clock time A was activated.
    pub(super) start: u64,
    /// Clock time A first reported `complete`.
    pub(super) done_at: u64,
    /// A's E requests on the wire (CAP_REQ and PROBE), in order.
    pub(super) requests: Vec<Record>,
}

/// Run A's search over a relay whose both directions drop anything above
/// `ceiling` until A reports `complete`, with A's application active.
pub(super) fn search(pair: &mut Pair, limit_ms: u64) -> Search {
    let start = pair.now();
    pair.traffic = Some(5_000);
    pair.last_traffic = start;
    let status = pair
        .run_until(limit_ms, 250, |_, s| s.state() == "complete")
        .unwrap_or_else(|| panic!("no completion: {}", pair.a_status().summary()));
    let done_at = pair.now();
    let requests = requests_a(&pair.relay.log(), &[SMALL_U]);
    Search {
        status,
        start,
        done_at,
        requests,
    }
}

/// T6-01 and T6-02: direct IPv4 and IPv6 paths of outer MTU 1500, 1420 and
/// 1280 with every outer ICMP absent (the relay drops silently), on the
/// shared and the connected qualified socket. Base confirms, the search
/// converges to within 7 bytes of the admissible U without any PTB, no
/// ordinary datagram exceeds the path, data of the confirmed inner MPS
/// arrives whole, and the search takes at most 37 accepted request sends
/// and 37 * (T + 1 s + RTT) of clock time.
#[cfg(feature = "mock-instant")]
fn task6_mtu_matrix_body() {
    for ipv6 in [false, true] {
        for connected in [false, true] {
            for mtu in [1500usize, 1420, 1280] {
                mtu_cell(ipv6, connected, mtu);
            }
        }
    }
}

fn mtu_cell(ipv6: bool, connected: bool, mtu: usize) {
    let ceiling = ceiling_u(ipv6, mtu);
    let cell = format!(
        "{}-{}-{}",
        if ipv6 { "ipv6" } else { "ipv4" },
        if connected { "connected" } else { "shared" },
        mtu
    );
    let mut pair = Pair::new(
        ipv6,
        connected,
        Side::policy("endpoint_preferred").activated(),
        Side::policy("endpoint_preferred"),
    );
    pair.relay.set_max(Dir::AtoB, ceiling);
    pair.relay.set_max(Dir::BtoA, ceiling);
    let first = pair.a_sends(SMALL_INNER, false);
    let found = search(&mut pair, 40 * 60_000);
    let s = &found.status;
    let confirmed = s.u("pmtu_confirmed_u").expect("a confirmed U") as usize;
    let operational = s.u("pmtu_operational_u").expect("an operational U") as usize;
    assert!(
        s.is("pmtu_capability", "confirmed"),
        "{}: {}",
        cell,
        s.summary()
    );
    assert!(s.is("pmtu_tier", "e"), "{}", cell);
    assert!(
        confirmed <= ceiling && ceiling - confirmed <= 7,
        "{}: confirmed {} vs ceiling {}",
        cell,
        confirmed,
        ceiling
    );
    assert!(
        operational <= ceiling,
        "{}: operational {}",
        cell,
        operational
    );
    let elapsed = found.done_at - found.start;
    let attempts = found.requests.len();
    assert!(attempts <= 37, "{}: {} accepted requests", cell, attempts);
    assert!(
        elapsed <= 37 * (T_MS + TICK_MS + 100),
        "{}: {} ms to complete",
        cell,
        elapsed
    );
    // Nothing but probes ever exceeded the path, in either direction.
    let dropped = pair.oversize_drops_are_probes(Dir::AtoB, 3);
    assert!(
        pair.oversize_drops_are_probes(Dir::BtoA, 0).is_empty(),
        "{}: B's ACKs or data exceeded the path",
        cell
    );
    // Data of exactly the confirmed inner MPS arrives whole, once.
    let mps = s.u("pmtu_inner_mps").expect("an inner MPS") as usize;
    assert_eq!(mps, operational - 32, "{}: inner MPS", cell);
    pair.traffic = None;
    pair.settle(20);
    let full = pair.a_sends(mps, true);
    pair.settle(50);
    assert_eq!(pair.b_got(&full), 1, "{}: a full-MPS packet", cell);
    assert_eq!(pair.b_got(&first), 1, "{}: the first packet", cell);
    let max_wire = pair
        .relay
        .log()
        .iter()
        .filter(|r| r.verdict != Verdict::Oversize)
        .map(|r| r.len)
        .max()
        .unwrap_or(0);
    observe(
        "T6-01",
        &cell,
        &[
            ("method", "in_process".to_owned()),
            ("ceiling_u", ceiling.to_string()),
            ("confirmed_u", confirmed.to_string()),
            ("operational_u", operational.to_string()),
            ("inner_mps", mps.to_string()),
            ("max_forwarded_u", max_wire.to_string()),
            ("oversize_lengths", format!("{:?}", dropped)),
            ("accepted_requests", attempts.to_string()),
            ("elapsed_ms", elapsed.to_string()),
            ("full_mps_delivered", "true".to_owned()),
        ],
    );
    observe(
        "T6-02",
        &cell,
        &[
            ("method", "in_process".to_owned()),
            ("width", (ceiling.max(1200) - 1200.min(ceiling)).to_string()),
            ("accepted_requests", attempts.to_string()),
            ("bound_requests", "37".to_owned()),
            ("elapsed_ms", elapsed.to_string()),
            ("bound_ms", (37 * (T_MS + TICK_MS + 100)).to_string()),
            ("successful_lower_u", confirmed.to_string()),
            (
                "request_lengths",
                format!(
                    "{:?}",
                    found.requests.iter().map(|r| r.len).collect::<Vec<_>>()
                ),
            ),
        ],
    );
}

/// T6-02 at the full width: with `pmtu_max_outer=1088` the configured U is
/// 1060, so the first target is min(base 1200, 1060) and the search spans
/// 548..1060, the width-512 case of the plan's bound (the accepted model
/// trace is `pmtu::tests::search_width_512_is_bounded`). Through two whole
/// Devices and authentic packets, for path ceilings from the maximum down
/// to the IPv4 floor, the search completes within 7 bytes of the path in at
/// most 37 accepted requests (counted on the wire, CAP_REQ included) and
/// 37 * (T + 1 s tick + RTT) of clock time, and every request is on the
/// 8-byte grid or one of the fixed targets.
#[cfg(feature = "mock-instant")]
fn task6_attempt_bound_body() {
    for ceiling in [1060usize, 900, 700, 556, 548] {
        let mut pair = Pair::new(
            false,
            false,
            Side::policy("endpoint_preferred")
                .with("pmtu_max_outer=1088")
                .activated(),
            Side::policy("endpoint_preferred"),
        );
        pair.relay.set_max(Dir::AtoB, ceiling);
        pair.relay.set_max(Dir::BtoA, ceiling);
        pair.a_sends(SMALL_INNER, false);
        let found = search(&mut pair, 40 * 60_000);
        let s = &found.status;
        let confirmed = s.u("pmtu_confirmed_u").expect("a confirmed U") as usize;
        let attempts = found.requests.len();
        let elapsed = found.done_at - found.start;
        let cell = format!("width512-ceiling{}", ceiling);
        assert!(
            confirmed <= ceiling && ceiling - confirmed <= 7,
            "{}: confirmed {} ({})",
            cell,
            confirmed,
            s.summary()
        );
        assert!(attempts <= 37, "{}: {} accepted requests", cell, attempts);
        assert!(
            elapsed <= 37 * (T_MS + TICK_MS + 100),
            "{}: {} ms",
            cell,
            elapsed
        );
        let off_grid: Vec<usize> = found
            .requests
            .iter()
            .map(|r| r.len)
            .filter(|&u| u != CAP_REQ_U && u != 548 && u != 1060 && u % 8 != 0)
            .collect();
        assert!(
            off_grid.is_empty(),
            "{}: off-grid targets {:?}",
            cell,
            off_grid
        );
        pair.oversize_drops_are_probes(Dir::AtoB, 3);
        observe(
            "T6-02",
            &cell,
            &[
                ("method", "in_process".to_owned()),
                ("width", "512".to_owned()),
                ("ceiling_u", ceiling.to_string()),
                ("accepted_requests", attempts.to_string()),
                ("bound_requests", "37".to_owned()),
                ("elapsed_ms", elapsed.to_string()),
                ("bound_ms", (37 * (T_MS + TICK_MS + 100)).to_string()),
                ("successful_lower_u", confirmed.to_string()),
                ("off_grid_targets", off_grid.len().to_string()),
                (
                    "request_lengths",
                    format!(
                        "{:?}",
                        found.requests.iter().map(|r| r.len).collect::<Vec<_>>()
                    ),
                ),
            ],
        );
    }
}

/// A pair whose A has completed a search at `ceiling` in both directions.
fn confirmed_pair(ipv6: bool, connected: bool, a: Side, b: Side, ceiling: usize) -> Pair {
    let mut pair = Pair::new(ipv6, connected, a, b);
    pair.relay.set_max(Dir::AtoB, ceiling);
    pair.relay.set_max(Dir::BtoA, ceiling);
    pair.a_sends(SMALL_INNER, false);
    let found = search(&mut pair, 40 * 60_000);
    let confirmed = found.status.u("pmtu_confirmed_u").unwrap() as usize;
    assert!(confirmed <= ceiling && ceiling - confirmed <= 7);
    pair
}

/// The time of A's first request above `above` at or after `after`.
fn first_request_after(pair: &Pair, after: u64, above: usize) -> Option<u64> {
    pair.relay
        .log()
        .iter()
        .find(|r| r.dir == Dir::AtoB && r.at >= after && r.len > above && r.len != SMALL_U)
        .map(|r| r.at)
}

/// T6-03 and T6-04: an established 1500 path falls to 1280 with every outer
/// ICMP absent, then rises again. The clamp comes within 30 s + 3 s jitter +
/// 3T + 1 s tick (82 s) and base is revalidated at once. The research above
/// base keeps the raise deadline the last completed search scheduled (the
/// accepted controller contract, `pmtu::tests::external_review_decrease`):
/// it starts no later than 660 s + tick after that completion and then
/// completes within the width-512 budget, and the one legitimate drop never
/// counts as repeated contradictions (no `contradictory_sizes` at any
/// time). User data lost in the drop is never replayed. After the rise the
/// upward search starts within 660 s + tick of the last completed search
/// and converges to the higher ceiling.
#[cfg(feature = "mock-instant")]
fn task6_drop_and_raise_body() {
    for (ipv6, connected) in [(false, false), (true, true)] {
        let cell = format!(
            "{}-{}",
            if ipv6 { "ipv6" } else { "ipv4" },
            if connected { "connected" } else { "shared" }
        );
        let (hi, lo) = (ceiling_u(ipv6, 1500), ceiling_u(ipv6, 1280));
        let mut pair = Pair::new(
            ipv6,
            connected,
            Side::policy("endpoint_preferred").activated(),
            Side::policy("endpoint_preferred"),
        );
        pair.relay.set_max(Dir::AtoB, hi);
        pair.relay.set_max(Dir::BtoA, hi);
        pair.a_sends(SMALL_INNER, false);
        let first = search(&mut pair, 40 * 60_000);
        assert_eq!(
            first.status.u("pmtu_confirmed_u"),
            Some(hi as u32),
            "{}",
            cell
        );
        let t_complete0 = first.done_at;
        let base = if ipv6 { 1232 } else { 1200 };
        let mut contradicted = false;
        // The drop: a packet of the old inner MPS is sent into it and lost.
        let t_drop = pair.now();
        pair.relay.set_max(Dir::AtoB, lo);
        pair.relay.set_max(Dir::BtoA, lo);
        let lost = pair.a_sends(hi - 32, false);
        let clamped = pair
            .run_until(10 * 60_000, 250, |_, s| {
                s.u("pmtu_operational_u")
                    .map_or(false, |u| u as usize <= lo)
            })
            .expect("a clamp");
        let t_clamp = pair.now();
        let clamp_ms = t_clamp - t_drop;
        assert!(
            clamp_ms <= 30_000 + 3_000 + 3 * T_MS + TICK_MS,
            "{}: clamp after {} ms ({})",
            cell,
            clamp_ms,
            clamped.summary()
        );
        let revalidated = pair
            .run_until(10_000, 250, |_, s| s.u("pmtu_confirmed_u").is_some())
            .expect("a fresh lower revalidation");
        assert_eq!(
            revalidated.u("pmtu_confirmed_u"),
            Some(base),
            "{}: {}",
            cell,
            revalidated.summary()
        );
        let revalidate_ms = pair.now() - t_clamp;
        let again = pair
            .run_until(30 * 60_000, 250, |_, s| {
                contradicted |= s.is("pmtu_reason", "contradictory_sizes");
                s.state() == "complete"
                    && s.u("pmtu_confirmed_u")
                        .map_or(false, |u| lo - (u as usize).min(lo) <= 7)
            })
            .expect("a new search completes");
        let t_research = pair.now();
        let confirmed = again.u("pmtu_confirmed_u").unwrap() as usize;
        // IPv6 at 1280 has nothing above its base to research: U 1232 is
        // both the base and the path. Elsewhere the research starts by the
        // retained raise deadline.
        let (start_ms, research_ms) = if lo - (base as usize) <= 7 {
            (0, 0)
        } else {
            let search_start = first_request_after(&pair, t_clamp, base as usize)
                .expect("an upward request after the clamp");
            (search_start - t_complete0, t_research - search_start)
        };
        assert!(
            start_ms <= 660_000 + TICK_MS,
            "{}: research started {} ms after the last completion",
            cell,
            start_ms
        );
        assert!(
            lo - confirmed <= 7,
            "{}: {} wire {}",
            cell,
            again.summary(),
            histogram(&pair.relay.log())
        );
        assert!(
            research_ms <= 37 * (T_MS + TICK_MS + 100),
            "{}: research took {} ms",
            cell,
            research_ms
        );
        assert!(
            !contradicted,
            "{}: one drop counted as contradictions",
            cell
        );
        pair.settle(20);
        assert_eq!(pair.b_got(&lost), 0, "{}: lost data replayed", cell);
        // The rise. `t_research` is the first status read showing the
        // completion, so the bound below is measured from no earlier than
        // the completion itself.
        pair.relay.set_max(Dir::AtoB, hi);
        pair.relay.set_max(Dir::BtoA, hi);
        pair.run_until(15 * 60_000, 250, |p, _| {
            first_request_after(p, t_research, lo).is_some()
        })
        .expect("an upward request");
        let up = first_request_after(&pair, t_research, lo).unwrap();
        let raise_ms = up - t_research;
        assert!(
            raise_ms <= 660_000,
            "{}: upward search {} ms after the last completion",
            cell,
            raise_ms
        );
        let raised = pair
            .run_until(30 * 60_000, 250, |_, s| {
                s.state() == "complete"
                    && s.u("pmtu_confirmed_u").map_or(false, |u| u as usize > lo)
            })
            .expect("the higher ceiling");
        let raised_u = raised.u("pmtu_confirmed_u").unwrap() as usize;
        assert!(hi - raised_u <= 7, "{}: {}", cell, raised.summary());
        assert!(pair.oversize_drops_are_probes(Dir::BtoA, 0).is_empty());
        observe(
            "T6-03",
            &cell,
            &[
                ("method", "in_process".to_owned()),
                ("from_u", hi.to_string()),
                ("to_u", lo.to_string()),
                ("clamp_ms", clamp_ms.to_string()),
                (
                    "clamp_bound_ms",
                    (30_000 + 3_000 + 3 * T_MS + TICK_MS).to_string(),
                ),
                ("base_revalidated_ms", revalidate_ms.to_string()),
                (
                    "research_start_after_last_completion_ms",
                    start_ms.to_string(),
                ),
                ("research_start_bound_ms", (660_000 + TICK_MS).to_string()),
                ("research_ms", research_ms.to_string()),
                (
                    "research_bound_ms",
                    (37 * (T_MS + TICK_MS + 100)).to_string(),
                ),
                ("contradictory_sizes_seen", contradicted.to_string()),
                ("reconfirmed_u", confirmed.to_string()),
                ("lost_data_replayed", "false".to_owned()),
                ("scheduler_deferral_ms", "0".to_owned()),
            ],
        );
        observe(
            "T6-04",
            &cell,
            &[
                ("method", "in_process_controlled_clock".to_owned()),
                ("raise_start_ms", raise_ms.to_string()),
                ("raise_bound_ms", (660_000 + TICK_MS).to_string()),
                ("raised_u", raised_u.to_string()),
            ],
        );
    }
}

/// T6-05: forward and reverse paths of different size, one-way application
/// data, preferred and required. Each direction is discovered on its own
/// with small ACKs; the receiver needs no application write of its own to
/// open its inbound gate, and what it observes inbound never becomes its
/// outbound confirmation (B's own enable-time base confirmation, if any,
/// is backed by a probe B sent on the reverse path).
#[cfg(feature = "mock-instant")]
fn task6_asymmetric_required_body() {
    for policy in ["endpoint_preferred", "endpoint_required"] {
        for (fwd, rev) in [(1500usize, 1280usize), (1280, 1500)] {
            let cell = format!("{}-fwd{}-rev{}", policy, fwd, rev);
            let (cf, cr) = (ceiling_u(false, fwd), ceiling_u(false, rev));
            let mut pair = Pair::new(
                false,
                false,
                Side::policy(policy).activated(),
                Side::policy(policy),
            );
            pair.relay.set_max(Dir::AtoB, cf);
            pair.relay.set_max(Dir::BtoA, cr);
            let first = pair.a_sends(SMALL_INNER, false);
            let found = search(&mut pair, 40 * 60_000);
            let a_u = found.status.u("pmtu_confirmed_u").unwrap() as usize;
            assert!(cf - a_u <= 7 && a_u <= cf, "{}: A {}", cell, a_u);
            pair.settle(20);
            assert_eq!(pair.b_got(&first), 1, "{}: first packet once", cell);
            let b = pair.b_status();
            assert!(b.is("pmtu_inbound_ready", "1"), "{}: {}", cell, b.summary());
            // Enabling B created its own one bounded activation demand (R3
            // section 6), so B may have confirmed its own base. Whatever B
            // confirms comes from a probe B itself sent that crossed the
            // reverse path, never from A's probes B received.
            let log = pair.relay.log();
            let b_own: Vec<usize> = log
                .iter()
                .filter(|r| r.dir == Dir::BtoA && r.verdict == Verdict::Forwarded)
                .map(|r| r.len)
                .collect();
            let b_confirmed = b.u("pmtu_confirmed_u").map(|u| u as usize);
            if let Some(u) = b_confirmed {
                assert!(
                    u <= cr && b_own.contains(&u),
                    "{}: B confirmed {} without its own probe: {} wire {}",
                    cell,
                    u,
                    b.summary(),
                    histogram(&log)
                );
            }
            // B wrote no application data: everything B sent was an ACK, a
            // keepalive, a handshake message or B's own CAP_REQ/base probe.
            let b_data = log
                .iter()
                .filter(|r| r.dir == Dir::BtoA && r.kind == 4)
                .filter(|r| {
                    r.len != ACK_U && r.len != KEEPALIVE_U && r.len != CAP_REQ_U && r.len < 548
                })
                .count();
            assert_eq!(b_data, 0, "{}: B sent application data", cell);
            // Now B discovers its own direction; A writes nothing more.
            pair.traffic = None;
            let key = encode(pair.a.public.as_bytes());
            assert_eq!(
                pair.b
                    .set(&format!("public_key={}\npmtu_activate=true", key)),
                UAPI_OK
            );
            pair.traffic_b = Some(5_000);
            pair.last_traffic_b = pair.now();
            let b_done = pair
                .run_until_on(true, 40 * 60_000, 250, |_, s| s.state() == "complete")
                .unwrap_or_else(|| panic!("{}: B never completed", cell));
            let b_u = b_done.u("pmtu_confirmed_u").unwrap() as usize;
            assert!(cr - b_u <= 7 && b_u <= cr, "{}: B {}", cell, b_u);
            let a_after = pair.a_status();
            assert!(
                a_after
                    .u("pmtu_confirmed_u")
                    .map_or(true, |u| u as usize <= cf),
                "{}: A {}",
                cell,
                a_after.summary()
            );
            observe(
                "T6-05",
                &cell,
                &[
                    ("method", "in_process".to_owned()),
                    ("forward_ceiling_u", cf.to_string()),
                    ("reverse_ceiling_u", cr.to_string()),
                    ("a_confirmed_u", a_u.to_string()),
                    ("b_confirmed_u", b_u.to_string()),
                    ("b_inbound_ready_without_b_data", "true".to_owned()),
                    (
                        "b_confirmed_before_own_search",
                        b_confirmed.map_or("none".to_owned(), |u| u.to_string()),
                    ),
                    ("b_confirmed_from_own_probe", "true".to_owned()),
                ],
            );
        }
    }
}

/// T6-06: the ACK path drops everything while unrelated inbound data and
/// local sends succeed. No confirmation is ever claimed, retries stay
/// bounded and the outcome is explicit: preferred falls back to its finite
/// configured L (never above the provisional base already in use),
/// preferred without one has no operational cap, required blocks. Then the R3 handoff trace (see `handoff_trace`).
#[cfg(feature = "mock-instant")]
fn task6_ack_outage_and_handoff_body() {
    for (name, a_side) in [
        ("preferred", Side::policy("endpoint_preferred")),
        (
            "preferred-fallback1300",
            Side::policy("endpoint_preferred").with("pmtu_fallback_u=1300"),
        ),
        ("required", Side::policy("endpoint_required")),
    ] {
        let mut pair = Pair::new(
            false,
            false,
            a_side.activated(),
            Side::policy("endpoint_preferred").with("pmtu_fallback_u=1200"),
        );
        let mut outage = Path::open(1472);
        outage.drop_lens = vec![ACK_U];
        pair.relay.set_path(Dir::BtoA, outage);
        pair.relay.set_max(Dir::AtoB, 1472);
        let start = pair.now();
        pair.a_sends(SMALL_INNER, false);
        pair.traffic = Some(5_000);
        pair.traffic_b = Some(2_000);
        pair.last_traffic = start;
        pair.last_traffic_b = start;
        let mut ever_confirmed = false;
        pair.run_until(15 * 60_000, 250, |_, s| {
            ever_confirmed |=
                !s.is("pmtu_confirmed_u", "none") || s.is("pmtu_capability", "confirmed");
            false
        });
        let s = pair.a_status();
        let log = pair.relay.log();
        let cap_reqs = log
            .iter()
            .filter(|r| r.dir == Dir::AtoB && r.len == CAP_REQ_U)
            .count();
        let probes = requests_a(&log, &[SMALL_U])
            .iter()
            .filter(|r| r.len != CAP_REQ_U)
            .count();
        let inbound = pair.a_inbox.len();
        assert!(!ever_confirmed, "{}: confirmed without an ACK", name);
        assert_eq!(probes, 0, "{}: a probe without capability", name);
        assert!(cap_reqs <= 3, "{}: {} CAP_REQs", name, cap_reqs);
        assert!(
            s.is("pmtu_capability", "unconfirmed"),
            "{}: {}",
            name,
            s.summary()
        );
        match name {
            "preferred-fallback1300" => {
                assert!(s.is("pmtu_state", "local_fallback"), "{}", s.summary());
                assert!(s.is("pmtu_tier", "l"));
                // The fallback is finite and never raises the same-path cap:
                // min(fallback 1300, the provisional base 1200).
                assert_eq!(s.u("pmtu_operational_u"), Some(1200), "{}", s.summary());
                pair.traffic = None;
                pair.traffic_b = None;
                let p = pair.a_sends(1200 - 32, true);
                pair.settle(30);
                assert_eq!(pair.b_got(&p), 1, "fallback data flows");
            }
            "required" => {
                assert!(s.is("pmtu_outbound_ready", "0"), "{}", s.summary());
                pair.traffic = None;
                pair.traffic_b = None;
                let p = pair.a_sends(SMALL_INNER, false);
                pair.settle(30);
                assert_eq!(pair.b_got(&p), 0, "required blocks");
            }
            _ => {
                assert!(s.is("pmtu_operational_u", "none"), "{}", s.summary());
            }
        }
        observe(
            "T6-06",
            &format!("outage-from-start-{}", name),
            &[
                ("method", "in_process".to_owned()),
                ("cap_req_sends", cap_reqs.to_string()),
                ("probe_sends", probes.to_string()),
                ("ever_confirmed", ever_confirmed.to_string()),
                (
                    "capability",
                    s.get("pmtu_capability").unwrap_or("").to_owned(),
                ),
                ("state", s.state().to_owned()),
                ("reason", s.get("pmtu_reason").unwrap_or("").to_owned()),
                ("unrelated_inbound_delivered", inbound.to_string()),
                ("horizon_ms", (pair.now() - start).to_string()),
            ],
        );
    }

    // ACKs lost after confirmation: the evidence lease expires, and the data
    // B keeps sending revives nothing.
    let mut pair = confirmed_pair(
        false,
        false,
        Side::policy("endpoint_preferred").activated(),
        Side::policy("endpoint_preferred")
            .with("pmtu_fallback_u=1200")
            .activated(),
        1472,
    );
    let mut outage = Path::open(1472);
    outage.drop_lens = vec![ACK_U];
    pair.relay.set_path(Dir::BtoA, outage);
    let t_cut = pair.now();
    pair.traffic_b = Some(2_000);
    pair.last_traffic_b = t_cut;
    let expired = pair
        .run_until(5 * 60_000, 250, |_, s| s.is("pmtu_confirmed_u", "none"))
        .expect("the confirmation expires");
    let expiry_ms = pair.now() - t_cut;
    assert!(
        expiry_ms <= 30_000 + 3_000 + 3 * T_MS + TICK_MS,
        "{}",
        expiry_ms
    );
    let mut revived = false;
    pair.run_until(10 * 60_000, 250, |_, s| {
        revived |= !s.is("pmtu_confirmed_u", "none");
        false
    });
    assert!(!revived, "unrelated inbound data revived a confirmation");
    let after = pair.a_status();
    assert!(
        after.u("pmtu_operational_u").map_or(true, |u| u <= 1200),
        "{}",
        after.summary()
    );
    observe(
        "T6-06",
        "outage-after-confirmation",
        &[
            ("method", "in_process".to_owned()),
            ("expiry_ms", expiry_ms.to_string()),
            (
                "expiry_bound_ms",
                (30_000 + 3_000 + 3 * T_MS + TICK_MS).to_string(),
            ),
            (
                "reason_at_expiry",
                expired.get("pmtu_reason").unwrap_or("").to_owned(),
            ),
            ("revived", revived.to_string()),
            (
                "operational_after",
                after.get("pmtu_operational_u").unwrap_or("").to_owned(),
            ),
        ],
    );

    handoff_trace(true);
    handoff_trace(false);
}

/// The R3 section 6 trace through the Device, required mode. CAP_REQs at
/// t=0 and t=16 are lost; the third, at t=32, is answered; base is ACKed at
/// about t=33. With a retained first packet the Device writes it at
/// readiness (the trace's t=34 retry). Without one, readiness lapses at the
/// handoff deadline, base ACK + T, with `readiness_handoff_expired`; a
/// status read cannot revive it, and a new explicit activation is live.
fn handoff_trace(with_packet: bool) {
    let cell = if with_packet {
        "handoff-retained-write"
    } else {
        "handoff-no-write"
    };
    let mut pair = Pair::new(
        false,
        false,
        Side::policy("endpoint_required").activated(),
        Side::policy("endpoint_required"),
    );
    let mut lossy = Path::open(1472);
    lossy.drop_next = vec![(CAP_REQ_U, 2)];
    pair.relay.set_path(Dir::AtoB, lossy);
    pair.relay.set_max(Dir::BtoA, 1472);
    pair.every = 1;
    let t0 = pair.now();
    let first = if with_packet {
        Some(pair.a_sends(SMALL_INNER, false))
    } else {
        None
    };
    pair.run_until(120_000, 100, |_, s| s.is("pmtu_outbound_ready", "1"))
        .unwrap_or_else(|| panic!("{}: never ready", cell));
    let log = pair.relay.log();
    let cap_times: Vec<u64> = log
        .iter()
        .filter(|r| r.dir == Dir::AtoB && r.len == CAP_REQ_U)
        .map(|r| r.at - t0)
        .collect();
    let acks: Vec<u64> = log
        .iter()
        .filter(|r| r.dir == Dir::BtoA && r.len == ACK_U)
        .map(|r| r.at)
        .collect();
    assert_eq!(cap_times.len(), 3, "{}: {:?}", cell, cap_times);
    assert!(acks.len() >= 2, "{}: CAP_ACK and base ACK", cell);
    let base_ack = acks[1];
    let deadline = base_ack + T_MS;
    if let Some(p) = &first {
        pair.settle(5);
        assert_eq!(pair.b_got(p), 1, "{}: retained packet once", cell);
        observe(
            "T6-06",
            cell,
            &[
                ("method", "in_process".to_owned()),
                ("cap_req_at_ms", format!("{:?}", cap_times)),
                ("base_ack_at_ms", (base_ack - t0).to_string()),
                ("retained_delivered", "true".to_owned()),
            ],
        );
        return;
    }
    let s = pair.a_status();
    assert!(
        s.u("pmtu_readiness_deadline_in_ms").is_some(),
        "{}: {}",
        cell,
        s.summary()
    );
    // Ready until just before the deadline, lapsed at it.
    pair.run_until(T_MS + 2_000, 100, |p, _| p.now() + 200 >= deadline);
    let before = pair.a_status();
    assert!(
        before.is("pmtu_outbound_ready", "1"),
        "{}",
        before.summary()
    );
    let lapsed = pair
        .run_until(5_000, 100, |_, s| s.is("pmtu_outbound_ready", "0"))
        .expect("readiness lapses");
    let lapse_at = pair.now();
    assert!(
        lapse_at >= deadline && lapse_at <= deadline + TICK_MS,
        "{} vs {}",
        lapse_at,
        deadline
    );
    assert!(
        lapsed.is("pmtu_reason", "readiness_handoff_expired"),
        "{}",
        lapsed.summary()
    );
    // Further status reads and time revive nothing.
    pair.settle(10);
    assert!(pair.a_status().is("pmtu_outbound_ready", "0"));
    // A new explicit activation is live: a request goes out within the 1 s
    // pacing and a tick.
    let key = encode(pair.b.public.as_bytes());
    let t_act = pair.now();
    assert_eq!(
        pair.a
            .set(&format!("public_key={}\npmtu_activate=true", key)),
        UAPI_OK
    );
    let live = pair
        .run_until(10_000, 100, |p, _| {
            p.relay
                .log()
                .iter()
                .any(|r| r.dir == Dir::AtoB && r.at >= t_act && r.kind == 4 && r.len >= CAP_REQ_U)
        })
        .is_some();
    assert!(live, "{}: explicit activation produced no request", cell);
    observe(
        "T6-06",
        cell,
        &[
            ("method", "in_process".to_owned()),
            ("cap_req_at_ms", format!("{:?}", cap_times)),
            ("base_ack_at_ms", (base_ack - t0).to_string()),
            ("handoff_deadline_ms", (deadline - t0).to_string()),
            ("lapse_observed_ms", (lapse_at - t0).to_string()),
            ("reason", "readiness_handoff_expired".to_owned()),
            ("activate_after_lapse_live", live.to_string()),
        ],
    );
}

/// The largest number of A's E requests in any 10 s window of the log.
fn densest_10s(requests: &[Record]) -> usize {
    let mut best = 0;
    for (i, r) in requests.iter().enumerate() {
        let n = requests[i..]
            .iter()
            .take_while(|q| q.at < r.at + 10_000)
            .count();
        best = best.max(n);
    }
    best
}

/// T6-07: seeded 10% independent loss with two-packet bursts, duplication
/// and reordering in both directions, three fixed seeds, then a clean
/// period; and isolated one- and two-ACK losses at a confirmed size. No
/// promotion above the path, no operational value below the floor, no
/// request storm; isolated losses never lower the confirmed size; a stable
/// clean period completes the search within the raise interval.
#[cfg(feature = "mock-instant")]
fn task6_loss_reorder_body() {
    for seed in [11u64, 22, 33] {
        let ceiling = 1392;
        let mut pair = Pair::new(
            false,
            false,
            Side::policy("endpoint_preferred").activated(),
            Side::policy("endpoint_preferred"),
        );
        for (dir, salt) in [(Dir::AtoB, 1u64), (Dir::BtoA, 2)] {
            let mut p = Path::open(ceiling);
            p.impair = Some(Impair {
                rng: Rng::new(seed * 10 + salt),
                loss_percent: 10,
                burst: true,
                dup_percent: 5,
                reorder_percent: 5,
                burst_pending: false,
            });
            pair.relay.set_path(dir, p);
        }
        let start = pair.now();
        pair.a_sends(SMALL_INNER, false);
        pair.traffic = Some(5_000);
        pair.last_traffic = start;
        let mut worst_confirmed = 0usize;
        let mut lowest_operational = usize::MAX;
        pair.run_until(20 * 60_000, 250, |_, s| {
            if let Some(u) = s.u("pmtu_confirmed_u") {
                worst_confirmed = worst_confirmed.max(u as usize);
            }
            if let Some(u) = s.u("pmtu_operational_u") {
                lowest_operational = lowest_operational.min(u as usize);
            }
            false
        });
        assert!(
            worst_confirmed <= ceiling,
            "seed {}: promoted {}",
            seed,
            worst_confirmed
        );
        assert!(lowest_operational >= 548, "seed {}: below floor", seed);
        let log = pair.relay.log();
        let lost = log.iter().filter(|r| r.verdict == Verdict::Lost).count();
        let dup = log
            .iter()
            .filter(|r| r.verdict == Verdict::Duplicated)
            .count();
        let held = log.iter().filter(|r| r.verdict == Verdict::Held).count();
        let requests = requests_a(&log, &[SMALL_U]);
        let densest = densest_10s(&requests);
        assert!(densest <= 11, "seed {}: {} requests in 10 s", seed, densest);
        // Clean from here: completion within the raise interval plus one
        // search.
        pair.relay.set_path(Dir::AtoB, Path::open(ceiling));
        pair.relay.set_path(Dir::BtoA, Path::open(ceiling));
        let t_clean = pair.now();
        let done = pair
            .run_until(660_000 + 37 * (T_MS + TICK_MS + 100), 250, |_, s| {
                s.state() == "complete"
                    && s.u("pmtu_confirmed_u")
                        .map_or(false, |u| ceiling - u as usize <= 7)
            })
            .unwrap_or_else(|| panic!("seed {}: {}", seed, pair.a_status().summary()));
        let s = pair.a_status();
        let refused = s.counter("pmtu_local_failures", "refused");
        observe(
            "T6-07",
            &format!("seed-{}", seed),
            &[
                ("method", "in_process".to_owned()),
                ("seed", seed.to_string()),
                ("impaired_ms", (t_clean - start).to_string()),
                ("scheduled_losses", lost.to_string()),
                ("duplicates", dup.to_string()),
                ("reordered", held.to_string()),
                ("accepted_requests", requests.len().to_string()),
                ("densest_10s", densest.to_string()),
                ("max_confirmed_u", worst_confirmed.to_string()),
                ("min_operational_u", lowest_operational.to_string()),
                ("clean_completion_ms", (pair.now() - t_clean).to_string()),
                (
                    "final_confirmed_u",
                    done.get("pmtu_confirmed_u").unwrap_or("").to_owned(),
                ),
                ("local_refused_sends", refused.to_string()),
            ],
        );
    }
    // Isolated one and two ACK losses at a confirmed size.
    let mut pair = confirmed_pair(
        false,
        false,
        Side::policy("endpoint_preferred").activated(),
        Side::policy("endpoint_preferred"),
        1472,
    );
    for losses in [1u32, 2] {
        let mut p = Path::open(1472);
        p.drop_next = vec![(ACK_U, losses)];
        pair.relay.set_path(Dir::BtoA, p);
        let before = pair
            .relay
            .log()
            .iter()
            .filter(|r| r.dir == Dir::BtoA && r.verdict == Verdict::Lost)
            .count();
        let mut lowest = u32::MAX;
        pair.run_until(3 * 60_000, 250, |_, s| {
            lowest = lowest.min(s.u("pmtu_confirmed_u").unwrap_or(0));
            false
        });
        let consumed = pair
            .relay
            .log()
            .iter()
            .filter(|r| r.dir == Dir::BtoA && r.verdict == Verdict::Lost)
            .count()
            - before;
        assert_eq!(consumed as u32, losses, "the scheduled losses happened");
        assert_eq!(lowest, 1472, "{} isolated losses lowered the size", losses);
        observe(
            "T6-07",
            &format!("isolated-{}", losses),
            &[
                ("method", "in_process".to_owned()),
                ("scheduled_ack_losses", losses.to_string()),
                ("lowest_confirmed_u", lowest.to_string()),
            ],
        );
    }
}

/// A fingerprint of A's evidence for one peer: confirmed U, evidence and
/// path generations.
fn evidence(s: &Status) -> (String, String, String) {
    (
        s.get("pmtu_confirmed_u").unwrap_or("").to_owned(),
        s.get("pmtu_evidence_generation").unwrap_or("").to_owned(),
        s.get("pmtu_path_generation").unwrap_or("").to_owned(),
    )
}

/// Run until A's confirmation is fresh (more than `margin` ms before the
/// next one is due), so an injection cannot coincide with a legitimate one.
fn away_from_maintenance(pair: &mut Pair, margin: u64) {
    pair.run_until(120_000, 250, |_, s| {
        s.u("pmtu_confirmation_due_in_ms")
            .map_or(false, |d| u64::from(d) > margin)
    })
    .expect("a fresh confirmation");
}

/// T6-08: replayed, duplicated, truncated and forged datagrams; a fresh but
/// stale-path ACK delivered after a roam; another peer's authentic ACK
/// injected on this peer's path; an invalid UAPI update. Nothing promotes a
/// new path or another peer, nothing reaches a TUN, and the invalid update
/// changes nothing. Everything goes through the real authentication and the
/// Device's adoption-before-dispatch ordering.
#[cfg(feature = "mock-instant")]
fn task6_stale_identity_body() {
    let mut pair = Pair::new(
        false,
        false,
        Side::policy("endpoint_preferred").activated(),
        Side::policy("endpoint_preferred"),
    );
    pair.relay.keep(Dir::BtoA, ACK_U);
    pair.relay.set_max(Dir::AtoB, 1472);
    pair.relay.set_max(Dir::BtoA, 1472);
    pair.a_sends(SMALL_INNER, false);
    search(&mut pair, 20 * 60_000);
    pair.traffic = None;
    let kept = pair.relay.kept(Dir::BtoA);
    assert!(kept.len() >= 3);

    // Replays, a duplicate, a truncation and a forgery change nothing.
    away_from_maintenance(&mut pair, 10_000);
    let before = evidence(&pair.a_status());
    let age_before = pair.a_status().u("pmtu_confirmation_age_ms").unwrap();
    let inbox = pair.a_inbox.len();
    let oldest = kept[0].1.clone();
    let newest = kept[kept.len() - 1].1.clone();
    let mut forged = newest.clone();
    for (i, b) in forged.iter_mut().enumerate().skip(16) {
        *b ^= (i as u8).wrapping_mul(31) | 1;
    }
    for bytes in [
        oldest.clone(),
        newest.clone(),
        newest.clone(),
        newest[..newest.len() - 1].to_vec(),
        forged,
    ] {
        pair.relay.inject(Dir::BtoA, &bytes);
    }
    pair.settle(20);
    let after = pair.a_status();
    assert_eq!(evidence(&after), before, "{}", after.summary());
    assert!(
        after.u("pmtu_confirmation_age_ms").unwrap() >= age_before,
        "a replay refreshed the evidence"
    );
    assert_eq!(pair.a_inbox.len(), inbox, "control reached the TUN");
    observe(
        "T6-08",
        "replay-duplicate-truncated-forged",
        &[
            ("method", "in_process".to_owned()),
            ("injected", "5".to_owned()),
            ("evidence_changed", "false".to_owned()),
            ("tun_leak", "0".to_owned()),
        ],
    );

    // Another peer's authentic, never-delivered ACK arrives on B's path.
    let process = Arc::clone(&pair.process);
    let mut c = Dev::new(false, &process);
    let relay_c = Relay::new(false, pair.a.port(), c.port(), &process);
    let ip_c = Ipv4Addr::new(10, 96, 0, 3);
    let to_c = format!(
        "public_key={}\nendpoint={}\nallowed_ip={}/32\npmtu_policy=endpoint_preferred\npmtu_activate=true",
        encode(c.public.as_bytes()),
        relay_c.to_b,
        ip_c
    );
    assert_eq!(pair.a.set(&to_c), UAPI_OK);
    let to_a = format!(
        "public_key={}\nendpoint={}\nallowed_ip={}/32\npmtu_policy=endpoint_preferred",
        encode(pair.a.public.as_bytes()),
        relay_c.to_a,
        IP_A
    );
    assert_eq!(c.set(&to_a), UAPI_OK);
    let c_key = c.public;
    let mut tag = 5_000u16;
    let mut c_status = Status::default();
    for _ in 0..1_200 {
        tag += 1;
        if tag % 5 == 0 {
            pair.a
                .tun_send(&packet_v4(IP_A, ip_c, SMALL_INNER, tag, false));
        }
        for _ in 0..4 {
            pair.step(250);
        }
        while c.tun_recv().is_some() {}
        pair.drain();
        c_status = pair.a.status(&c_key);
        if c_status.state() == "complete" {
            break;
        }
    }
    if c_status.state() != "complete" {
        let mut by_len: std::collections::BTreeMap<(u8, usize), usize> = Default::default();
        for r in relay_c.log() {
            *by_len.entry((r.dir as u8, r.len)).or_default() += 1;
        }
        panic!("C: {} relay {:?}", c_status.summary(), by_len);
    }
    let mut filter = Path::open(1472);
    filter.drop_lens = vec![ACK_U];
    relay_c.keep(Dir::BtoA, ACK_U);
    relay_c.set_path(Dir::BtoA, filter);
    let held_before = relay_c.kept(Dir::BtoA).len();
    for _ in 0..240 {
        if relay_c.kept(Dir::BtoA).len() > held_before {
            break;
        }
        tag += 1;
        if tag % 5 == 0 {
            pair.a
                .tun_send(&packet_v4(IP_A, ip_c, SMALL_INNER, tag, false));
        }
        for _ in 0..4 {
            pair.step(250);
        }
        while c.tun_recv().is_some() {}
    }
    let fresh_c = relay_c.kept(Dir::BtoA);
    assert!(fresh_c.len() > held_before, "a fresh, undelivered C ACK");
    let b_before = evidence(&pair.a_status());
    let c_before = evidence(&pair.a.status(&c_key));
    pair.relay.inject(Dir::BtoA, &fresh_c[fresh_c.len() - 1].1);
    pair.settle(20);
    let b_after = evidence(&pair.a_status());
    let c_after = pair.a.status(&c_key);
    assert_eq!(b_after.1, b_before.1, "B's evidence moved");
    assert_eq!(b_after.2, b_before.2, "B's path moved");
    assert!(
        c_after.is("pmtu_confirmed_u", "none") || evidence(&c_after).1 == c_before.1,
        "an adopted-from-elsewhere ACK confirmed C: {}",
        c_after.summary()
    );
    observe(
        "T6-08",
        "other-peer-ack-on-this-path",
        &[
            ("method", "in_process".to_owned()),
            ("b_evidence_unchanged", "true".to_owned()),
            ("c_path_before", c_before.2.clone()),
            (
                "c_path_after",
                c_after.get("pmtu_path_generation").unwrap_or("").to_owned(),
            ),
            (
                "c_confirmed_after",
                c_after.get("pmtu_confirmed_u").unwrap_or("").to_owned(),
            ),
        ],
    );
    drop(relay_c);
    drop(c);

    // A fresh B ACK held back, a roam to a second relay whose ACK path is
    // also cut, then the held ACK delivered from the old address.
    let mut filter = Path::open(1472);
    filter.drop_lens = vec![ACK_U];
    pair.relay.set_path(Dir::BtoA, filter);
    let held_before = pair.relay.kept(Dir::BtoA).len();
    pair.traffic = Some(5_000);
    pair.run_until(5 * 60_000, 250, |p, _| {
        p.relay.kept(Dir::BtoA).len() > held_before
    })
    .expect("a fresh, undelivered B ACK");
    let held = pair.relay.kept(Dir::BtoA).last().unwrap().1.clone();
    let relay2 = Relay::new(false, pair.a.port(), pair.b.port(), &process);
    let mut cut = Path::open(1472);
    cut.drop_lens = vec![ACK_U];
    relay2.set_path(Dir::BtoA, cut);
    let path_before = pair.a_status().u("pmtu_path_generation").unwrap();
    let roam = format!(
        "public_key={}\nendpoint={}",
        encode(pair.b.public.as_bytes()),
        relay2.to_b
    );
    assert_eq!(pair.a.set(&roam), UAPI_OK);
    pair.run_until(10_000, 250, |_, _| false);
    let roamed = pair.a_status();
    assert!(
        roamed.u("pmtu_path_generation").unwrap() > path_before,
        "{}",
        roamed.summary()
    );
    pair.relay.inject(Dir::BtoA, &held);
    let mut promoted = false;
    pair.run_until(60_000, 250, |_, s| {
        promoted |= !s.is("pmtu_confirmed_u", "none");
        false
    });
    assert!(!promoted, "a stale-path ACK promoted the new path");
    observe(
        "T6-08",
        "delayed-reply-after-roam",
        &[
            ("method", "in_process".to_owned()),
            ("path_before", path_before.to_string()),
            (
                "path_after_roam",
                roamed.get("pmtu_path_generation").unwrap_or("").to_owned(),
            ),
            ("promoted", promoted.to_string()),
        ],
    );
    drop(relay2);

    // An invalid update is refused before anything in its section applies.
    let before = pair.a.get();
    let reply = pair.a.set(&format!(
        "public_key={}\nallowed_ip=10.96.9.9/32\npmtu_max_outer=1501",
        encode(pair.b.public.as_bytes())
    ));
    assert_eq!(reply, "errno=22\n\n");
    let after = pair.a.get();
    assert!(!after.contains("10.96.9.9"), "partial commit");
    let settings = |g: &str| {
        g.lines()
            .filter(|l| l.starts_with("pmtu_max_outer") || l.starts_with("pmtu_policy"))
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    assert_eq!(settings(&after), settings(&before));
    // Nothing that was not an IP packet ever reached either TUN.
    pair.settle(5);
    let non_ip = pair
        .a_inbox
        .iter()
        .chain(pair.b_inbox.iter())
        .filter(|p| p.is_empty() || (p[0] >> 4 != 4 && p[0] >> 4 != 6))
        .count();
    assert_eq!(non_ip, 0, "control leaked to a TUN");
    observe(
        "T6-08",
        "invalid-update-and-tun-leakage",
        &[
            ("method", "in_process".to_owned()),
            ("invalid_update_errno", "22".to_owned()),
            ("partial_commit", "false".to_owned()),
            ("non_ip_tun_writes", non_ip.to_string()),
        ],
    );
}

/// One AmneziaWG profile for `task6_awg_boundaries`.
struct Profile {
    name: &'static str,
    device: String,
    s1: usize,
    s2: usize,
    s4: usize,
    /// Optional per-packet bytes (trailers, content padding): E control
    /// lengths are still exact, data lengths are not predictable.
    optional_bytes: bool,
}

/// T6-11: plain WireGuard and representable AmneziaWG profiles from v1
/// (S1/S2, H1-H4, Jc junk) through v2 (S3/S4, tag ranges) to v3/v3.1
/// (header protection, random trailers, content padding), including S4 64.
/// For each, the E control datagrams on the wire are exactly
/// plaintext + 32 + S4 with no optional bytes, the handshake carries S1/S2,
/// the search converges within 7 bytes of the path, only probes exceed it,
/// and the inner MPS is U - 32 - S4. Unrepresentable or unfit profiles are
/// refused at opt-in (EINVAL): header protection without a nonce-sized S4,
/// a bootstrap cap the mandatory handshake does not fit. A peer advertising
/// a smaller receive maximum bounds the other side's probes (no ACK or
/// probe amplification past it). Every profile is observed before the test
/// judges any: a profile whose initiation (148 + S1) or response (92 + S2)
/// is larger than its CAP_REQ (160 + S4) does not negotiate at this head
/// (Task 6 finding T6-F2), and fails here visibly rather than being dropped
/// from the matrix.
#[cfg(feature = "mock-instant")]
fn task6_awg_boundaries_body() {
    let hp = format!("header_protection_key={}\n", "5a".repeat(32));
    let tags = "h1=1234567\nh2=2234567\nh3=3234567\nh4=4234567\n";
    let ranges = "h1=1234567-1234667\nh2=2234567-2234667\nh3=3234567-3234667\nh4=4234567-4234667\n";
    let profiles = [
        Profile {
            name: "plain-wg",
            device: String::new(),
            s1: 0,
            s2: 0,
            s4: 0,
            optional_bytes: false,
        },
        Profile {
            name: "awg-v1",
            device: format!("jc=3\njmin=40\njmax=70\ns1=15\ns2=18\n{}", tags),
            s1: 15,
            s2: 18,
            s4: 0,
            optional_bytes: false,
        },
        Profile {
            name: "awg-v2",
            device: format!(
                "jc=3\njmin=40\njmax=70\ns1=16\ns2=20\ns3=24\ns4=28\n{}",
                ranges
            ),
            s1: 16,
            s2: 20,
            s4: 28,
            optional_bytes: false,
        },
        Profile {
            name: "awg-v3-hp",
            device: format!("s1=16\ns2=20\ns3=24\ns4=28\n{}{}", ranges, hp),
            s1: 16,
            s2: 20,
            s4: 28,
            optional_bytes: false,
        },
        Profile {
            name: "awg-v31-trailers-padding",
            device: format!(
                "s1=16\ns2=20\ns3=24\ns4=28\n{}{}random_trailers=1\ncontent_padding_addition=8-24\n",
                ranges, hp
            ),
            s1: 16,
            s2: 20,
            s4: 28,
            optional_bytes: true,
        },
        Profile {
            name: "s1-12-s4-0-initiation-equals-cap-req",
            device: "s1=12
".to_owned(),
            s1: 12,
            s2: 0,
            s4: 0,
            optional_bytes: false,
        },
        Profile {
            name: "s1-13-s4-0-initiation-above-cap-req",
            device: "s1=13
".to_owned(),
            s1: 13,
            s2: 0,
            s4: 0,
            optional_bytes: false,
        },
        Profile {
            name: "s2-80-s4-0-response-above-cap-req",
            device: "s2=80\n".to_owned(),
            s1: 0,
            s2: 80,
            s4: 0,
            optional_bytes: false,
        },
        Profile {
            name: "s1-13-s4-0-initiation-above-cap-req-required",
            device: "s1=13\n".to_owned(),
            s1: 13,
            s2: 0,
            s4: 0,
            optional_bytes: false,
        },
        Profile {
            name: "awg-v1-required",
            device: format!("jc=3\njmin=40\njmax=70\ns1=15\ns2=18\n{}", tags),
            s1: 15,
            s2: 18,
            s4: 0,
            optional_bytes: false,
        },
        Profile {
            name: "awg-s4-64-large-s1",
            device: "jc=3\njmin=40\njmax=70\ns1=200\ns2=120\ns3=24\ns4=64\n".to_owned(),
            s1: 200,
            s2: 120,
            s4: 64,
            optional_bytes: false,
        },
    ];
    let ceiling = 1392;
    let mut failed = Vec::new();
    for p in &profiles {
        match awg_profile_cell(p, ceiling) {
            Ok(()) => {}
            Err(why) => failed.push(format!("{}: {}", p.name, why)),
        }
    }
    // Refusals at opt-in, before anything in the section changes.
    let process = Arc::new(ProcessPmtu::with_manual_clock(1));
    for (name, device, peer_extra) in [
        (
            "hp-without-s4",
            format!("s1=16\ns2=20\n{}", hp),
            String::new(),
        ),
        (
            "bootstrap-below-initiation",
            "s1=200\ns2=120\n".to_owned(),
            "pmtu_bootstrap_u=300\n".to_owned(),
        ),
    ] {
        // Refused at the device section (before any peer exists) or at the
        // peer's opt-in: either way before anything runs.
        let mut d = match Dev::try_with_setting(false, &process, &device) {
            Ok(d) => d,
            Err(reply) => {
                assert_eq!(
                    reply,
                    "errno=22

",
                    "{}",
                    name
                );
                observe(
                    "T6-11",
                    name,
                    &[
                        ("method", "in_process".to_owned()),
                        ("refused_at", "device_section".to_owned()),
                        ("opt_in_errno", "22".to_owned()),
                        ("peer_created", "false".to_owned()),
                    ],
                );
                continue;
            }
        };
        let other = PublicKey::from(&StaticSecret::random_from_rng(OsRng));
        let section = format!(
            "public_key={}\nendpoint=127.0.0.1:9\nallowed_ip=10.96.7.7/32\npmtu_policy=endpoint_preferred\n{}",
            encode(other.as_bytes()),
            peer_extra
        );
        let reply = d.set(section.trim_end());
        assert_eq!(reply, "errno=22\n\n", "{}", name);
        assert!(!d.get().contains("10.96.7.7"), "{}: partial", name);
        observe(
            "T6-11",
            name,
            &[
                ("method", "in_process".to_owned()),
                ("refused_at", "peer_opt_in".to_owned()),
                ("opt_in_errno", "22".to_owned()),
                ("peer_created", "false".to_owned()),
            ],
        );
    }
    // B advertises a smaller receive maximum: A's probes stay within it.
    let mut pair = Pair::new(
        false,
        false,
        Side::policy("endpoint_preferred").activated(),
        Side::policy("endpoint_preferred").with("pmtu_receive_max_u=1300"),
    );
    pair.relay.set_max(Dir::AtoB, 1472);
    pair.relay.set_max(Dir::BtoA, 1472);
    pair.a_sends(SMALL_INNER, false);
    let found = search(&mut pair, 40 * 60_000);
    let confirmed = found.status.u("pmtu_confirmed_u").unwrap();
    let largest = found.requests.iter().map(|r| r.len).max().unwrap();
    assert!(confirmed <= 1300, "{}", found.status.summary());
    assert!(
        largest <= 1300,
        "a probe above the receive maximum: {}",
        largest
    );
    // B's answers are ACKs; B's other transport outputs are its own
    // enable-time CAP_REQ and probes (R3 section 6), never a larger answer.
    let acks_larger_than_requests = pair
        .relay
        .log()
        .iter()
        .filter(|r| r.dir == Dir::BtoA && r.kind == 4)
        .filter(|r| r.len > ACK_U && r.len != CAP_REQ_U && r.len < 548)
        .count();
    assert_eq!(
        acks_larger_than_requests, 0,
        "B answered with more than an ACK"
    );
    observe(
        "T6-11",
        "receive-max-1300",
        &[
            ("method", "in_process".to_owned()),
            ("confirmed_u", confirmed.to_string()),
            ("largest_request_u", largest.to_string()),
            (
                "b_outputs_above_ack_u",
                acks_larger_than_requests.to_string(),
            ),
        ],
    );
    assert!(
        failed.is_empty(),
        "profiles that never negotiated or converged: {:?}",
        failed
    );
}

/// The fragments of IPv4 identification `id` in `inbox`, reassembled:
/// in order, every header checksum valid, the payload exactly covered.
fn reassemble(inbox: &[Vec<u8>], id: u16) -> Option<(Vec<u8>, usize)> {
    let mut frags: Vec<&Vec<u8>> = inbox
        .iter()
        .filter(|p| p.len() >= 20 && p[0] >> 4 == 4 && u16::from_be_bytes([p[4], p[5]]) == id)
        .collect();
    frags.sort_by_key(|f| u16::from_be_bytes([f[6], f[7]]) & 0x1fff);
    let mut payload = Vec::new();
    let mut last = false;
    for f in &frags {
        let ihl = usize::from(f[0] & 0x0f) * 4;
        assert_eq!(checksum(&f[..ihl]), 0, "a fragment's header checksum");
        let flags = u16::from_be_bytes([f[6], f[7]]);
        if usize::from(flags & 0x1fff) * 8 != payload.len() {
            return None;
        }
        payload.extend_from_slice(&f[ihl..]);
        last = flags & 0x2000 == 0;
    }
    last.then(|| (payload, frags.len()))
}

/// T6-12: inner packets that do not fit. DF=0 IPv4 is fragmented before
/// encryption, one fragment at a time, and reassembles to the original
/// payload with valid checksums and in-order offsets; DF=1 IPv4 and inner
/// IPv6 are never delivered or replayed; inner IPv6 at an MPS below 1280 is
/// reported unsupported, and a 1280-byte inner IPv6 fits once the MPS
/// allows it. These Devices have no TUN facts (socketpair TUN), so source
/// feedback is suppressed and counted rather than guessed; generated and
/// injected feedback toward a real source is the lab runner's real-TUN row.
#[cfg(feature = "mock-instant")]
fn task6_inner_feedback_body() {
    let mut pair = confirmed_pair(
        false,
        false,
        Side::policy("endpoint_preferred").activated(),
        Side::policy("endpoint_preferred"),
        1252,
    );
    pair.traffic = None;
    let s = pair.a_status();
    let mps = s.u("pmtu_inner_mps").unwrap() as usize;
    assert!(mps < 1280);
    assert!(s.is("pmtu_inner_ipv6_unsupported", "1"), "{}", s.summary());
    pair.settle(10);
    let big = pair.a_sends(1400, false);
    pair.settle(100);
    let id = u16::from_be_bytes([big[4], big[5]]);
    let (payload, n) = reassemble(&pair.b_inbox, id).expect("a complete reassembly");
    assert_eq!(payload, big[20..].to_vec(), "reassembled payload");
    assert!(n >= 2);
    let drops_before = pair.a_status();
    let df = pair.a_sends(1400, true);
    let v6 = pair.a_sends_v6(1200);
    pair.settle(100);
    assert_eq!(pair.b_got(&df), 0, "DF=1 oversize delivered");
    assert_eq!(pair.b_got(&v6), 0, "IPv6 below MPS 1280 delivered");
    let s = pair.a_status();
    let oversize = s.counter("pmtu_inner_drops", "oversize")
        - drops_before.counter("pmtu_inner_drops", "oversize");
    let unsupported = s.counter("pmtu_inner_drops", "ipv6_unsupported")
        - drops_before.counter("pmtu_inner_drops", "ipv6_unsupported");
    let suppressed = s.counter("pmtu_feedback", "suppressed");
    let generated = s.counter("pmtu_feedback", "generated");
    assert!(oversize >= 1, "{}", s.summary());
    assert!(unsupported >= 1, "{}", s.summary());
    assert_eq!(generated, 0, "feedback without TUN facts: {}", s.summary());
    // Later time replays none of it.
    pair.settle(200);
    assert_eq!(pair.b_got(&df) + pair.b_got(&v6), 0, "replayed");
    // An invalid feedback source is refused.
    let reply = pair.a.set(&format!(
        "public_key={}\npmtu_local_ipv4=127.0.0.1",
        encode(pair.b.public.as_bytes())
    ));
    assert_eq!(reply, "errno=22\n\n", "a loopback feedback source");
    observe(
        "T6-12",
        "ipv4-1252",
        &[
            ("method", "in_process".to_owned()),
            ("inner_mps", mps.to_string()),
            ("df0_fragments", n.to_string()),
            ("df0_reassembled", "true".to_owned()),
            ("df1_delivered", "0".to_owned()),
            ("ipv6_unsupported_flag", "1".to_owned()),
            ("ipv6_dropped", unsupported.to_string()),
            ("oversize_dropped", oversize.to_string()),
            ("feedback_generated", generated.to_string()),
            ("feedback_suppressed", suppressed.to_string()),
            ("loopback_source_errno", "22".to_owned()),
        ],
    );
    // A larger path: inner IPv6 of 1280 fits and arrives whole.
    let mut pair = confirmed_pair(
        false,
        false,
        Side::policy("endpoint_preferred").activated(),
        Side::policy("endpoint_preferred"),
        1472,
    );
    pair.traffic = None;
    let s = pair.a_status();
    assert!(s.is("pmtu_inner_ipv6_unsupported", "0"), "{}", s.summary());
    pair.settle(10);
    let v6 = pair.a_sends_v6(1280);
    let too_big = pair.a_sends_v6(s.u("pmtu_inner_mps").unwrap() as usize + 1);
    pair.settle(100);
    assert_eq!(pair.b_got(&v6), 1, "1280-byte inner IPv6");
    assert_eq!(pair.b_got(&too_big), 0, "oversize inner IPv6");
    observe(
        "T6-12",
        "ipv6-1280-fits",
        &[
            ("method", "in_process".to_owned()),
            (
                "inner_mps",
                s.get("pmtu_inner_mps").unwrap_or("").to_owned(),
            ),
            ("ipv6_1280_delivered", "1".to_owned()),
            ("ipv6_oversize_delivered", "0".to_owned()),
        ],
    );
}

/// T6-13 and T6-15: a legacy peer (no DPLPMTUD configuration, the R3 "E
/// capability absent" case) against each local policy, with each side
/// initiating. Disabled is legacy; preferred sends at most three CAP_REQs
/// and never a probe, and with a configured fallback runs on finite L
/// (`local_fallback`, tier `l`, no confirmed U, the cap never raised above
/// the provisional base: min(1300, 1200)) with data flowing;
/// required blocks peer data in both directions while the handshake still
/// completes. The legacy peer never writes a control message to its TUN.
#[cfg(feature = "mock-instant")]
fn task6_legacy_fallback_body() {
    for (name, a_side) in [
        ("disabled", Side::policy("disabled")),
        ("preferred", Side::policy("endpoint_preferred").activated()),
        (
            "preferred-fallback1300",
            Side::policy("endpoint_preferred")
                .with("pmtu_fallback_u=1300")
                .activated(),
        ),
        ("required", Side::policy("endpoint_required").activated()),
    ] {
        for a_initiates in [true, false] {
            let cell = format!(
                "{}-{}",
                name,
                if a_initiates {
                    "a-initiates"
                } else {
                    "legacy-initiates"
                }
            );
            let mut pair = Pair::new(false, false, a_side.clone(), Side::policy("legacy"));
            pair.relay.set_max(Dir::AtoB, 1472);
            pair.relay.set_max(Dir::BtoA, 1472);
            let mut a_sent = Vec::new();
            let mut b_sent = Vec::new();
            if a_initiates {
                a_sent.push(pair.a_sends(SMALL_INNER, false));
            } else {
                b_sent.push(pair.b_sends(SMALL_INNER));
            }
            for _ in 0..12 {
                pair.run_until(5_000, 250, |_, _| false);
                a_sent.push(pair.a_sends(SMALL_INNER, false));
                b_sent.push(pair.b_sends(SMALL_INNER));
            }
            pair.run_until(120_000, 250, |_, _| false);
            let a_delivered = a_sent.iter().filter(|p| pair.b_got(p) == 1).count();
            let b_delivered = b_sent
                .iter()
                .filter(|p| pair.a_inbox.iter().any(|q| q == *p))
                .count();
            let log = pair.relay.log();
            let cap_reqs = log
                .iter()
                .filter(|r| r.dir == Dir::AtoB && r.len == CAP_REQ_U)
                .count();
            let probes = requests_a(&log, &[SMALL_U])
                .iter()
                .filter(|r| r.len != CAP_REQ_U)
                .count();
            let handshakes = log.iter().filter(|r| r.kind == 1 || r.kind == 2).count();
            let b_non_ip = pair
                .b_inbox
                .iter()
                .filter(|p| p.is_empty() || (p[0] >> 4 != 4 && p[0] >> 4 != 6))
                .count();
            let s = pair.a_status();
            assert_eq!(probes, 0, "{}: a probe without capability", cell);
            assert_eq!(b_non_ip, 0, "{}: control reached the legacy TUN", cell);
            assert!(handshakes >= 2, "{}: no handshake", cell);
            let cycles = request_cycles(&log).unwrap_or_else(|e| panic!("{}: {}", cell, e));
            let (sessions, final_cycle) = (&cycles.sessions, cycles.final_cycle);
            match name {
                "disabled" => {
                    assert_eq!(cap_reqs, 0, "{}", cell);
                    assert_eq!(a_delivered, a_sent.len(), "{}", cell);
                    assert_eq!(b_delivered, b_sent.len(), "{}", cell);
                    assert!(s.get("pmtu_policy").is_none(), "{}: not legacy", cell);
                }
                "preferred" => {
                    assert_eq!(final_cycle, 3, "{}: {:?}", cell, sessions);
                    assert!(s.is("pmtu_capability", "unconfirmed"), "{}", s.summary());
                    assert!(b_delivered >= b_sent.len() - 1, "{}: inbound", cell);
                }
                "preferred-fallback1300" => {
                    assert_eq!(final_cycle, 3, "{}: {:?}", cell, sessions);
                    assert!(s.is("pmtu_state", "local_fallback"), "{}", s.summary());
                    assert!(s.is("pmtu_tier", "l"), "{}", cell);
                    assert!(s.is("pmtu_confirmed_u", "none"), "{}", cell);
                    // min(fallback 1300, provisional base 1200): never raised.
                    assert_eq!(
                        s.u("pmtu_operational_u"),
                        Some(1200),
                        "{}: {}",
                        cell,
                        s.summary()
                    );
                    assert!(a_delivered >= a_sent.len() - 2, "{}: outbound", cell);
                    assert!(b_delivered >= b_sent.len() - 1, "{}: inbound", cell);
                    let full = pair.a_sends(1200 - 32, true);
                    pair.settle(30);
                    assert_eq!(pair.b_got(&full), 1, "{}: fallback MPS", cell);
                }
                _ => {
                    assert_eq!(final_cycle, 3, "{}: {:?}", cell, sessions);
                    assert_eq!(a_delivered, 0, "{}: required sent data", cell);
                    assert_eq!(b_delivered, 0, "{}: required accepted data", cell);
                    assert!(s.is("pmtu_outbound_ready", "0"), "{}", cell);
                    assert!(s.is("pmtu_inbound_ready", "0"), "{}", cell);
                }
            }
            observe(
                "T6-13",
                &cell,
                &[
                    ("method", "in_process_same_build_legacy_peer".to_owned()),
                    ("cap_req_sends", cap_reqs.to_string()),
                    ("probe_sends", probes.to_string()),
                    ("a_to_b_delivered", a_delivered.to_string()),
                    ("a_to_b_sent", a_sent.len().to_string()),
                    ("b_to_a_delivered", b_delivered.to_string()),
                    ("b_to_a_sent", b_sent.len().to_string()),
                    ("handshake_datagrams", handshakes.to_string()),
                    ("request_sessions", sessions.len().to_string()),
                    ("final_cycle_requests", final_cycle.to_string()),
                    (
                        "max_session_requests",
                        sessions.iter().map(|e| e.1).max().unwrap_or(0).to_string(),
                    ),
                    ("pacing_violations", "0".to_owned()),
                    ("request_gaps_ms", format!("{:?}", cycles.gaps)),
                    ("state", s.state().to_owned()),
                    ("tier", s.get("pmtu_tier").unwrap_or("absent").to_owned()),
                    ("legacy_tun_non_ip", b_non_ip.to_string()),
                ],
            );
            if name == "preferred-fallback1300" {
                observe(
                    "T6-15",
                    &cell,
                    &[
                        ("method", "in_process".to_owned()),
                        ("tier", "l".to_owned()),
                        (
                            "operational_u",
                            s.get("pmtu_operational_u").unwrap_or("").to_owned(),
                        ),
                        ("fallback_u", "1300".to_owned()),
                        ("confirmed_u", "none".to_owned()),
                        (
                            "provenance",
                            s.get("pmtu_operational_provenance")
                                .unwrap_or("")
                                .to_owned(),
                        ),
                    ],
                );
            }
        }
    }
}

/// T6-14: capability outcomes, preferred and required. A supported peer
/// confirms with one CAP_REQ; a peer with the extension disabled is
/// silence (`capability_unconfirmed`) after three; one lost CAP_ACK costs
/// one retry; all lost is unconfirmed; a late CAP_ACK from the expired
/// cycle changes nothing. A same-path fallback never raises the cap above
/// what E had confirmed on that path.
#[cfg(feature = "mock-instant")]
fn task6_capability_outcomes_body() {
    for policy in ["endpoint_preferred", "endpoint_required"] {
        for case in [
            "supported",
            "peer-disabled",
            "lost-one",
            "lost-all",
            "late-ack",
        ] {
            let cell = format!("{}-{}", policy, case);
            let b_side = if case == "peer-disabled" {
                Side::policy("disabled")
            } else {
                Side::policy("endpoint_preferred")
            };
            let mut pair = Pair::new(false, false, Side::policy(policy).activated(), b_side);
            let mut back = Path::open(1472);
            match case {
                "lost-one" => back.drop_next = vec![(ACK_U, 1)],
                "lost-all" | "late-ack" => back.drop_lens = vec![ACK_U],
                _ => {}
            }
            pair.relay.set_path(Dir::BtoA, back);
            pair.relay.set_max(Dir::AtoB, 1472);
            if case == "late-ack" {
                pair.relay.keep(Dir::BtoA, ACK_U);
            }
            pair.a_sends(SMALL_INNER, false);
            pair.traffic = Some(5_000);
            pair.last_traffic = pair.now();
            let s = pair
                .run_until(5 * 60_000, 250, |_, s| {
                    matches!(
                        s.get("pmtu_capability"),
                        Some("confirmed") | Some("unconfirmed") | Some("unsupported_version")
                    )
                })
                .unwrap_or_else(|| panic!("{}: no capability outcome", cell));
            let cap_reqs = pair
                .relay
                .log()
                .iter()
                .filter(|r| r.dir == Dir::AtoB && r.len == CAP_REQ_U)
                .count();
            let expect = match case {
                "supported" => ("confirmed", 1),
                "lost-one" => ("confirmed", 2),
                _ => ("unconfirmed", 3),
            };
            assert!(
                s.is("pmtu_capability", expect.0),
                "{}: {}",
                cell,
                s.summary()
            );
            assert_eq!(cap_reqs, expect.1, "{}: CAP_REQs", cell);
            if expect.0 == "unconfirmed" {
                assert!(
                    s.is("pmtu_reason", "capability_unconfirmed"),
                    "{}: {}",
                    cell,
                    s.summary()
                );
            }
            let mut late_effect = "n/a".to_owned();
            if case == "late-ack" {
                let kept = pair.relay.kept(Dir::BtoA);
                assert!(!kept.is_empty());
                let before = pair.a_status();
                pair.relay.inject(Dir::BtoA, &kept[0].1);
                pair.settle(20);
                let after = pair.a_status();
                assert!(after.is("pmtu_capability", "unconfirmed"), "{}", cell);
                assert_eq!(evidence(&after), evidence(&before), "{}", cell);
                late_effect = "none".to_owned();
            }
            observe(
                "T6-14",
                &cell,
                &[
                    ("method", "in_process".to_owned()),
                    (
                        "capability",
                        s.get("pmtu_capability").unwrap_or("").to_owned(),
                    ),
                    ("reason", s.get("pmtu_reason").unwrap_or("").to_owned()),
                    ("cap_req_sends", cap_reqs.to_string()),
                    ("late_ack_effect", late_effect),
                ],
            );
        }
    }
    // A same-path fallback above the confirmed size never raises the cap.
    let mut pair = confirmed_pair(
        false,
        false,
        Side::policy("endpoint_preferred")
            .with("pmtu_fallback_u=1460")
            .activated(),
        Side::policy("endpoint_preferred"),
        1252,
    );
    let key = encode(pair.a.public.as_bytes());
    assert_eq!(
        pair.b
            .set(&format!("public_key={}\npmtu_policy=disabled", key)),
        UAPI_OK
    );
    let mut highest = 0u32;
    pair.run_until(10 * 60_000, 250, |_, s| {
        highest = highest.max(s.u("pmtu_operational_u").unwrap_or(0));
        false
    });
    assert!(highest <= 1252, "fallback raised the cap to {}", highest);
    observe(
        "T6-14",
        "fallback-never-raises",
        &[
            ("method", "in_process".to_owned()),
            ("confirmed_ceiling_u", "1252".to_owned()),
            ("fallback_u", "1460".to_owned()),
            ("highest_operational_after_loss_u", highest.to_string()),
        ],
    );
}

/// T6-10: local send outcomes on the production qualified socket, injected
/// by the Device's own single-attempt diagnostics seam (the real send call
/// site returns the scripted errno instead of sending). A bare EMSGSIZE is
/// counted as a local refusal, never read as a numeric MTU, never as loss
/// and never as delivery; ENOBUFS is queue pressure; EAGAIN waits for a
/// writable event. None of these lowers the confirmed size or the hard
/// maximum, and evidence keeps being earned only by authenticated ACKs.
#[cfg(feature = "mock-instant")]
fn task6_local_completions_body() {
    use crate::device::udp_diagnostics::{FaultRule, Op, Step};
    for (name, errno, counter) in [
        ("emsgsize", libc::EMSGSIZE, "emsgsize"),
        ("enobufs", libc::ENOBUFS, "queue_pressure"),
        ("eagain", libc::EAGAIN, "would_block"),
    ] {
        let mut pair = confirmed_pair(
            false,
            false,
            Side::policy("endpoint_preferred").activated(),
            Side::policy("endpoint_preferred"),
            1472,
        );
        away_from_maintenance(&mut pair, 5_000);
        let before = pair.a_status();
        let hard = before.get("pmtu_hard_max_u").unwrap().to_owned();
        let sent_before = pair
            .relay
            .log()
            .iter()
            .filter(|r| r.dir == Dir::AtoB)
            .count();
        pair.a.handle.device.read().udp_diag.plan(vec![FaultRule {
            op: Op::Send,
            site: None,
            socket: None,
            dest: Some(pair.relay.to_b),
            script: vec![Step::Fail(errno), Step::Fail(errno)],
        }]);
        let mut lowest = u32::MAX;
        pair.run_until(3 * 60_000, 250, |_, s| {
            lowest = lowest.min(s.u("pmtu_confirmed_u").unwrap_or(0));
            false
        });
        let s = pair.a_status();
        let fired = pair.a.handle.device.read().udp_diag.pending_fail_steps() == 0;
        assert!(fired, "{}: the scripted failures fired", name);
        let local = s.counter("pmtu_local_failures", counter)
            - before.counter("pmtu_local_failures", counter);
        assert!(local >= 1, "{}: {}", name, s.summary());
        assert_eq!(s.get("pmtu_hard_max_u"), Some(hard.as_str()), "{}", name);
        assert!(
            s.is("pmtu_observed_u", "1472") || s.is("pmtu_observed_u", "none"),
            "{}: invented an observation: {}",
            name,
            s.summary()
        );
        assert_eq!(lowest, 1472, "{}: a local failure lowered the size", name);
        let sent_after = pair
            .relay
            .log()
            .iter()
            .filter(|r| r.dir == Dir::AtoB)
            .count();
        assert!(sent_after > sent_before, "{}: traffic resumed", name);
        observe(
            "T6-10",
            name,
            &[
                ("method", "in_process_send_seam".to_owned()),
                ("errno", errno.to_string()),
                ("counter", counter.to_owned()),
                ("counted", local.to_string()),
                ("hard_max_u", hard.clone()),
                ("lowest_confirmed_u", lowest.to_string()),
                ("numeric_mtu_invented", "false".to_owned()),
            ],
        );
    }
}

/// One `task6_awg_boundaries` profile: search at `ceiling`, observe, check.
/// A profile that never negotiates E within the activation horizon is
/// observed (`negotiated=false`, with its local refusal count) and reported
/// as an error rather than panicking, so every profile is recorded.
fn awg_profile_cell(p: &Profile, ceiling: usize) -> Result<(), String> {
    let policy = if p.name.ends_with("-required") {
        "endpoint_required"
    } else {
        "endpoint_preferred"
    };
    let mut pair = Pair::with_devices(
        false,
        false,
        Side::policy(policy).activated(),
        Side::policy(policy),
        &p.device,
    );
    pair.traffic_len = 40;
    pair.relay.set_max(Dir::AtoB, ceiling);
    pair.relay.set_max(Dir::BtoA, ceiling);
    pair.a_sends(40, false);
    pair.traffic = Some(5_000);
    pair.last_traffic = pair.now();
    let done = pair.run_until(20 * 60_000, 250, |_, s| {
        s.state() == "complete" || s.is("pmtu_reason", "activation_expired")
    });
    let s = done.unwrap_or_else(|| pair.a_status());
    let log = pair.relay.log();
    let count = |dir: Dir, len: usize| log.iter().filter(|r| r.dir == dir && r.len == len).count();
    let cap_req = count(Dir::AtoB, CAP_REQ_U + p.s4);
    // A's accepted E requests on the wire: CAP_REQs and probes (the data
    // here is 40-byte inner packets, far below 548).
    let requests = log
        .iter()
        .filter(|r| r.dir == Dir::AtoB && (r.len == CAP_REQ_U + p.s4 || r.len >= 548))
        .count();
    let acks = count(Dir::BtoA, ACK_U + p.s4);
    let initiation = count(Dir::AtoB, 148 + p.s1);
    let response = count(Dir::BtoA, 92 + p.s2);
    let refused = s.counter("pmtu_errors", "encode_refused");
    let negotiated = s.is("pmtu_capability", "confirmed");
    let confirmed = s.u("pmtu_confirmed_u").map(|u| u as usize);
    let mut fields = vec![
        ("method", "in_process".to_owned()),
        ("s1", p.s1.to_string()),
        ("s2", p.s2.to_string()),
        ("s4", p.s4.to_string()),
        ("cap_req_u", (CAP_REQ_U + p.s4).to_string()),
        ("ack_u", (ACK_U + p.s4).to_string()),
        ("initiation_u", (148 + p.s1).to_string()),
        ("cap_req_seen", cap_req.to_string()),
        ("acks_seen", acks.to_string()),
        ("accepted_requests", requests.to_string()),
        ("policy", policy.to_owned()),
        ("initiations_seen", initiation.to_string()),
        ("responses_seen", response.to_string()),
        ("negotiated", negotiated.to_string()),
        ("encode_refused", refused.to_string()),
        ("state", s.state().to_owned()),
        ("reason", s.get("pmtu_reason").unwrap_or("").to_owned()),
        ("optional_bytes", p.optional_bytes.to_string()),
    ];
    let mut why = None;
    if !negotiated || s.state() != "complete" {
        why = Some(format!(
            "no E negotiation: {} CAP_REQs on the wire, {} local refusals, {}",
            cap_req,
            refused,
            s.summary()
        ));
    }
    if why.is_none() {
        let confirmed = confirmed.unwrap();
        let operational = s.u("pmtu_operational_u").unwrap() as usize;
        let mps = s.u("pmtu_inner_mps").unwrap() as usize;
        pair.oversize_drops_are_probes(Dir::AtoB, 3);
        if !pair.oversize_drops_are_probes(Dir::BtoA, 0).is_empty() {
            why = Some("B exceeded the path".to_owned());
        }
        if confirmed > ceiling || ceiling - confirmed > 7 {
            why = Some(format!("confirmed {} vs ceiling {}", confirmed, ceiling));
        }
        if mps != operational - 32 - p.s4 {
            why = Some(format!("inner MPS {} vs U {}", mps, operational));
        }
        if cap_req == 0 || acks < 2 {
            why = Some("E control not of exact plaintext + 32 + S4".to_owned());
        }
        if !p.optional_bytes && (initiation == 0 || response == 0) {
            why = Some("handshake sizes not S1/S2 exact".to_owned());
        }
        pair.traffic = None;
        pair.settle(20);
        let full = pair.a_sends(mps, true);
        pair.settle(50);
        let delivered = pair.b_got(&full);
        if delivered != 1 {
            why = Some("a full-MPS packet was not delivered once".to_owned());
        }
        let largest = log
            .iter()
            .filter(|r| r.verdict != Verdict::Oversize)
            .map(|r| r.len)
            .max()
            .unwrap();
        fields.push(("confirmed_u", confirmed.to_string()));
        fields.push(("inner_mps", mps.to_string()));
        fields.push(("largest_forwarded_u", largest.to_string()));
        fields.push(("full_mps_delivered", (delivered == 1).to_string()));
    }
    observe("T6-11", p.name, &fields);
    why.map_or(Ok(()), Err)
}

// ---------------------------------------------------------------- isolated scenarios

#[test]
#[cfg(feature = "mock-instant")]
fn task6_mtu_matrix() {
    isolated(
        module_path!(),
        "task6_mtu_matrix",
        SCENARIO_LIMIT,
        task6_mtu_matrix_body,
    );
}

#[test]
#[cfg(feature = "mock-instant")]
fn task6_attempt_bound() {
    isolated(
        module_path!(),
        "task6_attempt_bound",
        SCENARIO_LIMIT,
        task6_attempt_bound_body,
    );
}

#[test]
#[cfg(feature = "mock-instant")]
fn task6_drop_and_raise() {
    isolated(
        module_path!(),
        "task6_drop_and_raise",
        SCENARIO_LIMIT,
        task6_drop_and_raise_body,
    );
}

#[test]
#[cfg(feature = "mock-instant")]
fn task6_asymmetric_required() {
    isolated(
        module_path!(),
        "task6_asymmetric_required",
        SCENARIO_LIMIT,
        task6_asymmetric_required_body,
    );
}

#[test]
#[cfg(feature = "mock-instant")]
fn task6_ack_outage_and_handoff() {
    isolated(
        module_path!(),
        "task6_ack_outage_and_handoff",
        SCENARIO_LIMIT,
        task6_ack_outage_and_handoff_body,
    );
}

#[test]
#[cfg(feature = "mock-instant")]
fn task6_loss_reorder() {
    isolated(
        module_path!(),
        "task6_loss_reorder",
        SCENARIO_LIMIT,
        task6_loss_reorder_body,
    );
}

#[test]
#[cfg(feature = "mock-instant")]
fn task6_stale_identity() {
    isolated(
        module_path!(),
        "task6_stale_identity",
        SCENARIO_LIMIT,
        task6_stale_identity_body,
    );
}

#[test]
#[cfg(feature = "mock-instant")]
fn task6_awg_boundaries() {
    isolated(
        module_path!(),
        "task6_awg_boundaries",
        SCENARIO_LIMIT,
        task6_awg_boundaries_body,
    );
}

#[test]
#[cfg(feature = "mock-instant")]
fn task6_inner_feedback() {
    isolated(
        module_path!(),
        "task6_inner_feedback",
        SCENARIO_LIMIT,
        task6_inner_feedback_body,
    );
}

#[test]
#[cfg(feature = "mock-instant")]
fn task6_legacy_fallback() {
    isolated(
        module_path!(),
        "task6_legacy_fallback",
        SCENARIO_LIMIT,
        task6_legacy_fallback_body,
    );
}

#[test]
#[cfg(feature = "mock-instant")]
fn task6_capability_outcomes() {
    isolated(
        module_path!(),
        "task6_capability_outcomes",
        SCENARIO_LIMIT,
        task6_capability_outcomes_body,
    );
}

#[test]
#[cfg(feature = "mock-instant")]
fn task6_local_completions() {
    isolated(
        module_path!(),
        "task6_local_completions",
        SCENARIO_LIMIT,
        task6_local_completions_body,
    );
}

/// T6-16 through the C ABI: 1000 host pairs on one process accounting
/// authority.
#[cfg(feature = "ffi-bindings")]
mod fair {
    #![cfg_attr(not(feature = "mock-instant"), allow(dead_code, unused_imports))]
    use super::*;
    use crate::ffi::pmtu::*;
    use crate::ffi::{new_tunnel, tunnel_free};
    use crate::noise::Tunn;
    use crate::pmtu::shared::Accounting;
    use base64::engine::general_purpose::STANDARD as BASE64;
    use base64::Engine as _;
    use parking_lot::Mutex as PMutex;
    use std::ffi::CString;
    use std::mem::size_of;
    use std::ptr;

    type Tunnel = *mut PMutex<Tunn>;

    fn hdr(size: usize) -> wgp_hdr {
        wgp_hdr {
            struct_size: size as u32,
            abi_version: 1,
            flags: 0,
            reserved: 0,
        }
    }

    fn path(generation: u64) -> wgp_path_v1 {
        wgp_path_v1 {
            hdr: hdr(size_of::<wgp_path_v1>()),
            path_generation: wgp_u64::new(generation),
            profile_generation: wgp_u64::new(1),
            hard_u: 1472,
            ip_header_bytes: 20,
            qualification_bits: 31,
            family: 4,
            reserved: [0; 2],
        }
    }

    fn tunnel(me: &StaticSecret, peer: &PublicKey, index: u32) -> Tunnel {
        let b64 = |b: &[u8]| CString::new(BASE64.encode(b)).unwrap();
        let t = unsafe {
            new_tunnel(
                b64(&me.to_bytes()).as_ptr(),
                b64(peer.as_bytes()).as_ptr(),
                ptr::null(),
                0,
                index,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
            )
        };
        assert!(!t.is_null());
        t
    }

    /// One host side: its tunnel, context and path record.
    struct Host {
        tunnel: Tunnel,
        ctx: *mut wireguard_pmtu_v1,
        path: wgp_path_v1,
        local: Ipv4Addr,
    }

    impl Drop for Host {
        fn drop(&mut self) {
            unsafe {
                wireguard_pmtu_destroy_v1(self.ctx);
                tunnel_free(self.tunnel);
            }
        }
    }

    struct Pairing {
        a: Host,
        b: Host,
    }

    fn limits() -> wgp_limits_v1 {
        wgp_limits_v1 {
            hdr: hdr(size_of::<wgp_limits_v1>()),
            transport_u: 1472,
            control_u: 1472,
            candidate_u: 1472,
            reserved: 0,
        }
    }

    fn result() -> wgp_result_v1 {
        wgp_result_v1 {
            hdr: hdr(size_of::<wgp_result_v1>()),
            ..Default::default()
        }
    }

    /// What the host world observed across one schedule. Contexts are
    /// numbered 2i (A of pair i) and 2i + 1 (B of pair i).
    #[derive(Default)]
    struct World {
        /// (time, context, U) of every E request (CAP_REQ or probe) sent.
        requests: Vec<(u64, usize, u32)>,
        /// (time, context, U) of every E answer (CAP_ACK or PROBE_ACK) sent.
        responses: Vec<(u64, usize, u32)>,
        /// Network outputs of every kind.
        outputs: u64,
    }

    impl Host {
        fn write(&mut self, pkt: &[u8], now: u64, dst: &mut [u8]) -> (i32, wgp_result_v1) {
            let inner = wgp_inner_v1 {
                hdr: hdr(size_of::<wgp_inner_v1>()),
                local_ipv4: self.local.octets(),
                address_flags: 1,
                ..Default::default()
            };
            let lim = limits();
            let mut r = result();
            let ret = unsafe {
                wireguard_pmtu_write_v1(
                    self.ctx,
                    pkt.as_ptr(),
                    pkt.len() as u32,
                    &inner,
                    &lim,
                    wgp_u64::new(now),
                    dst.as_mut_ptr(),
                    dst.len() as u32,
                    &mut r,
                )
            };
            (ret, r)
        }

        fn poll(&mut self, now: u64, dst: &mut [u8]) -> (i32, wgp_result_v1) {
            let lim = limits();
            let mut r = result();
            let ret = unsafe {
                wireguard_pmtu_poll_v1(
                    self.ctx,
                    &lim,
                    wgp_u64::new(now),
                    dst.as_mut_ptr(),
                    dst.len() as u32,
                    &mut r,
                )
            };
            (ret, r)
        }

        fn read(
            &mut self,
            bytes: &[u8],
            from: u32,
            now: u64,
            dst: &mut [u8],
        ) -> (i32, wgp_result_v1) {
            let mut addr = [0u8; 16];
            addr[..4].copy_from_slice(&[192, 0, 2, (from % 250) as u8 + 1]);
            let rx = wgp_rx_v1 {
                hdr: hdr(size_of::<wgp_rx_v1>()),
                candidate_path: self.path,
                source_family: 4,
                source_port: 40_000 + from,
                source_address: addr,
                original_u: bytes.len() as u32,
                receive_flags: 0,
            };
            let lim = limits();
            let mut r = result();
            let ret = unsafe {
                wireguard_pmtu_read_v1(
                    self.ctx,
                    bytes.as_ptr(),
                    bytes.len() as u32,
                    &rx,
                    &lim,
                    wgp_u64::new(now),
                    dst.as_mut_ptr(),
                    dst.len() as u32,
                    &mut r,
                )
            };
            (ret, r)
        }

        fn sent(&mut self, r: &wgp_result_v1, len: u32, now: u64) {
            let e = wgp_event_v1 {
                hdr: hdr(size_of::<wgp_event_v1>()),
                kind: 1,
                handle: r.handle,
                accepted_at_ms: wgp_u64::new(now),
                path_generation: r.path_generation,
                profile_generation: r.profile_generation,
                actual_u: len,
                ..Default::default()
            };
            let ret = unsafe { wireguard_pmtu_event_v1(self.ctx, &e, wgp_u64::new(now)) };
            assert_eq!(ret, 0, "Sent accepted");
        }

        fn status(&mut self, now: u64) -> wgp_status_v1 {
            let mut st = wgp_status_v1 {
                hdr: hdr(size_of::<wgp_status_v1>()),
                ..Default::default()
            };
            assert_eq!(
                unsafe { wireguard_pmtu_status_v1(self.ctx, wgp_u64::new(now), &mut st) },
                0
            );
            st
        }
    }

    /// The host's handling of one network output of side `a` (or B) of
    /// pair `i`: reported Sent and delivered whole to the other side, whose
    /// immediate output, if any, is handled the same way. Plain WireGuard:
    /// a CAP_REQ is U 160, an ACK U 136, a probe at least U 548; ordinary
    /// data and keepalives are smaller here.
    fn deliver(
        p: &mut Pairing,
        i: usize,
        a: bool,
        bytes: Vec<u8>,
        r: &wgp_result_v1,
        now: u64,
        w: &mut World,
    ) {
        let len = r.output_len;
        let ctx = 2 * i + usize::from(!a);
        let (from, to) = if a {
            (&mut p.a, &mut p.b)
        } else {
            (&mut p.b, &mut p.a)
        };
        from.sent(r, len, now);
        w.outputs += 1;
        if len == 160 || len >= 548 {
            w.requests.push((now, ctx, len));
        } else if len == 136 {
            w.responses.push((now, ctx, len));
        }
        let mut buf = vec![0u8; 65535];
        let (ret, rb) = to.read(&bytes, ctx as u32, now, &mut buf);
        if ret == 0 && rb.kind == 1 {
            let out = buf[..rb.output_len as usize].to_vec();
            deliver(p, i, !a, out, &rb, now, w);
        }
    }

    /// One service opportunity for one context: poll it once and handle a
    /// network output.
    fn service(p: &mut Pairing, i: usize, a: bool, now: u64, w: &mut World, buf: &mut [u8]) {
        let host = if a { &mut p.a } else { &mut p.b };
        let (ret, r) = host.poll(now, buf);
        if ret == 0 && r.kind == 1 {
            let bytes = buf[..r.output_len as usize].to_vec();
            deliver(p, i, a, bytes, &r, now, w);
        }
    }

    fn pairs(n: usize, acct: &Arc<Accounting>, now: u64) -> Vec<Pairing> {
        crate::ffi::pmtu::TEST_ACCOUNTING.with(|a| *a.borrow_mut() = Some(Arc::clone(acct)));
        let config = |policy: u32| wgp_config_v1 {
            hdr: hdr(size_of::<wgp_config_v1>()),
            policy,
            family: 4,
            host_features: 7,
            profile_id: 1,
            ..Default::default()
        };
        (0..n)
            .map(|i| {
                let (ka, kb) = (
                    StaticSecret::random_from_rng(OsRng),
                    StaticSecret::random_from_rng(OsRng),
                );
                let (pa, pb) = (PublicKey::from(&ka), PublicKey::from(&kb));
                let side = |k: &StaticSecret, p: &PublicKey, idx: u32, g: u64, local: Ipv4Addr| {
                    let tunnel = tunnel(k, p, idx);
                    let path = path(g);
                    let mut ctx = ptr::null_mut();
                    let ret = unsafe {
                        wireguard_pmtu_create_v1(
                            tunnel,
                            &config(1),
                            &path,
                            wgp_u64::new(now),
                            &mut ctx,
                        )
                    };
                    assert_eq!(ret, 0);
                    Host {
                        tunnel,
                        ctx,
                        path,
                        local,
                    }
                };
                let local = |n: usize, s: u8| Ipv4Addr::new(10, (n >> 8) as u8 + 100, n as u8, s);
                Pairing {
                    a: side(&ka, &pb, 2 * i as u32 + 1, 10 + i as u64, local(i, 1)),
                    b: side(&kb, &pa, 2 * i as u32 + 2, 50_000 + i as u64, local(i, 2)),
                }
            })
            .collect()
    }

    /// The service orders under test: every host context is offered one
    /// call per round in each, so all three are fair to the host; they
    /// differ in who is offered first.
    fn order(schedule: &str, round: u64, n: usize, rng: &mut Rng) -> Vec<usize> {
        let mut v: Vec<usize> = (0..n).collect();
        match schedule {
            "fixed-order" => {}
            "rotating" => v.rotate_left((round as usize * 7) % n),
            _ => {
                for i in (1..n).rev() {
                    let j = (rng.next() % (i as u64 + 1)) as usize;
                    v.swap(i, j);
                }
            }
        }
        v
    }

    /// T6-16, feasible contested admission: 40 C-ABI pairs (80 contexts),
    /// all eligible from the same instant once their sessions exist, each
    /// needing only a few initiations (capability, base, maximum probe),
    /// far fewer than the budget supplies before any demand deadline. Every
    /// context is polled once per 100 ms round. The fair bound is derived and
    /// printed before any check, from the accepted process queue: first come
    /// first served, where the first `INIT_WINDOW` (W) waiting initiators
    /// may ask at once, so no initiator is overtaken by more than W - 1
    /// others. A context waits for at most the contenders ahead of it plus
    /// those W - 1, so every first grant comes within
    /// (contexts - burst + W - 1) / rate + one round, and at most W - 1
    /// repeat grants go to already-served contexts while any one context
    /// still waits for its first ("overtaken"). Repeat grants made while
    /// anyone waits are reported in total ("bypasses"). Fixed, rotating and
    /// seeded permuted host orders must all meet the bound: the host polls
    /// every context fairly, the order is not its burden.
    ///
    /// Negative control: the fixed order again with the process queue
    /// bypassed (every context may ask the shared buckets directly, as
    /// before the repair) must violate the bound, and the queue restored
    /// afterwards must meet it again.
    #[cfg(feature = "mock-instant")]
    fn task6_feasible_fair_admission_body() {
        const N: usize = 40;
        let contexts = 2 * N;
        let (rate, burst, round) = (10u64, 10u64, 100u64);
        let window = crate::pmtu::shared::INIT_WINDOW as u64;
        let bound_ms = (contexts as u64 - burst + window - 1) * 1000 / rate + round;
        let overtaken_bound = window as usize - 1;
        let mut failures = Vec::new();
        let runs = [
            ("fixed-order", false),
            ("rotating", false),
            ("permuted", false),
            ("fixed-order", true),
            ("fixed-order", false),
        ];
        for (n, (schedule, bypass)) in runs.iter().copied().enumerate() {
            let subcase = match (bypass, n) {
                (true, _) => format!("feasible-{}-bypassed", schedule),
                (false, 4) => format!("feasible-{}-restored", schedule),
                _ => format!("feasible-{}", schedule),
            };
            let start = 1_000u64;
            let acct = Arc::new(Accounting::with_manual_clock(start));
            acct.set_init_bypass(bypass);
            let mut ps = pairs(N, &acct, start);
            let mut w = World::default();
            let mut buf = vec![0u8; 65535];
            let now = start;
            for (i, p) in ps.iter_mut().enumerate() {
                let pkt = packet_v4(p.a.local, p.b.local, 100, i as u16, true);
                let (ret, r) = p.a.write(&pkt, now, &mut buf);
                assert_eq!((ret, r.kind), (0, 1), "initiation");
                let init = buf[..r.output_len as usize].to_vec();
                deliver(p, i, true, init, &r, now, &mut w);
            }
            w.requests.clear();
            w.responses.clear();
            println!(
                "T6BOUND {{\"subcase\":\"{}\",\"contexts\":{},\"rate_per_s\":{},\"burst\":{},\"window\":{},\"round_ms\":{},\"first_grant_bound_ms\":{},\"overtaken_bound\":{}}}",
                subcase, contexts, rate, burst, window, round, bound_ms, overtaken_bound
            );
            let mut rng = Rng::new(0x5eed);
            let mut now = start;
            let mut bypasses = 0usize;
            let mut seen = 0usize;
            for round_no in 0..400u64 {
                now += round;
                acct.set_manual(now);
                #[cfg(feature = "mock-instant")]
                mock_instant::thread_local::MockClock::advance(Duration::from_millis(round));
                for c in order(schedule, round_no, contexts, &mut rng) {
                    service(&mut ps[c / 2], c / 2, c % 2 == 0, now, &mut w, &mut buf);
                }
                // A repeat grant while some context still has none bypasses it.
                for k in seen..w.requests.len() {
                    let (_, ctx, _) = w.requests[k];
                    let first_of_ctx = w.requests[..k].iter().all(|x| x.1 != ctx);
                    let waiting = (0..contexts)
                        .filter(|c| w.requests[..k].iter().all(|x| x.1 != *c))
                        .count();
                    if !first_of_ctx && waiting > 0 {
                        bypasses += 1;
                    }
                }
                seen = w.requests.len();
            }
            let mut first = vec![None; contexts];
            for &(t, ctx, _) in &w.requests {
                first[ctx].get_or_insert(t - start);
            }
            let never = first.iter().filter(|f| f.is_none()).count();
            let worst = first.iter().flatten().copied().max().unwrap_or(0);
            // Per waiting context: repeat grants to served contexts before
            // its own first grant.
            let mut served = vec![false; contexts];
            let mut overtaken = vec![0usize; contexts];
            for &(_, ctx, _) in &w.requests {
                if served[ctx] {
                    for (c, o) in overtaken.iter_mut().enumerate() {
                        if !served[c] {
                            *o += 1;
                        }
                    }
                }
                served[ctx] = true;
            }
            let worst_overtaken = overtaken.iter().copied().max().unwrap_or(0);
            let waiting_after = acct.init_waiting();
            observe(
                "T6-16",
                &subcase,
                &[
                    ("method", "in_process_c_abi".to_owned()),
                    ("schedule", schedule.to_owned()),
                    ("queue_bypassed", bypass.to_string()),
                    ("contexts", contexts.to_string()),
                    ("offered_per_context", "400".to_owned()),
                    ("window", window.to_string()),
                    ("first_grant_bound_ms", bound_ms.to_string()),
                    ("worst_first_grant_ms", worst.to_string()),
                    ("never_served", never.to_string()),
                    ("overtaken_bound", overtaken_bound.to_string()),
                    ("worst_overtaken", worst_overtaken.to_string()),
                    ("bypasses", bypasses.to_string()),
                    ("grants", w.requests.len().to_string()),
                    ("horizon_ms", (now - start).to_string()),
                    ("queue_entries_after", waiting_after.to_string()),
                ],
            );
            let violated = never > 0 || worst > bound_ms || worst_overtaken > overtaken_bound;
            if violated != bypass {
                failures.push(format!(
                    "{}: never served {}, worst first grant {} ms (bound {}), worst overtaken {} (bound {}), bypasses {}",
                    subcase, never, worst, bound_ms, worst_overtaken, overtaken_bound, bypasses
                ));
            }
            drop(ps);
            // Destroyed contexts keep no place in the queue.
            assert_eq!(acct.init_waiting(), 0, "{}: stale queue entries", subcase);
        }
        assert!(failures.is_empty(), "unfair admission: {:?}", failures);
    }

    #[test]
    #[cfg(feature = "mock-instant")]
    fn task6_feasible_fair_admission() {
        isolated(
            module_path!(),
            "task6_feasible_fair_admission",
            SCENARIO_LIMIT,
            task6_feasible_fair_admission_body,
        );
    }

    /// T6-16: at least 1000 host pairs (2000 contexts) over the real C ABI,
    /// all spending from one accounting authority, every context with its
    /// own enable-time demand and each A host also activated by one
    /// application packet, served by three host schedules that offer every
    /// context one call per 100 ms round (fixed order, rotating start,
    /// seeded permutation) over a finite 300 s horizon. Holds: at most one initiated request pending
    /// per context; process initiation within its 10/s and 16 KiB/s token
    /// buckets (bursts 10 and 16 KiB) over every window; per-peer pacing of
    /// at least 1 s; at most one answer per request (no amplification) and
    /// answers within 2/s per peer. Reports per schedule the opportunities
    /// offered, grants, peers granted, worst first-grant wait and the
    /// outcomes the horizon allowed. The budget cannot confirm 1000 peers at
    /// once (2000 initiations need at least 200 s) and every demand ends at
    /// its 9T activation deadline, so no order grants every context; no
    /// such promise is made, and an unserviced context is not expected to
    /// progress. With the process initiation queue, every order must spread
    /// the grants that exist over distinct contexts: a context is granted a
    /// second initiation only after every context that asked before it.
    #[test]
    #[cfg(feature = "mock-instant")]
    fn task6_shared_budgets_fair_service() {
        isolated(
            module_path!(),
            "task6_shared_budgets_fair_service",
            SCENARIO_LIMIT,
            task6_shared_budgets_fair_service_body,
        );
    }

    #[cfg(feature = "mock-instant")]
    fn task6_shared_budgets_fair_service_body() {
        const N: usize = 1000;
        for schedule in ["fixed-order", "rotating", "permuted"] {
            let start = 1_000u64;
            let acct = Arc::new(Accounting::with_manual_clock(start));
            let mut ps = pairs(N, &acct, start);
            let mut w = World::default();
            let mut buf = vec![0u8; 65535];
            let mut now = start;
            // Sessions by hand, then one application packet per A host.
            for (i, p) in ps.iter_mut().enumerate() {
                let pkt = packet_v4(p.a.local, p.b.local, 100, i as u16, true);
                let (ret, r) = p.a.write(&pkt, now, &mut buf);
                assert_eq!((ret, r.kind), (0, 1), "initiation");
                let init = buf[..r.output_len as usize].to_vec();
                deliver(p, i, true, init, &r, now, &mut w);
            }
            w.requests.clear();
            w.responses.clear();
            let mut rng = Rng::new(0x5eed);
            let horizon = 300_000u64;
            let mut opportunities = 0u64;
            let mut pending_max = 0u32;
            let mut round = 0u64;
            while now < start + horizon {
                now += 100;
                acct.set_manual(now);
                #[cfg(feature = "mock-instant")]
                mock_instant::thread_local::MockClock::advance(Duration::from_millis(100));
                for c in order(schedule, round, 2 * N, &mut rng) {
                    opportunities += 1;
                    service(&mut ps[c / 2], c / 2, c % 2 == 0, now, &mut w, &mut buf);
                }
                if round % 50 == 0 {
                    for p in ps.iter_mut().step_by(97) {
                        pending_max = pending_max.max(p.a.status(now).pending_count);
                    }
                }
                round += 1;
            }
            // Budgets over every window (token buckets: burst + rate * L).
            let req = &w.requests;
            let mut worst_window = 0usize;
            let mut worst_bytes = 0u64;
            for (k, &(t, _, _)) in req.iter().enumerate() {
                let window: Vec<_> = req[k..].iter().take_while(|x| x.0 < t + 1_000).collect();
                worst_window = worst_window.max(window.len());
                worst_bytes = worst_bytes.max(window.iter().map(|x| u64::from(x.2)).sum());
            }
            assert!(
                worst_window <= 10 + 10,
                "{}: {} grants in 1 s",
                schedule,
                worst_window
            );
            assert!(
                worst_bytes <= 16_384 * 2,
                "{}: {} bytes in 1 s",
                schedule,
                worst_bytes
            );
            let total_cap = 10 + 10 * horizon / 1000;
            assert!(
                req.len() as u64 <= total_cap,
                "{}: {} grants",
                schedule,
                req.len()
            );
            // Per-context pacing and answers.
            let mut first = vec![None; 2 * N];
            let mut last: Vec<Option<u64>> = vec![None; 2 * N];
            for &(t, i, _) in req {
                if let Some(l) = last[i] {
                    assert!(
                        t >= l + 1_000,
                        "{}: peer {} paced {} ms",
                        schedule,
                        i,
                        t - l
                    );
                }
                last[i] = Some(t);
                first[i].get_or_insert(t);
            }
            assert!(
                w.responses.len() <= req.len(),
                "{}: amplification",
                schedule
            );
            let mut answers = vec![Vec::new(); 2 * N];
            for &(t, i, u) in &w.responses {
                answers[i].push(t);
                assert!(u <= 136, "{}: an answer of U {}", schedule, u);
            }
            for a in &answers {
                for win in a.windows(3) {
                    assert!(win[2] >= win[0] + 1_000, "{}: 3 answers in 1 s", schedule);
                }
            }
            assert!(pending_max <= 1, "{}: {} pending", schedule, pending_max);
            // Every context opted in, so every context had its own enable-time
            // demand: all 2000 compete for the one initiation budget.
            let granted = first.iter().filter(|f| f.is_some()).count();
            let worst_wait = first.iter().flatten().map(|t| t - start).max().unwrap_or(0);
            let (mut cap, mut base, mut expired, mut rekeyed) = (0, 0, 0, 0);
            for p in ps.iter_mut() {
                for st in [p.a.status(now), p.b.status(now)] {
                    cap += usize::from(st.capability_outcome == 2);
                    base += usize::from(st.value_flags & 4 != 0);
                    expired += usize::from(st.reason == 20);
                    rekeyed += usize::from(st.reason == 3);
                }
            }
            // Grants in 30 s buckets, to show the steady 10/s ceiling.
            let mut per30 = vec![0usize; (horizon / 30_000) as usize + 1];
            for &(t, _, _) in req {
                per30[((t - start) / 30_000) as usize] += 1;
            }
            observe(
                "T6-16",
                schedule,
                &[
                    ("method", "in_process_c_abi".to_owned()),
                    ("contexts", (2 * N).to_string()),
                    ("pairs", N.to_string()),
                    ("horizon_ms", horizon.to_string()),
                    ("round_ms", "100".to_owned()),
                    ("opportunities", opportunities.to_string()),
                    ("grants", req.len().to_string()),
                    ("grant_cap_over_horizon", total_cap.to_string()),
                    ("worst_grants_1s", worst_window.to_string()),
                    ("worst_bytes_1s", worst_bytes.to_string()),
                    ("answers", w.responses.len().to_string()),
                    ("contexts_granted", granted.to_string()),
                    ("distinct_floor", req.len().min(2 * N).to_string()),
                    ("worst_first_grant_wait_ms", worst_wait.to_string()),
                    ("pending_max", pending_max.to_string()),
                    ("capability_confirmed", cap.to_string()),
                    ("base_confirmed_at_horizon", base.to_string()),
                    ("activation_expired_at_horizon", expired.to_string()),
                    ("session_changed_at_horizon", rekeyed.to_string()),
                    ("grants_per_30s", format!("{:?}", per30)),
                ],
            );
            // Every demand ends at its 9T activation deadline, so only the
            // grants that fit before it exist; no order can reach every
            // context. Whatever the host order, the process queue spreads
            // them over distinct contexts (T6-F3).
            assert!(
                granted >= req.len().min(2 * N),
                "{}: {} distinct contexts for {} grants",
                schedule,
                granted,
                req.len()
            );
            drop(ps);
        }
    }
}

// ---------------------------------------------------------------- native fixture

/// This process's open descriptors by kind -- `socket`, `pipe`, each
/// anonymous-inode kind (`[eventpoll]`, `[timerfd]`, `[eventfd]`,
/// `[signalfd]`, ...) and `other` -- plus `threads`, its live threads.
#[cfg(not(feature = "mock-instant"))]
fn resources() -> std::collections::BTreeMap<String, i64> {
    let mut kinds = std::collections::BTreeMap::new();
    for e in std::fs::read_dir("/proc/self/fd").unwrap().flatten() {
        let target = std::fs::read_link(e.path())
            .map(|t| t.display().to_string())
            .unwrap_or_default();
        let kind = if let Some(k) = target.strip_prefix("anon_inode:") {
            k.to_owned()
        } else if target.starts_with("socket:") {
            "socket".to_owned()
        } else if target.starts_with("pipe:") {
            "pipe".to_owned()
        } else {
            "other".to_owned()
        };
        *kinds.entry(kind).or_insert(0) += 1;
    }
    let threads = std::fs::read_dir("/proc/self/task").unwrap().count();
    kinds.insert("threads".to_owned(), threads as i64);
    kinds
}

/// The kinds whose count differs from `base`, with the difference.
#[cfg(not(feature = "mock-instant"))]
fn growth(
    base: &std::collections::BTreeMap<String, i64>,
    now: &std::collections::BTreeMap<String, i64>,
) -> std::collections::BTreeMap<String, i64> {
    base.keys()
        .chain(now.keys())
        .map(|k| {
            let d = now.get(k).copied().unwrap_or(0) - base.get(k).copied().unwrap_or(0);
            (k.clone(), d)
        })
        .filter(|(_, d)| *d != 0)
        .collect()
}

/// The process's resources once they match `base`, or after a bounded
/// settling time. A closed Device's threads and descriptors are released by
/// teardown that can still be finishing when `close` returns (a thread is
/// listed in `/proc/self/task` until it has fully exited), so one instant
/// sample can show a transient extra; a real leak stays after the wait and
/// still fails the caller's check.
#[cfg(not(feature = "mock-instant"))]
fn settled_resources(
    base: &std::collections::BTreeMap<String, i64>,
) -> std::collections::BTreeMap<String, i64> {
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    loop {
        let now = resources();
        if growth(base, &now).is_empty() || std::time::Instant::now() >= deadline {
            return now;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// One native-clock pair: A negotiates E with B on real time and delivers
/// data, then everything is closed. Returns the time to confirmation.
#[cfg(not(feature = "mock-instant"))]
fn native_cycle(process: &Arc<ProcessPmtu>, tag: u16) -> Duration {
    let mut pair = Pair::on_process(
        Arc::clone(process),
        false,
        tag % 2 == 1,
        Side::policy("endpoint_preferred").activated(),
        Side::policy("endpoint_preferred"),
        "",
    );
    let first = pair.a_sends(SMALL_INNER, false);
    let start = Instant::now();
    // A once-a-second trace of A's scheduling state, kept for a failure.
    let mut series = Vec::new();
    let mut next_sample = Duration::ZERO;
    loop {
        pair.drain();
        let s = pair.a_status();
        if s.is("pmtu_capability", "confirmed") && s.u("pmtu_confirmed_u").is_some() {
            break;
        }
        if start.elapsed() >= next_sample {
            next_sample += Duration::from_secs(1);
            series.push(format!(
                "{}ms state={} next={} pending={} attempts={} out={} deferred={}",
                start.elapsed().as_millis(),
                s.state(),
                s.get("pmtu_next_deadline_in_ms").unwrap_or("?"),
                s.get("pmtu_pending_probes").unwrap_or("?"),
                s.get("pmtu_accepted_attempts").unwrap_or("?"),
                s.get("pmtu_outstanding_outputs").unwrap_or("?"),
                s.counter("pmtu_local_failures", "deferred")
            ));
        }
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "cycle {}: no native confirmation: {} trace {:?} wire {}",
            tag,
            s.summary(),
            series,
            histogram(&pair.relay.log())
        );
        thread::sleep(Duration::from_millis(50));
    }
    let took = start.elapsed();
    let data = pair.a_sends(400, false);
    let until = Instant::now() + Duration::from_secs(5);
    while pair.b_got(&data) == 0 && Instant::now() < until {
        pair.drain();
        thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(pair.b_got(&first), 1, "cycle {}: the first packet", tag);
    assert_eq!(
        pair.b_got(&data),
        1,
        "cycle {}: data after confirmation",
        tag
    );
    took
}

/// Native-clock fixture coverage, in every Device build: one real process
/// clock for WireGuard and PMTU; after one warm-up cycle (process-wide
/// lazily created state), four create/use/close cycles of a Device pair
/// (shared and connected sockets alternating) that each negotiate E and
/// deliver data, then a controlled early-error path that unwinds out of a
/// half-used pair -- all in this one living process. After every cycle and
/// after the unwind, every descriptor kind (sockets, epoll, timerfd,
/// eventfd, signalfd, pipes, the rest) and the thread count are back to the
/// post-warm-up baseline: zero growth, no per-Device allowance.
///
/// The scenario runs in a child process only so other tests of the binary
/// cannot open or close descriptors while it counts; the child is never
/// restarted between the measured cycles, so its exit releases nothing that
/// is measured.
///
/// Native builds only: with `mock-instant`, `ProcessPmtu::new` reads the
/// same frozen per-thread mock time as WireGuard, so no PMTU timer would
/// fire in the Device workers. The matrix runs it from a binary built
/// without that feature.
#[test]
#[cfg(not(feature = "mock-instant"))]
fn task6_native_fixture_lifecycle() {
    isolated(
        module_path!(),
        "task6_native_fixture_lifecycle",
        Duration::from_secs(600),
        || {
            let process = Arc::new(ProcessPmtu::new());
            native_cycle(&process, 0);
            let base = resources();
            let mut took = Vec::new();
            let mut cycles = Vec::new();
            for tag in 1..=4u16 {
                took.push(native_cycle(&process, tag).as_millis());
                cycles.push(growth(&base, &settled_resources(&base)));
            }
            // A fixture error after the pair is built and used: the unwind
            // releases everything a normal close does. The shared process
            // is only read afterwards.
            let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let mut pair = Pair::on_process(
                    Arc::clone(&process),
                    false,
                    false,
                    Side::policy("endpoint_preferred").activated(),
                    Side::policy("endpoint_preferred"),
                    "",
                );
                pair.a_sends(SMALL_INNER, false);
                panic!("a deliberate fixture error");
            }));
            assert!(unwound.is_err());
            let after = settled_resources(&base);
            let unwind = growth(&base, &after);
            let event_queue = ["[eventpoll]", "[timerfd]", "[eventfd]", "[signalfd]"];
            let sum = |g: &std::collections::BTreeMap<String, i64>, keys: &[&str]| -> i64 {
                g.iter()
                    .filter(|(k, _)| keys.contains(&k.as_str()))
                    .map(|(_, v)| *v)
                    .sum()
            };
            let total = |g: &std::collections::BTreeMap<String, i64>| -> i64 {
                g.values().map(|v| v.abs()).sum()
            };
            let cycle_growth: i64 = cycles.iter().map(total).sum();
            observe(
                "T6-18",
                "native-fixture-lifecycle",
                &[
                    ("method", "in_process_native_clock".to_owned()),
                    ("cycles", "4".to_owned()),
                    ("confirm_ms", format!("{:?}", took)),
                    ("baseline", format!("{:?}", base)),
                    ("after_unwind", format!("{:?}", after)),
                    ("cycle_growth_by_kind", format!("{:?}", cycles)),
                    ("unwind_growth_by_kind", format!("{:?}", unwind)),
                    ("cycle_growth", cycle_growth.to_string()),
                    (
                        "event_queue_fd_growth",
                        sum(&unwind, &event_queue).to_string(),
                    ),
                    ("socket_growth", sum(&unwind, &["socket"]).to_string()),
                    ("thread_growth", sum(&unwind, &["threads"]).to_string()),
                    (
                        "other_fd_growth",
                        (total(&unwind)
                            - sum(&unwind, &event_queue).abs()
                            - sum(&unwind, &["socket"]).abs()
                            - sum(&unwind, &["threads"]).abs())
                        .to_string(),
                    ),
                    ("early_error_released", unwind.is_empty().to_string()),
                ],
            );
            for (n, g) in cycles.iter().enumerate() {
                assert!(
                    g.is_empty(),
                    "cycle {}: growth after warm-up {:?}",
                    n + 1,
                    g
                );
            }
            assert!(unwind.is_empty(), "the unwind left {:?}", unwind);
        },
    );
}

/// The fixture's write upgrade with the Device's workers already blocked
/// in their event loops, holding the read lock: it completes (an upgrade
/// that does not ask the workers to yield hangs here; in c99f774's fixture
/// that was a rare, load-dependent hang of whichever scenario lost the
/// race). Each round waits until both workers have had time to enter their
/// loops, then upgrades under a 20 s watchdog.
#[test]
fn task6_native_fixture_upgrade_with_running_workers() {
    isolated(
        module_path!(),
        "task6_native_fixture_upgrade_with_running_workers",
        Duration::from_secs(20),
        || {
            for _ in 0..5 {
                let (device_end, _tun) = UnixDatagram::pair().unwrap();
                let (uapi_end, _uapi) = UnixStream::pair().unwrap();
                let mut handle = DeviceHandle::new(
                    &device_end.into_raw_fd().to_string(),
                    DeviceConfig {
                        n_threads: 2,
                        use_connected_socket: false,
                        use_multi_queue: false,
                        uapi_fd: uapi_end.into_raw_fd(),
                        ..Default::default()
                    },
                )
                .unwrap();
                thread::sleep(Duration::from_millis(200));
                install_process(&handle, &Arc::new(ProcessPmtu::with_manual_clock(1)));
                handle.device.read().trigger_exit();
                handle.wait();
            }
        },
    );
}

/// The isolation itself: a scenario whose body panics fails its test, and
/// one that exceeds its watchdog is killed and fails with its thread
/// states recorded (here a body that sleeps past a one-second limit).
#[test]
fn task6_native_isolation_watchdog() {
    let failed = std::panic::catch_unwind(|| {
        isolated(
            module_path!(),
            "task6_native_isolation_watchdog",
            Duration::from_secs(1),
            || {
                if std::env::var("T6_WATCHDOG_CASE").ok().as_deref() == Some("panic") {
                    panic!("a deliberate scenario failure");
                }
                thread::sleep(Duration::from_secs(30));
            },
        )
    });
    if std::env::var("T6_CHILD").is_ok() {
        return;
    }
    let message = failed
        .expect_err("a sleeping child must time out")
        .downcast::<String>()
        .map(|m| *m)
        .unwrap_or_default();
    assert!(message.contains("did not finish"), "{}", message);
    assert!(
        message.contains("== "),
        "thread states recorded: {}",
        message
    );
}

/// T6-F1 through two Devices: an application that writes, accepted, only
/// every 20 s or 25 s -- under the 30 s idle threshold, slower than T --
/// still completes the search after the readiness handoff. There is no
/// upward probe during the handoff, the handoff expiry keeps the base
/// evidence, and the next probe above base follows it. Without any write
/// after an explicit activation, the handoff expiry recovers and nothing is
/// probed above base.
#[cfg(feature = "mock-instant")]
fn task6_sparse_accepted_writes_body() {
    let ceiling = 1392;
    for cadence in [20_000u64, 25_000] {
        let cell = format!("cadence-{}s", cadence / 1000);
        let mut pair = Pair::new(
            false,
            false,
            Side::policy("endpoint_preferred").activated(),
            Side::policy("endpoint_preferred"),
        );
        pair.relay.set_max(Dir::AtoB, ceiling);
        pair.relay.set_max(Dir::BtoA, ceiling);
        let t0 = pair.now();
        pair.a_sends(SMALL_INNER, false);
        pair.traffic = Some(cadence);
        pair.last_traffic = t0;
        let mut handoff_end = None;
        let mut base_at = None;
        let done = pair
            .run_until(40 * 60_000, 250, |p, s| {
                if base_at.is_none() && s.u("pmtu_confirmed_u") == Some(1200) {
                    base_at = Some(p.now() - t0);
                }
                if handoff_end.is_none()
                    && base_at.is_some()
                    && s.is("pmtu_readiness_deadline_in_ms", "none")
                {
                    handoff_end = Some(p.now() - t0);
                }
                s.state() == "complete"
            })
            .unwrap_or_else(|| panic!("{}: no completion: {}", cell, pair.a_status().summary()));
        let confirmed = done.u("pmtu_confirmed_u").unwrap() as usize;
        assert!(ceiling - confirmed <= 7, "{}: {}", cell, done.summary());
        let log = pair.relay.log();
        let base_at = base_at.expect("base confirmation");
        let handoff_end = handoff_end.expect("handoff expiry");
        let first_up = log
            .iter()
            .find(|r| r.dir == Dir::AtoB && r.len > 1200 && r.len != SMALL_U)
            .map(|r| r.at - t0)
            .expect("an upward probe");
        assert!(
            first_up >= handoff_end.saturating_sub(TICK_MS),
            "{}: upward work during the handoff",
            cell
        );
        let bases = log
            .iter()
            .filter(|r| r.dir == Dir::AtoB && r.len == 1200)
            .count();
        let writes = pair.sent_by_a.len();
        observe(
            "T6-06",
            &format!("sparse-writes-{}", cell),
            &[
                ("method", "in_process".to_owned()),
                ("write_interval_ms", cadence.to_string()),
                ("base_confirmed_ms", base_at.to_string()),
                ("handoff_cleared_ms", handoff_end.to_string()),
                ("first_upward_probe_ms", first_up.to_string()),
                ("completed_ms", (pair.now() - t0).to_string()),
                ("confirmed_u", confirmed.to_string()),
                ("ceiling_u", ceiling.to_string()),
                ("base_probes", bases.to_string()),
                ("accepted_writes", writes.to_string()),
            ],
        );
    }
    // No write after an explicit activation: the handoff ends in recovery.
    let mut pair = Pair::new(
        false,
        false,
        Side::policy("endpoint_preferred").activated(),
        Side::policy("endpoint_preferred"),
    );
    pair.relay.set_max(Dir::AtoB, ceiling);
    pair.relay.set_max(Dir::BtoA, ceiling);
    let t0 = pair.now();
    pair.run_until(60_000, 250, |_, s| s.u("pmtu_confirmed_u") == Some(1200))
        .expect("base confirmation");
    let lapsed = pair
        .run_until(30_000, 250, |_, s| {
            s.is("pmtu_reason", "readiness_handoff_expired")
        })
        .expect("the handoff lapses");
    assert!(
        lapsed.is("pmtu_confirmed_u", "none"),
        "{}",
        lapsed.summary()
    );
    pair.run_until(5 * 60_000, 250, |_, _| false);
    let up = pair
        .relay
        .log()
        .iter()
        .filter(|r| r.dir == Dir::AtoB && r.len > 1200)
        .count();
    assert_eq!(up, 0, "no upward probe without accepted activity");
    observe(
        "T6-06",
        "sparse-writes-none",
        &[
            ("method", "in_process".to_owned()),
            (
                "reason_after_handoff",
                "readiness_handoff_expired".to_owned(),
            ),
            ("confirmed_after_handoff", "none".to_owned()),
            ("upward_probes", up.to_string()),
            ("horizon_ms", (pair.now() - t0).to_string()),
        ],
    );
}

#[test]
#[cfg(feature = "mock-instant")]
fn task6_sparse_accepted_writes() {
    isolated(
        module_path!(),
        "task6_sparse_accepted_writes",
        SCENARIO_LIMIT,
        task6_sparse_accepted_writes_body,
    );
}

// ---------------------------------------------------------------- stage 7.L

/// T7.L blocked ICMP, no responder: two whole Devices on connected sockets,
/// A opted in to OS hints over UAPI before any socket exists, the relay a
/// silent black hole above the ceiling (no ICMP, nothing answers). No
/// report can arrive: E alone decides, so the result equals the hints-off
/// run -- the same confirmed size within the ceiling, nothing above it
/// confirmed (unknown delivery stays unknown) -- and the status shows the
/// option live on the connected socket, no observation and zero hint
/// accounting. The UAPI key takes only `on` and `off`.
#[cfg(feature = "mock-instant")]
fn task7_l_blocked_icmp_no_responder_unknown_delivery_body() {
    let ceiling = ceiling_u(false, 1328);
    let mut confirmed = Vec::new();
    for hints in [true, false] {
        let a = Side::policy("endpoint_preferred").activated();
        let a = if hints { a.with("pmtu_os_hints=on") } else { a };
        let mut pair = Pair::new(false, true, a, Side::policy("endpoint_preferred"));
        pair.relay.set_max(Dir::AtoB, ceiling);
        pair.relay.set_max(Dir::BtoA, ceiling);
        pair.a_sends(SMALL_INNER, false);
        let found = search(&mut pair, 40 * 60_000);
        let s = &found.status;
        let c = s.u("pmtu_confirmed_u").expect("a confirmed U") as usize;
        assert!(
            c <= ceiling && ceiling - c <= 7,
            "hints={} {}",
            hints,
            s.summary()
        );
        assert!(
            s.u("pmtu_operational_u").expect("an operational U") as usize <= ceiling,
            "hints={}",
            hints
        );
        pair.oversize_drops_are_probes(Dir::AtoB, 3);
        assert!(
            s.is("pmtu_os_hints", if hints { "on" } else { "off" }),
            "hints={} {}",
            hints,
            s.summary()
        );
        assert!(s.is("pmtu_os_hint_u", "none"), "{}", s.summary());
        assert!(s.is("pmtu_search_bound_u", "none"), "{}", s.summary());
        assert_eq!(
            s.get("pmtu_hints"),
            Some(
                "applied:0,ignored:0,short:0,insufficient:0,ambiguous:0,below_min:0,contradicted:0"
            ),
            "hints={} {}",
            hints,
            s.summary()
        );
        for name in ["drained", "malformed", "entry_faults", "preempted_sends"] {
            assert_eq!(
                s.counter("pmtu_hint_device", name),
                0,
                "{} {}",
                name,
                s.summary()
            );
        }
        if hints {
            let peer = encode(pair.b.public.as_bytes());
            let bad = format!("public_key={}\npmtu_os_hints=maybe", peer);
            assert_ne!(pair.a.set(&bad), UAPI_OK, "only on/off");
            let off = format!("public_key={}\npmtu_os_hints=off", peer);
            assert_eq!(pair.a.set(&off), UAPI_OK);
            assert!(pair.a_status().is("pmtu_os_hints", "off"));
        }
        confirmed.push(c);
        observe(
            "T7-L",
            if hints {
                "blocked-icmp-hints-on"
            } else {
                "blocked-icmp-hints-off"
            },
            &[
                ("ceiling_u", ceiling.to_string()),
                ("confirmed_u", c.to_string()),
                (
                    "os_hints",
                    s.get("pmtu_os_hints").unwrap_or("absent").to_owned(),
                ),
            ],
        );
    }
    assert_eq!(
        confirmed[0], confirmed[1],
        "hints change nothing without reports"
    );
}

#[test]
#[cfg(feature = "mock-instant")]
fn task7_l_blocked_icmp_no_responder_unknown_delivery() {
    isolated(
        module_path!(),
        "task7_l_blocked_icmp_no_responder_unknown_delivery",
        SCENARIO_LIMIT,
        task7_l_blocked_icmp_no_responder_unknown_delivery_body,
    );
}

// ---------------------------------------------------------------- stage 7.I

/// Stage 7.I through the production UAPI: `pmtu_secondary*` keys validated
/// under every policy, stored inert while disabled, refused under required;
/// from stage 7.R the responder's keys too; and the Device's wire order (E
/// first).
mod task7_i_uapi {
    use super::*;

    const EINVAL: &str = "errno=22\n\n";

    fn dev() -> (Arc<ProcessPmtu>, Dev) {
        let process = Arc::new(ProcessPmtu::new());
        let d = Dev::new(false, &process);
        install_tun(&d, IP_A, IP6_A);
        (process, d)
    }

    fn key() -> PublicKey {
        PublicKey::from(&StaticSecret::random_from_rng(OsRng))
    }

    fn section(peer: &PublicKey, extra: &str) -> String {
        format!(
            "public_key={}\nallowed_ip=10.96.0.0/24\nallowed_ip={}/128\n{}",
            encode(peer.as_bytes()),
            IP6_B,
            extra
        )
    }

    fn has_peer(d: &mut Dev, peer: &PublicKey) -> bool {
        d.get()
            .lines()
            .any(|l| l == format!("public_key={}", encode(peer.as_bytes())))
    }

    #[test]
    fn uapi_echo_disabled_inert_validated() {
        isolated(
            module_path!(),
            "uapi_echo_disabled_inert_validated",
            SCENARIO_LIMIT,
            || {
                let (_p, mut d) = dev();
                // Every invalid target class fails the section under disabled
                // too, with nothing applied (D-SEL3).
                for target in [
                    "0.0.0.0",
                    "127.0.0.1",
                    "224.0.0.1",
                    "255.255.255.255",
                    "240.0.0.1",
                    "169.254.1.1",
                    "10.96.0.255",
                    "10.96.0.1",
                    "10.200.0.1",
                    "::",
                    "::1",
                    "ff02::1",
                    "fe80::1",
                    "::ffff:10.96.0.2",
                    "fd96::1",
                    "not-an-address",
                ] {
                    let peer = key();
                    let s = section(
                        &peer,
                        &format!(
                            "pmtu_policy=disabled\npmtu_secondary=echo\npmtu_secondary_target={}",
                            target
                        ),
                    );
                    assert_eq!(d.set(&s), EINVAL, "{}", target);
                    assert!(!has_peer(&mut d, &peer), "{}: nothing applied", target);
                }
                for extra in [
                "pmtu_policy=disabled\npmtu_secondary=echo",
                "pmtu_policy=disabled\npmtu_secondary=none\npmtu_secondary_target=10.96.0.2",
                "pmtu_policy=disabled\npmtu_secondary_scope=tunnel_host",
                "pmtu_policy=disabled\npmtu_secondary=echo\npmtu_secondary_target=10.96.0.2\npmtu_secondary_scope=nearby",
            ] {
                let peer = key();
                assert_eq!(d.set(&section(&peer, extra)), EINVAL, "{}", extra);
            }
                // Valid: stored inert -- no owner, no socket, no request.
                let peer = key();
                let s = section(
                    &peer,
                    "pmtu_policy=disabled\npmtu_secondary=echo\npmtu_secondary_target=10.96.0.2",
                );
                assert_eq!(d.set(&s), UAPI_OK);
                let st = d.status(&peer);
                assert_eq!(st.get("pmtu_secondary"), Some("echo"));
                assert_eq!(st.get("pmtu_secondary_target"), Some("10.96.0.2"));
                assert_eq!(st.get("pmtu_secondary_scope"), Some("beyond_peer"));
                assert_eq!(st.get("pmtu_secondary_state"), Some("inert"));
                assert_eq!(st.get("pmtu_policy"), None, "no owner");
                let dv = d.handle.device.read();
                assert!(!dv.pmtu.has_sockets());
                assert!(dv.pmtu.owners.is_empty());
                drop(dv);
                // Removing it clears the stored settings.
                let s = section(&peer, "pmtu_secondary=none");
                assert_eq!(d.set(&s), UAPI_OK);
                assert_eq!(d.status(&peer).get("pmtu_secondary"), None);
            },
        );
    }

    #[test]
    fn uapi_echo_required_refused() {
        isolated(
            module_path!(),
            "uapi_echo_required_refused",
            SCENARIO_LIMIT,
            || {
                let (_p, mut d) = dev();
                let peer = key();
                let echo = "pmtu_secondary=echo\npmtu_secondary_target=10.96.0.2";
                let s = section(&peer, &format!("pmtu_policy=endpoint_required\n{}", echo));
                assert_eq!(d.set(&s), EINVAL);
                assert!(!has_peer(&mut d, &peer));
                // An existing required owner: adding the echo is refused too.
                assert_eq!(
                    d.set(&section(&peer, "pmtu_policy=endpoint_required")),
                    UAPI_OK
                );
                let before = d.status(&peer);
                assert_eq!(d.set(&section(&peer, echo)), EINVAL);
                let after = d.status(&peer);
                assert_eq!(after.get("pmtu_secondary"), Some("none"));
                assert_eq!(before.get("pmtu_policy"), after.get("pmtu_policy"));
            },
        );
    }

    #[test]
    fn uapi_required_with_existing_secondary_refused() {
        isolated(
            module_path!(),
            "uapi_required_with_existing_secondary_refused",
            SCENARIO_LIMIT,
            || {
                let (_p, mut d) = dev();
                let peer = key();
                let s = section(
                &peer,
                "pmtu_policy=endpoint_preferred\npmtu_secondary=echo\npmtu_secondary_target=10.96.0.2",
            );
                assert_eq!(d.set(&s), UAPI_OK);
                assert_eq!(d.status(&peer).get("pmtu_secondary"), Some("echo"));
                // Leaving the echo configured under required fails the section.
                assert_eq!(
                    d.set(&section(&peer, "pmtu_policy=endpoint_required")),
                    EINVAL
                );
                let st = d.status(&peer);
                assert_eq!(st.get("pmtu_policy"), Some("endpoint_preferred"));
                assert_eq!(st.get("pmtu_secondary"), Some("echo"));
                // Removing it in the same section is accepted.
                let s = section(&peer, "pmtu_policy=endpoint_required\npmtu_secondary=none");
                assert_eq!(d.set(&s), UAPI_OK);
                let st = d.status(&peer);
                assert_eq!(st.get("pmtu_policy"), Some("endpoint_required"));
                assert_eq!(st.get("pmtu_secondary"), Some("none"));
            },
        );
    }

    /// A disposable test secret, as hex.
    const SECRET: &str = "2122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40";
    const SECRET2: &str = "4142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f60";
    const RESPONDER: &str = "pmtu_secondary=responder\npmtu_secondary_target=10.96.0.2\n\
                             pmtu_secondary_port=4797\npmtu_secondary_key_id=7";

    fn responder() -> String {
        format!("{}\npmtu_secondary_secret={}", RESPONDER, SECRET)
    }

    /// The configured secret is in no line `get=1` prints, for any peer.
    fn no_secret(d: &mut Dev) {
        let text = d.get().to_lowercase();
        assert!(!text.contains("pmtu_secondary_secret"));
        assert!(!text.contains(&SECRET[..16]) && !text.contains(&SECRET2[..16]));
    }

    /// Stage 7.R: a complete responder section is accepted on a preferred
    /// peer and reported without its secret; the default scope is
    /// `beyond_peer`; a credential may rotate alone, a target only with a new
    /// one; unknown names stay refused.
    #[test]
    fn uapi_accepts_responder() {
        isolated(
            module_path!(),
            "uapi_accepts_responder",
            SCENARIO_LIMIT,
            || {
                let (_p, mut d) = dev();
                let peer = key();
                let s = section(
                    &peer,
                    &format!("pmtu_policy=endpoint_preferred\n{}", responder()),
                );
                assert_eq!(d.set(&s), UAPI_OK);
                let shown = |d: &mut Dev| {
                    let st = d.status(&peer);
                    [
                        "pmtu_secondary",
                        "pmtu_secondary_target",
                        "pmtu_secondary_port",
                        "pmtu_secondary_key_id",
                        "pmtu_secondary_scope",
                    ]
                    .iter()
                    .map(|k| st.get(k).unwrap_or("-").to_string())
                    .collect::<Vec<_>>()
                    .join(" ")
                };
                assert_eq!(shown(&mut d), "responder 10.96.0.2 4797 7 beyond_peer");
                no_secret(&mut d);
                // The scope is an assertion of the operator's, on its own.
                let s = section(&peer, "pmtu_secondary_scope=tunnel_host");
                assert_eq!(d.set(&s), UAPI_OK);
                assert_eq!(shown(&mut d), "responder 10.96.0.2 4797 7 tunnel_host");
                // Refused, one by one, with nothing applied.
                for extra in [
                    "pmtu_secondary_target=10.96.0.3".to_string(),
                    "pmtu_secondary_port=4798".to_string(),
                    "pmtu_secondary_key_id=8".to_string(),
                    format!("pmtu_secondary_secret={}", SECRET2),
                    format!(
                        "pmtu_secondary_target=10.96.0.3\npmtu_secondary_key_id=7\n\
                         pmtu_secondary_secret={}",
                        SECRET
                    ),
                    "pmtu_secondary=echo\npmtu_secondary_key_id=7".to_string(),
                    "pmtu_secondary=echo".to_string(),
                    "pmtu_secondary=none\npmtu_secondary_port=4797".to_string(),
                    "pmtu_secondary=r".to_string(),
                    "pmtu_responder=on".to_string(),
                    "pmtu_secondary_credential=1".to_string(),
                ] {
                    assert_eq!(d.set(&section(&peer, &extra)), EINVAL, "{}", extra);
                    assert_eq!(shown(&mut d), "responder 10.96.0.2 4797 7 tunnel_host");
                }
                // Rotation, then a move with its own credential.
                let s = section(
                    &peer,
                    &format!("pmtu_secondary_key_id=8\npmtu_secondary_secret={}", SECRET2),
                );
                assert_eq!(d.set(&s), UAPI_OK);
                assert_eq!(shown(&mut d), "responder 10.96.0.2 4797 8 tunnel_host");
                let s = section(
                    &peer,
                    &format!(
                        "pmtu_secondary_target=10.96.0.3\npmtu_secondary_port=5000\n\
                         pmtu_secondary_key_id=9\npmtu_secondary_secret={}",
                        SECRET
                    ),
                );
                assert_eq!(d.set(&s), UAPI_OK);
                assert_eq!(shown(&mut d), "responder 10.96.0.3 5000 9 tunnel_host");
                no_secret(&mut d);
                // Removed: no trace of it.
                assert_eq!(d.set(&section(&peer, "pmtu_secondary=none")), UAPI_OK);
                assert_eq!(shown(&mut d), "none - - - -");
            },
        );
    }

    /// Every invalid responder fails its section under disabled as under
    /// preferred, with nothing applied; a valid one of a disabled peer is
    /// stored inert, without an owner or a socket, and never shows its
    /// secret.
    #[test]
    fn uapi_responder_disabled_inert_validated() {
        isolated(
            module_path!(),
            "uapi_responder_disabled_inert_validated",
            SCENARIO_LIMIT,
            || {
                let (_p, mut d) = dev();
                let with = |target: &str, port: &str, id: &str, secret: &str| {
                    let mut s = "pmtu_secondary=responder".to_string();
                    for (k, v) in [
                        ("target", target),
                        ("port", port),
                        ("key_id", id),
                        ("secret", secret),
                    ] {
                        if v != "-" {
                            s += &format!("\npmtu_secondary_{}={}", k, v);
                        }
                    }
                    s
                };
                let ok = "10.96.0.2";
                let zero = "0".repeat(64);
                let long = format!("{}00", SECRET);
                let not_hex = format!("{}g", &SECRET[..63]);
                let mut bad = vec![
                    with("-", "4797", "7", SECRET),
                    with(ok, "-", "7", SECRET),
                    with(ok, "4797", "-", SECRET),
                    with(ok, "4797", "7", "-"),
                    with(ok, "0", "7", SECRET),
                    with(ok, "65536", "7", SECRET),
                    with(ok, "4797", "0", SECRET),
                    with(ok, "4797", "4294967296", SECRET),
                    with(ok, "4797", "7", &zero),
                    with(ok, "4797", "7", &long),
                    with(ok, "4797", "7", &SECRET[..62]),
                    with(ok, "4797", "7", &not_hex),
                    "pmtu_secondary_port=4797".to_string(),
                    "pmtu_secondary_key_id=7".to_string(),
                    format!("pmtu_secondary_secret={}", SECRET),
                    format!("pmtu_secondary_key_id=7\npmtu_secondary_secret={}", SECRET),
                ];
                // The echo's target classes, and every IPv6 target: tier R
                // has no inner IPv6 runtime.
                for target in [
                    "0.0.0.0",
                    "127.0.0.1",
                    "224.0.0.1",
                    "255.255.255.255",
                    "240.0.0.1",
                    "169.254.1.1",
                    "10.96.0.255",
                    "10.96.0.1",
                    "10.200.0.1",
                    "::1",
                    &IP6_B.to_string(),
                    "::ffff:10.96.0.2",
                    "10.96.0.2:4797",
                    "not-an-address",
                ] {
                    bad.push(with(target, "4797", "7", SECRET));
                }
                for policy in ["disabled", "endpoint_preferred"] {
                    for (i, extra) in bad.iter().enumerate() {
                        let peer = key();
                        let s = section(&peer, &format!("pmtu_policy={}\n{}", policy, extra));
                        assert_eq!(d.set(&s), EINVAL, "{} {}", policy, i);
                        assert!(!has_peer(&mut d, &peer), "{} {}", policy, i);
                        assert!(d.handle.device.read().pmtu.owners.is_empty());
                    }
                }
                let peer = key();
                let s = section(&peer, &format!("pmtu_policy=disabled\n{}", responder()));
                assert_eq!(d.set(&s), UAPI_OK);
                let st = d.status(&peer);
                assert_eq!(st.get("pmtu_secondary"), Some("responder"));
                assert_eq!(st.get("pmtu_secondary_target"), Some(ok));
                assert_eq!(st.get("pmtu_secondary_port"), Some("4797"));
                assert_eq!(st.get("pmtu_secondary_key_id"), Some("7"));
                assert_eq!(st.get("pmtu_secondary_scope"), Some("beyond_peer"));
                assert_eq!(st.get("pmtu_secondary_state"), Some("inert"));
                assert_eq!(st.get("pmtu_policy"), None, "no owner");
                no_secret(&mut d);
                {
                    let dv = d.handle.device.read();
                    assert!(!dv.pmtu.has_sockets());
                    assert!(dv.pmtu.owners.is_empty());
                }
                // The inert one keeps the rules of a live one.
                let s = section(&peer, "pmtu_secondary_target=10.96.0.3");
                assert_eq!(d.set(&s), EINVAL);
                assert_eq!(d.status(&peer).get("pmtu_secondary_target"), Some(ok));
                assert_eq!(d.set(&section(&peer, "pmtu_secondary=none")), UAPI_OK);
                assert_eq!(d.status(&peer).get("pmtu_secondary"), None);
            },
        );
    }

    #[test]
    fn uapi_responder_required_refused() {
        isolated(
            module_path!(),
            "uapi_responder_required_refused",
            SCENARIO_LIMIT,
            || {
                let (_p, mut d) = dev();
                let peer = key();
                let required = "pmtu_policy=endpoint_required";
                let s = section(&peer, &format!("{}\n{}", required, responder()));
                assert_eq!(d.set(&s), EINVAL);
                assert!(!has_peer(&mut d, &peer));
                assert_eq!(d.set(&section(&peer, required)), UAPI_OK);
                assert_eq!(d.set(&section(&peer, &responder())), EINVAL);
                assert_eq!(d.status(&peer).get("pmtu_secondary"), Some("none"));
                // Preferred with it, then required while it is configured, and
                // required with its removal in the same section.
                let s = section(
                    &peer,
                    &format!("pmtu_policy=endpoint_preferred\n{}", responder()),
                );
                assert_eq!(d.set(&s), UAPI_OK);
                assert_eq!(d.set(&section(&peer, required)), EINVAL);
                let st = d.status(&peer);
                assert_eq!(st.get("pmtu_policy"), Some("endpoint_preferred"));
                assert_eq!(st.get("pmtu_secondary"), Some("responder"));
                let s = section(&peer, &format!("{}\npmtu_secondary=none", required));
                assert_eq!(d.set(&s), UAPI_OK);
                let st = d.status(&peer);
                assert_eq!(st.get("pmtu_policy"), Some("endpoint_required"));
                assert_eq!(st.get("pmtu_secondary"), Some("none"));
            },
        );
    }

    /// A disabled peer's inert responder, opted in later: E first, then the
    /// readiness and Base that a service behind B's TUN acknowledges.
    #[cfg(feature = "mock-instant")]
    fn uapi_responder_disabled_to_preferred_activates_body() {
        use crate::pmtu::responder::tests::Service;
        let process = Arc::new(ProcessPmtu::with_manual_clock(1));
        let mut a = Side::policy("disabled").with("pmtu_secondary_scope=tunnel_host");
        for line in responder().lines() {
            a = a.with(line);
        }
        let mut pair =
            Pair::on_process_tun(process, false, false, a, Side::policy("legacy"), "", true);
        let peer_b = pair.b.public;
        let st = pair.a.status(&peer_b);
        assert_eq!(st.get("pmtu_secondary_state"), Some("inert"));
        let s = format!(
            "public_key={}\npmtu_policy=endpoint_preferred\npmtu_activate=true",
            encode(peer_b.as_bytes())
        );
        assert_eq!(pair.a.set(&s), UAPI_OK);
        pair.traffic = Some(5_000);
        let start = pair.now();
        pair.last_traffic = start;
        let mut secret = [0u8; 32];
        secret.iter_mut().zip(0x21u8..).for_each(|(b, v)| *b = v);
        let service = Service::new(7, &secret);
        let mut seen = 0;
        let mut requests: Vec<(u64, usize)> = Vec::new();
        let s = pair
            .run_until(400_000, 250, |p, s| {
                p.drain();
                let new: Vec<Vec<u8>> = p.b_inbox[seen..].to_vec();
                seen = p.b_inbox.len();
                for q in new {
                    if q.len() < 172 || q[9] != 17 || q[28..36] != *b"BTPMTUR1" {
                        continue;
                    }
                    requests.push((p.now(), q.len()));
                    p.b.tun_send(&service.reply(&q).expect("accepted"));
                }
                s.is("pmtu_tier", "r") && s.u("pmtu_confirmed_u").is_some()
            })
            .expect("a tier-R confirmation");
        assert_eq!(s.get("pmtu_scope"), Some("responder_tunnel_host"));
        assert!(s.u("pmtu_confirmed_u").unwrap() >= 1200, "{}", s.summary());
        assert_eq!((requests[0].1, requests[1].1), (176, 1168));
        let caps: Vec<u64> = pair
            .relay
            .log()
            .iter()
            .filter(|r| r.dir == Dir::AtoB && r.len == CAP_REQ_U)
            .map(|r| r.at)
            .collect();
        assert!(
            caps.len() >= 3 && requests[0].0 >= caps[2] + T_MS,
            "E first"
        );
    }

    #[test]
    #[cfg(feature = "mock-instant")]
    fn uapi_responder_disabled_to_preferred_activates() {
        isolated(
            module_path!(),
            "uapi_responder_disabled_to_preferred_activates",
            SCENARIO_LIMIT,
            uapi_responder_disabled_to_preferred_activates_body,
        );
    }

    /// A section that moves the target's prefix away from the peer stops the
    /// echo (`target_not_routed`) at once.
    #[test]
    fn uapi_echo_allowed_ips_drift_stops() {
        isolated(
            module_path!(),
            "uapi_echo_allowed_ips_drift_stops",
            SCENARIO_LIMIT,
            || {
                let (_p, mut d) = dev();
                let peer = key();
                // A qualified path (an endpoint on the qualified shared socket),
                // so no transport policy outcome takes precedence.
                let s = section(
                    &peer,
                    "endpoint=127.0.0.1:9\npmtu_policy=endpoint_preferred\npmtu_secondary=echo\n\
                 pmtu_secondary_target=10.96.0.2",
                );
                assert_eq!(d.set(&s), UAPI_OK);
                assert_eq!(
                    d.status(&peer).get("pmtu_secondary_state"),
                    Some("configured")
                );
                // Another peer takes a more specific prefix covering the target.
                let other = key();
                let s = format!(
                    "public_key={}\nallowed_ip=10.96.0.2/32",
                    encode(other.as_bytes())
                );
                assert_eq!(d.set(&s), UAPI_OK);
                let st = d.status(&peer);
                assert_eq!(st.get("pmtu_secondary_state"), Some("stopped"));
                assert_eq!(st.get("pmtu_secondary_stop"), Some("target_not_routed"));
                // The reason line follows the status precedence: a policy outcome
                // of the owner's current path (here no qualified pin yet:
                // `transport_not_qualified`) wins over the update's reason
                // (section 9.4b, bookkeeping item 7); the qualified-path form is
                // `device::pmtu_tests::echo_device::secondary_rx9_unowned_dropped`.
                assert!(matches!(
                    st.get("pmtu_reason"),
                    Some("target_not_routed") | Some("transport_not_qualified")
                ));
                // Naming it again while unrouted is refused; routed again, it
                // restarts.
                let s = section(&peer, "pmtu_secondary=echo");
                assert_eq!(d.set(&s), EINVAL);
                let s = format!(
                    "public_key={}\nreplace_allowed_ips=true\nallowed_ip=10.97.0.0/24",
                    encode(other.as_bytes())
                );
                assert_eq!(d.set(&s), UAPI_OK);
                let s = section(&peer, "pmtu_secondary=echo");
                assert_eq!(d.set(&s), UAPI_OK);
                assert_eq!(
                    d.status(&peer).get("pmtu_secondary_state"),
                    Some("configured")
                );
            },
        );
    }

    /// A disabled peer's inert echo is activated by a later
    /// `pmtu_policy=endpoint_preferred` through the ordinary opt-in: a fresh
    /// owner, E first -- CAP_REQs on the wire before any echo request.
    #[cfg(feature = "mock-instant")]
    fn uapi_disabled_to_preferred_activates_body() {
        let process = Arc::new(ProcessPmtu::with_manual_clock(1));
        let a = Side::policy("disabled")
            .with("pmtu_secondary=echo")
            .with(&format!("pmtu_secondary_target={}", IP_B));
        let mut pair =
            Pair::on_process_tun(process, false, false, a, Side::policy("legacy"), "", true);
        let peer_b = pair.b.public;
        let st = pair.a.status(&peer_b);
        assert_eq!(st.get("pmtu_secondary_state"), Some("inert"));
        assert!(!pair.a.handle.device.read().pmtu.has_sockets());
        let s = format!(
            "public_key={}\npmtu_policy=endpoint_preferred\npmtu_activate=true",
            encode(peer_b.as_bytes())
        );
        assert_eq!(pair.a.set(&s), UAPI_OK);
        assert_eq!(pair.a.status(&peer_b).get("pmtu_secondary"), Some("echo"));
        pair.traffic = Some(5_000);
        let start = pair.now();
        pair.last_traffic = start;
        let mut readiness_at = None;
        pair.run_until(300_000, 250, |p, _| {
            if readiness_at.is_none()
                && p.b_inbox
                    .iter()
                    .any(|q| q.len() == 64 && q[9] == 1 && q[20] == 8)
            {
                readiness_at = Some(p.now());
            }
            readiness_at.is_some()
        })
        .expect("an echo readiness request after E");
        let caps: Vec<u64> = pair
            .relay
            .log()
            .iter()
            .filter(|r| r.dir == Dir::AtoB && r.len == CAP_REQ_U)
            .map(|r| r.at)
            .collect();
        assert!(caps.len() >= 3, "{:?}", caps);
        assert!(
            readiness_at.unwrap() >= caps[2] + T_MS,
            "E first: {:?}",
            caps
        );
    }

    #[test]
    #[cfg(feature = "mock-instant")]
    fn uapi_disabled_to_preferred_activates() {
        isolated(
            module_path!(),
            "uapi_disabled_to_preferred_activates",
            SCENARIO_LIMIT,
            uapi_disabled_to_preferred_activates_body,
        );
    }

    // ------------------------- a stopped secondary on a running owner

    /// The two kinds of secondary a section can name again, by its keys.
    fn kinds() -> [(&'static str, String); 2] {
        [
            (
                "echo",
                "pmtu_secondary=echo\npmtu_secondary_target=10.96.0.2".to_owned(),
            ),
            ("responder", responder()),
        ]
    }

    /// Stop the configured secondary of `peer`, whose owner goes on, and end
    /// the cause again: another peer takes the target's prefix and gives it
    /// up, or the Device's framing outgrows the secondary's readiness and
    /// shrinks back. Neither end restarts it.
    fn stop_secondary(d: &mut Dev, peer: &PublicKey, stop: &str) {
        let other = encode(key().as_bytes());
        let steps = match stop {
            "target_not_routed" => [
                format!("public_key={}\nallowed_ip=10.96.0.2/32", other),
                format!("public_key={}\nremove=true", other),
            ],
            _ => ["s4=500".to_owned(), "s4=0".to_owned()],
        };
        for step in &steps {
            assert_eq!(d.set(step), UAPI_OK, "{}", step);
            let st = d.status(peer);
            assert_eq!(st.get("pmtu_secondary_state"), Some("stopped"));
            assert_eq!(st.get("pmtu_secondary_stop"), Some(stop));
            assert_eq!(st.get("pmtu_stopped"), Some("none"));
        }
    }

    /// A peer with `keys`, on a qualified path and a clock that stands still.
    fn stopped_peer(keys: &str, stop: &str) -> (Dev, PublicKey) {
        let process = Arc::new(ProcessPmtu::with_manual_clock(1));
        let mut d = Dev::new(false, &process);
        install_tun(&d, IP_A, IP6_A);
        let peer = key();
        let s = section(
            &peer,
            &format!(
                "endpoint=127.0.0.1:9\npmtu_policy=endpoint_preferred\npmtu_fallback_u=1200\n\
                 pmtu_bootstrap_u=1200\n{}",
                keys
            ),
        );
        assert_eq!(d.set(&s), UAPI_OK);
        stop_secondary(&mut d, &peer, stop);
        (d, peer)
    }

    /// The one owner's controller errors and both generations.
    fn owner_facts(d: &Dev) -> (u64, u64, u64) {
        let dv = d.handle.device.read();
        let peer = dv.pmtu.owners.values().next().unwrap().lock();
        let o = peer.pmtu.as_ref().unwrap();
        let s = o.controller_status();
        (
            o.counters().controller_errors,
            s.secondary_generation,
            s.binding.evidence,
        )
    }

    const STOPS: [&str; 2] = ["target_not_routed", "secondary_unsupported_profile"];

    /// Contract section 9.4a: `endpoint_required` with a secondary that
    /// stays configured is EINVAL also while it is stopped. Nothing of the
    /// section is applied: `get=1` prints the same text before and after.
    #[test]
    fn uapi_stopped_secondary_required_refused() {
        isolated(
            module_path!(),
            "uapi_stopped_secondary_required_refused",
            SCENARIO_LIMIT,
            || {
                for (name, keys) in kinds() {
                    for stop in STOPS {
                        let (mut d, peer) = stopped_peer(&keys, stop);
                        let required = |more: &str| {
                            format!(
                                "public_key={}\npmtu_policy=endpoint_required{}",
                                encode(peer.as_bytes()),
                                more
                            )
                        };
                        let (before, facts) = (d.get(), owner_facts(&d));
                        for more in [
                            String::new(),
                            "\npmtu_fallback_u=none".to_owned(),
                            format!("\npmtu_secondary={}", name),
                            format!(
                                "\nendpoint=127.0.0.1:10\npersistent_keepalive_interval=25\n\
                                 preshared_key={}\nreplace_allowed_ips=true\n\
                                 allowed_ip=10.96.0.0/16\npmtu_max_outer=1400",
                                "11".repeat(32)
                            ),
                        ] {
                            assert_eq!(d.set(&required(&more)), EINVAL, "{} {}", stop, more);
                            assert_eq!(d.get(), before, "{} {}: not applied", stop, more);
                            assert_eq!(owner_facts(&d), facts);
                        }
                        assert_eq!(d.set(&required("\npmtu_secondary=none")), UAPI_OK);
                        let st = d.status(&peer);
                        assert_eq!(st.get("pmtu_policy"), Some("endpoint_required"));
                        assert_eq!(st.get("pmtu_secondary"), Some("none"));
                        assert_eq!(owner_facts(&d), (0, facts.1 + 1, facts.2 + 1));
                    }
                }
            },
        );
    }

    /// Row SU-E: `pmtu_secondary=none` on a preferred peer whose secondary
    /// has stopped is one committed removal; repeated, it is no change.
    #[test]
    fn uapi_stopped_secondary_removed_once() {
        isolated(
            module_path!(),
            "uapi_stopped_secondary_removed_once",
            SCENARIO_LIMIT,
            || {
                for (_, keys) in kinds() {
                    for stop in STOPS {
                        let (mut d, peer) = stopped_peer(&keys, stop);
                        let facts = owner_facts(&d);
                        assert_eq!(facts.0, 0);
                        let none = section(&peer, "pmtu_secondary=none");
                        assert_eq!(d.set(&none), UAPI_OK);
                        let st = d.status(&peer);
                        assert_eq!(st.get("pmtu_secondary"), Some("none"));
                        assert_eq!(st.get("pmtu_policy"), Some("endpoint_preferred"));
                        assert_eq!(owner_facts(&d), (0, facts.1 + 1, facts.2 + 1));
                        let gone = d.get();
                        assert_eq!(d.set(&none), UAPI_OK);
                        assert_eq!(d.get(), gone);
                        assert_eq!(owner_facts(&d), (0, facts.1 + 1, facts.2 + 1));
                    }
                }
            },
        );
    }

    /// The whole Device: a drifted route stops the secondary, a section
    /// gives the route back, names the secondary again and changes the
    /// profile, and discovery then runs to a confirmed Base through it.
    #[cfg(feature = "mock-instant")]
    fn uapi_stopped_secondary_restarts_with_profile_body() {
        use crate::pmtu::responder::tests::Service;
        for (name, keys) in kinds() {
            let process = Arc::new(ProcessPmtu::with_manual_clock(1));
            let mut a = Side::policy("endpoint_preferred")
                .activated()
                .with("pmtu_fallback_u=1200");
            for line in keys.lines() {
                a = a.with(line);
            }
            let mut pair =
                Pair::on_process_tun(process, false, false, a, Side::policy("legacy"), "", true);
            let peer_b = pair.b.public;
            let take = format!(
                "public_key={}\nallowed_ip={}/32",
                encode(key().as_bytes()),
                IP_B
            );
            assert_eq!(pair.a.set(&take), UAPI_OK);
            let again = |routed: bool, more: &str| {
                let route = match routed {
                    true => format!("\nallowed_ip={}/32", IP_B),
                    false => String::new(),
                };
                format!("public_key={}{}{}", encode(peer_b.as_bytes()), route, more)
            };
            let restart = format!("\npmtu_secondary={}\npmtu_fallback_u=none", name);
            // Unrouted: refused whole. The change alone: applied, stopped.
            assert_eq!(pair.a.set(&again(false, &restart)), EINVAL);
            let st = pair.a_status();
            assert_eq!(st.get("pmtu_secondary_stop"), Some("target_not_routed"));
            assert_eq!(st.get("pmtu_fallback_u"), Some("1200"));
            assert_eq!(pair.a.set(&again(false, "\npmtu_fallback_u=1190")), UAPI_OK);
            let st = pair.a_status();
            assert_eq!(st.get("pmtu_secondary_state"), Some("stopped"));
            assert_eq!(st.get("pmtu_fallback_u"), Some("1190"));
            let facts = {
                let dv = pair.a.handle.device.read();
                let peer = dv.pmtu.owners.values().next().unwrap().lock();
                peer.pmtu.as_ref().unwrap().controller_status()
            };
            assert_eq!(pair.a.set(&again(true, &restart)), UAPI_OK);
            assert_eq!(
                owner_facts(&pair.a),
                (
                    0,
                    facts.secondary_generation + 1,
                    facts.binding.evidence + 1
                )
            );
            let st = pair.a_status();
            assert_eq!(
                st.get("pmtu_secondary_state"),
                Some("configured"),
                "{}",
                name
            );
            assert_eq!(st.get("pmtu_secondary_stop"), Some("none"));
            assert_eq!(st.get("pmtu_fallback_u"), Some("none"));

            pair.traffic = Some(5_000);
            let start = pair.now();
            pair.last_traffic = start;
            let mut secret = [0u8; 32];
            secret.iter_mut().zip(0x21u8..).for_each(|(b, v)| *b = v);
            let service = Service::new(7, &secret);
            let (mut echoed, mut served) = (0, 0);
            let tier = if name == "echo" { "i" } else { "r" };
            let s = pair
                .run_until(400_000, 250, |p, s| {
                    answer_echo(p, &mut echoed);
                    let new: Vec<Vec<u8>> = p.b_inbox[served..].to_vec();
                    served = p.b_inbox.len();
                    for q in new {
                        if q.len() >= 172 && q[9] == 17 && q[28..36] == *b"BTPMTUR1" {
                            p.b.tun_send(&service.reply(&q).expect("accepted"));
                        }
                    }
                    s.is("pmtu_tier", tier) && s.u("pmtu_confirmed_u").is_some()
                })
                .unwrap_or_else(|| panic!("{}: {}", name, pair.a_status().summary()));
            assert!(s.u("pmtu_confirmed_u").unwrap() >= 1200, "{}", s.summary());
            assert_eq!(owner_facts(&pair.a).0, 0);
            let caps = pair
                .relay
                .log()
                .iter()
                .filter(|r| r.dir == Dir::AtoB && r.len == CAP_REQ_U)
                .count();
            assert!(caps >= 3, "E failed terminally first: {} CAP_REQs", caps);
        }
    }

    #[test]
    #[cfg(feature = "mock-instant")]
    fn uapi_stopped_secondary_restarts_with_profile() {
        isolated(
            module_path!(),
            "uapi_stopped_secondary_restarts_with_profile",
            SCENARIO_LIMIT,
            uapi_stopped_secondary_restarts_with_profile_body,
        );
    }

    // -------------------------------------------- PR #129 review repairs

    /// Internet checksum, odd lengths included.
    fn sum16(b: &[u8]) -> u16 {
        let mut s: u32 = b
            .chunks(2)
            .map(|w| u32::from(u16::from_be_bytes([w[0], *w.get(1).unwrap_or(&0)])))
            .sum();
        while s >> 16 != 0 {
            s = (s & 0xffff) + (s >> 16);
        }
        !(s as u16)
    }

    /// A host's echo of an IPv4 request: addresses swapped, type 0, both
    /// checksums recomputed, payload unchanged.
    fn host_reply_v4(request: &[u8]) -> Vec<u8> {
        let mut r = request.to_vec();
        let (src, dst) = (r[12..16].to_vec(), r[16..20].to_vec());
        r[12..16].copy_from_slice(&dst);
        r[16..20].copy_from_slice(&src);
        r[10..12].copy_from_slice(&[0, 0]);
        let c = sum16(&r[..20]);
        r[10..12].copy_from_slice(&c.to_be_bytes());
        r[20] = 0;
        r[22..24].copy_from_slice(&[0, 0]);
        let c = sum16(&r[20..]);
        r[22..24].copy_from_slice(&c.to_be_bytes());
        r
    }

    /// B's host: answer every echo request to `IP_B` that B's TUN delivered
    /// since `*seen`, through B's own TUN.
    fn answer_echo(p: &mut Pair, seen: &mut usize) {
        p.drain();
        let new: Vec<Vec<u8>> = p.b_inbox[*seen..].to_vec();
        *seen = p.b_inbox.len();
        for q in new {
            if q.len() >= 28
                && q[0] == 0x45
                && q[9] == 1
                && q[20] == 8
                && q[16..20] == IP_B.octets()
            {
                p.b.tun_send(&host_reply_v4(&q));
            }
        }
    }

    const ECHO_B: &str = "pmtu_secondary=echo\npmtu_secondary_target=10.96.0.2\n\
                          pmtu_secondary_scope=tunnel_host";

    /// From A's owner configured with `initial` toward legacy B (E never
    /// answered), one section `update`; then E's terminal failure, echo
    /// readiness and a confirmed Base under tier I, with B's host answering.
    #[cfg(feature = "mock-instant")]
    fn echo_after_update(initial: &str, update: &str) {
        let process = Arc::new(ProcessPmtu::with_manual_clock(1));
        let mut a = Side::policy("endpoint_preferred").activated();
        for line in initial.lines() {
            a = a.with(line);
        }
        let mut pair =
            Pair::on_process_tun(process, false, false, a, Side::policy("legacy"), "", true);
        let peer_b = pair.b.public;
        let s = format!("public_key={}\n{}", encode(peer_b.as_bytes()), update);
        assert_eq!(pair.a.set(&s), UAPI_OK, "{}", update);
        let st = pair.a_status();
        assert_eq!(st.get("pmtu_secondary"), Some("echo"), "{}", st.summary());
        pair.traffic = Some(5_000);
        let start = pair.now();
        pair.last_traffic = start;
        let mut seen = 0;
        let mut readiness_at = None;
        let done = pair.run_until(400_000, 250, |p, s| {
            answer_echo(p, &mut seen);
            if readiness_at.is_none() && s.is("pmtu_secondary_state", "ready") {
                readiness_at = Some(p.now());
            }
            s.is("pmtu_tier", "i") && s.u("pmtu_confirmed_u").is_some()
        });
        let Some(s) = done else {
            panic!(
                "{:?}: no tier-I confirmation: {}",
                update,
                pair.a_status().summary()
            );
        };
        assert_eq!(
            s.get("pmtu_scope"),
            Some("echo_tunnel_host"),
            "{}",
            s.summary()
        );
        assert!(s.u("pmtu_confirmed_u").unwrap() >= 1200, "{}", s.summary());
        assert!(readiness_at.is_some(), "readiness first: {}", s.summary());
        let caps = pair
            .relay
            .log()
            .iter()
            .filter(|r| r.dir == Dir::AtoB && r.len == CAP_REQ_U)
            .count();
        assert!(caps >= 3, "E failed terminally first: {} CAP_REQs", caps);
    }

    /// PR #129 P1: enabling the echo together with a profile field
    /// (`pmtu_max_outer`) on an existing E-only owner is one profile change
    /// that also replaces the secondary: the new secondary generation and
    /// its epoch exist, so after E's terminal failure readiness and Base run.
    #[cfg(feature = "mock-instant")]
    fn uapi_echo_enabled_with_profile_change_body() {
        echo_after_update("", &format!("{}\npmtu_max_outer=1400", ECHO_B));
    }

    #[test]
    #[cfg(feature = "mock-instant")]
    fn uapi_echo_enabled_with_profile_change() {
        isolated(
            module_path!(),
            "uapi_echo_enabled_with_profile_change",
            SCENARIO_LIMIT,
            uapi_echo_enabled_with_profile_change_body,
        );
    }

    /// Control: the secondary alone (a `SecondaryChanged`).
    #[cfg(feature = "mock-instant")]
    fn uapi_echo_enabled_alone_body() {
        echo_after_update("", ECHO_B);
    }

    #[test]
    #[cfg(feature = "mock-instant")]
    fn uapi_echo_enabled_alone() {
        isolated(
            module_path!(),
            "uapi_echo_enabled_alone",
            SCENARIO_LIMIT,
            uapi_echo_enabled_alone_body,
        );
    }

    /// Control: a profile field alone on an owner that already has the echo.
    #[cfg(feature = "mock-instant")]
    fn uapi_echo_profile_change_alone_body() {
        echo_after_update(ECHO_B, "pmtu_max_outer=1400");
    }

    #[test]
    #[cfg(feature = "mock-instant")]
    fn uapi_echo_profile_change_alone() {
        isolated(
            module_path!(),
            "uapi_echo_profile_change_alone",
            SCENARIO_LIMIT,
            uapi_echo_profile_change_alone_body,
        );
    }

    /// PR #129 P2: a new Device's first configuration validates the target
    /// against the interface's addresses, with no owner yet (no monitor
    /// refresh) and the cached facts as a new Device has them. A's own
    /// address and its directed broadcast, both inside the peer's
    /// AllowedIPs, are refused atomically under disabled and preferred; a
    /// remote target is accepted, inert or configured.
    #[test]
    fn uapi_echo_first_configuration_reads_interface() {
        isolated(
            module_path!(),
            "uapi_echo_first_configuration_reads_interface",
            SCENARIO_LIMIT,
            || {
                let process = Arc::new(ProcessPmtu::new());
                let mut d = Dev::new(false, &process);
                {
                    let dv = d.handle.device.read();
                    // What the interface reports when read (a socketpair
                    // TUN cannot); nothing is cached yet.
                    *dv.pmtu.tun_override.lock() = Some(tun_facts(IP_A, IP6_A));
                    assert!(dv.pmtu.owners.is_empty());
                    assert!(dv.pmtu.tun.lock().all.is_empty(), "no cached facts");
                }
                for policy in ["disabled", "endpoint_preferred"] {
                    for target in ["10.96.0.1", "10.96.0.255"] {
                        let peer = key();
                        let s = section(
                            &peer,
                            &format!(
                                "pmtu_policy={}\npmtu_secondary=echo\npmtu_secondary_target={}",
                                policy, target
                            ),
                        );
                        assert_eq!(d.set(&s), EINVAL, "{} {}", policy, target);
                        assert!(
                            !has_peer(&mut d, &peer),
                            "{} {}: nothing applied",
                            policy,
                            target
                        );
                        assert!(d.handle.device.read().pmtu.owners.is_empty());
                    }
                }
                for (policy, state) in [("disabled", "inert"), ("endpoint_preferred", "configured")]
                {
                    let peer = key();
                    let s = section(
                        &peer,
                        &format!(
                            "pmtu_policy={}\npmtu_secondary=echo\npmtu_secondary_target=10.96.0.2",
                            policy
                        ),
                    );
                    assert_eq!(d.set(&s), UAPI_OK, "{}", policy);
                    assert_eq!(d.status(&peer).get("pmtu_secondary_state"), Some(state));
                }
            },
        );
    }

    /// Whether a fresh peer's section with `keys` is accepted; an accepted
    /// peer is removed again, a refused one was never applied.
    fn accepted(d: &mut Dev, keys: &str) -> bool {
        let peer = key();
        match d.set(&section(&peer, keys)).as_str() {
            UAPI_OK => {
                let s = format!("public_key={}\nremove=true", encode(peer.as_bytes()));
                assert_eq!(d.set(&s), UAPI_OK);
                true
            }
            EINVAL => {
                assert!(!has_peer(d, &peer), "{}: nothing applied", keys);
                false
            }
            other => panic!("{}: {:?}", keys, other),
        }
    }

    /// PR #129 P2 (D-SEL3, SZ-ACCEPT): a disabled section stores an echo
    /// inert only if an active configuration would accept it. The bootstrap
    /// cap that admits it (the exact fit) is the same as for preferred, and
    /// below it (U96 readiness under a cap of 80, for one) the section is
    /// refused atomically. With a device S4 that puts readiness exactly at
    /// the IPv4 floor (U 548) it is accepted, one byte above it refused,
    /// under both policies. Valid inert settings create no owner, socket
    /// or probe.
    #[test]
    fn uapi_echo_disabled_validates_readiness_size() {
        isolated(
            module_path!(),
            "uapi_echo_disabled_validates_readiness_size",
            SCENARIO_LIMIT,
            || {
                let echo = "pmtu_secondary=echo\npmtu_secondary_target=10.96.0.2";
                let (_p, mut d) = dev();
                let keys = |policy: &str, b: u32| {
                    format!("pmtu_policy={}\n{}\npmtu_bootstrap_u={}", policy, echo, b)
                };
                assert!(
                    !accepted(&mut d, &keys("disabled", 80)),
                    "U96 under a cap of 80"
                );
                let fit = (64..=548)
                    .find(|&b| accepted(&mut d, &keys("disabled", b)))
                    .expect("a bootstrap that admits the echo");
                for b in [80, fit - 1, fit, fit + 1, 548] {
                    assert_eq!(
                        accepted(&mut d, &keys("disabled", b)),
                        accepted(&mut d, &keys("endpoint_preferred", b)),
                        "bootstrap {}",
                        b
                    );
                }
                assert!(accepted(&mut d, &keys("disabled", fit)));
                assert!(!accepted(&mut d, &keys("disabled", fit - 1)));
                // Valid inert at the exact fit, on a Device no preferred
                // section has touched: stored, nothing created.
                drop(d);
                let (_p, mut d) = dev();
                let peer = key();
                assert_eq!(d.set(&section(&peer, &keys("disabled", fit))), UAPI_OK);
                assert_eq!(d.status(&peer).get("pmtu_secondary_state"), Some("inert"));
                {
                    let dv = d.handle.device.read();
                    assert!(dv.pmtu.owners.is_empty(), "no owner");
                    assert!(!dv.pmtu.has_sockets(), "no socket");
                }
                drop(d);
                // Readiness U = 96 + S4 against the IPv4 floor 548 (with a
                // bootstrap that carries the profile's mandatory framing).
                for (s4, fits) in [(452u32, true), (453, false)] {
                    let process = Arc::new(ProcessPmtu::new());
                    let mut d = Dev::with_setting(false, &process, &format!("s4={}\n", s4));
                    install_tun(&d, IP_A, IP6_A);
                    for policy in ["disabled", "endpoint_preferred"] {
                        let keys =
                            format!("pmtu_policy={}\n{}\npmtu_bootstrap_u=1000", policy, echo);
                        assert_eq!(accepted(&mut d, &keys), fits, "S4 {} {}", s4, policy);
                        // Without the echo the same section is accepted.
                        let plain = format!("pmtu_policy={}\npmtu_bootstrap_u=1000", policy);
                        assert!(
                            accepted(&mut d, &plain),
                            "S4 {} {} without echo",
                            s4,
                            policy
                        );
                    }
                }
            },
        );
    }

    /// PR #129 P2: `replace_peers=true` forgets every removed peer's inert
    /// echo, as removing that peer alone does: a key added again in the
    /// same transaction without echo keys inherits nothing, and a key the
    /// replacement omits leaves nothing behind.
    #[test]
    fn uapi_replace_peers_forgets_inert_echo() {
        isolated(
            module_path!(),
            "uapi_replace_peers_forgets_inert_echo",
            SCENARIO_LIMIT,
            || {
                let (_p, mut d) = dev();
                let inert =
                    "pmtu_policy=disabled\npmtu_secondary=echo\npmtu_secondary_target=10.96.0.2";
                let peer = key();
                assert_eq!(d.set(&section(&peer, inert)), UAPI_OK);
                assert_eq!(d.status(&peer).get("pmtu_secondary_state"), Some("inert"));
                // Replaced, with the same key and no echo keys.
                let s = format!("replace_peers=true\n{}", section(&peer, ""));
                assert_eq!(d.set(s.trim_end()), UAPI_OK);
                assert!(has_peer(&mut d, &peer));
                assert_eq!(
                    d.status(&peer).get("pmtu_secondary"),
                    None,
                    "nothing inherited"
                );
                assert!(d.handle.device.read().pmtu.inert.lock().is_empty());
                // Stored again, then a replacement that omits the peer.
                assert_eq!(d.set(&section(&peer, inert)), UAPI_OK);
                let other = key();
                let s = format!("replace_peers=true\n{}", section(&other, ""));
                assert_eq!(d.set(s.trim_end()), UAPI_OK);
                assert!(!has_peer(&mut d, &peer));
                assert!(
                    d.handle.device.read().pmtu.inert.lock().is_empty(),
                    "nothing left behind"
                );
                // The removed key added again later starts clean.
                assert_eq!(d.set(section(&peer, "").trim_end()), UAPI_OK);
                assert_eq!(d.status(&peer).get("pmtu_secondary"), None);
            },
        );
    }

    /// `ip` in the calling thread's network namespace; its stdout.
    fn ip(args: &[&str]) -> String {
        let out = Command::new("ip").args(args).output().expect("run ip");
        assert!(
            out.status.success(),
            "ip {:?}: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    /// The kernel's index for interface `name` now (0: no such interface).
    fn ifindex(name: &str) -> u32 {
        let c = std::ffi::CString::new(name).unwrap();
        // Safety: a NUL-terminated name; if_nametoindex only reads it.
        unsafe { libc::if_nametoindex(c.as_ptr()) }
    }

    /// A production Device on the TUN descriptor `fd`, handed over by its
    /// decimal label through `DeviceHandle::new` (the embedder entry point),
    /// with no facts override: per-interface facts come from the kernel.
    fn dev_on_fd(fd: i32, process: &Arc<ProcessPmtu>) -> Dev {
        let (uapi_end, uapi) = UnixStream::pair().unwrap();
        uapi.set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        uapi.set_write_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let handle = DeviceHandle::new(
            &fd.to_string(),
            DeviceConfig {
                n_threads: 2,
                use_connected_socket: false,
                use_multi_queue: false,
                uapi_fd: uapi_end.into_raw_fd(),
                ..Default::default()
            },
        )
        .unwrap();
        install_process(&handle, process);
        assert_eq!(
            handle.device.read().iface.name().unwrap(),
            fd.to_string(),
            "the UAPI label stays the descriptor"
        );
        let secret = StaticSecret::random_from_rng(OsRng);
        let public = PublicKey::from(&secret);
        // The fixture's own TUN end is unused: the Device owns a real TUN.
        let (_unused, tun) = UnixDatagram::pair().unwrap();
        let mut dev = Dev {
            handle,
            tun,
            uapi,
            public,
        };
        let setting = format!("private_key={}\nlisten_port=0", encode(secret.to_bytes()));
        assert_eq!(dev.set(&setting), UAPI_OK);
        dev
    }

    /// The facts the Device holds now.
    fn held_facts(d: &Dev) -> crate::device::pmtu::TunFacts {
        d.handle.device.read().pmtu.tun.lock().clone()
    }

    /// The bound inner source of `peer`'s echo adapter.
    fn bound_source(d: &Dev, peer: &PublicKey) -> Option<IpAddr> {
        let dv = d.handle.device.read();
        let p = dv.peers.get(peer).expect("the peer").lock();
        p.pmtu.as_ref().and_then(|o| o.echo_source_now())
    }

    /// PR #129 F3 follow-up, on a real kernel TUN: the Device is handed the
    /// TUN's numeric descriptor, so its UAPI label is the decimal fd and no
    /// interface has that name. The echo target is validated against the
    /// attached interface the kernel reports (TUNGETIFF), on the first
    /// configuration, and again after the interface is renamed, through
    /// the same Device. A directed broadcast of its /24 is refused
    /// atomically under preferred and when storing a disabled (inert)
    /// echo; an ordinary routed target is accepted and its source is the
    /// attached interface's address.
    ///
    /// Needs root (a fresh network namespace and a TUN), hence `#[ignore]`;
    /// run it with `-- --ignored --exact`.
    #[test]
    #[ignore]
    fn uapi_echo_real_tun_fd_reads_the_attached_interface() {
        // Only this thread, and what it starts, enters the new namespace;
        // the TUN and everything it carries go with it.
        let ret = unsafe { libc::unshare(libc::CLONE_NEWNET) };
        assert_eq!(ret, 0, "unshare: {}", std::io::Error::last_os_error());
        ip(&["link", "set", "lo", "up"]);
        let tun = crate::device::tun::TunSocket::new("wsbtf3a").unwrap();
        ip(&["addr", "add", "10.97.0.1/24", "dev", "wsbtf3a"]);
        ip(&["link", "set", "wsbtf3a", "up"]);
        let index = ifindex("wsbtf3a");
        assert_ne!(index, 0);
        let fd = unsafe { libc::dup(std::os::unix::io::AsRawFd::as_raw_fd(&tun)) };
        assert!(fd >= 0, "dup: {}", std::io::Error::last_os_error());
        let label = fd.to_string();
        println!(
            "kernel before rename: ifindex {} name wsbtf3a, descriptor label {}: {}",
            index,
            label,
            ip(&["-o", "addr", "show", "dev", "wsbtf3a"]).trim()
        );
        // Control: the label-based lookup finds no interface, so its facts
        // hold no directed broadcast -- what the first configuration was
        // validated against before.
        let by_label = crate::device::pmtu::tun_facts_for(Some(&label));
        assert!(!by_label.known && by_label.ipv4_broadcasts.is_empty());

        let process = Arc::new(ProcessPmtu::new());
        let mut d = dev_on_fd(fd, &process);
        assert!(held_facts(&d).all.is_empty(), "nothing read before");
        assert!(d.handle.device.read().pmtu.owners.is_empty());
        let routed = "allowed_ip=10.97.0.0/24";
        let with = |peer: &PublicKey, extra: &str| {
            format!(
                "public_key={}\n{}\n{}",
                encode(peer.as_bytes()),
                routed,
                extra
            )
        };
        let echo = |policy: &str, target: &str| {
            format!(
                "pmtu_policy={}\npmtu_secondary=echo\npmtu_secondary_target={}",
                policy, target
            )
        };
        // The state a refused section must leave as it was: a disabled
        // peer storing a valid echo inert.
        let kept = key();
        assert_eq!(d.set(&with(&kept, &echo("disabled", "10.97.0.2"))), UAPI_OK);
        let refuse_broadcast = |d: &mut Dev, when: &str| {
            for policy in ["disabled", "endpoint_preferred"] {
                let fresh = key();
                assert_eq!(
                    d.set(&with(&fresh, &echo(policy, "10.97.0.255"))),
                    EINVAL,
                    "{}: {} directed broadcast",
                    when,
                    policy
                );
                assert!(!has_peer(d, &fresh), "{}: {} nothing applied", when, policy);
                assert_eq!(
                    d.set(&with(&kept, &echo(policy, "10.97.0.255"))),
                    EINVAL,
                    "{}: {} update to the directed broadcast",
                    when,
                    policy
                );
                let st = d.status(&kept);
                assert_eq!(
                    st.get("pmtu_secondary_target"),
                    Some("10.97.0.2"),
                    "{}",
                    when
                );
                assert_eq!(st.get("pmtu_secondary_state"), Some("inert"), "{}", when);
                assert!(d.handle.device.read().pmtu.owners.is_empty(), "{}", when);
            }
            let facts = held_facts(d);
            assert!(facts.known, "{}: the attached interface was read", when);
            assert_eq!(facts.ipv4, Some(Ipv4Addr::new(10, 97, 0, 1)), "{}", when);
            assert_eq!(facts.ipv4_broadcasts, vec![Ipv4Addr::new(10, 97, 0, 255)]);
        };
        refuse_broadcast(&mut d, "first configuration");

        // Rename the attached interface; the Device keeps its descriptor.
        ip(&["link", "set", "wsbtf3a", "down"]);
        ip(&["link", "set", "wsbtf3a", "name", "wsbtf3b"]);
        ip(&["link", "set", "wsbtf3b", "up"]);
        assert_eq!(ifindex("wsbtf3b"), index, "the same kernel interface");
        assert_eq!(ifindex("wsbtf3a"), 0, "the old name is gone");
        println!(
            "kernel after rename: ifindex {} name wsbtf3b: {}",
            ifindex("wsbtf3b"),
            ip(&["-o", "addr", "show", "dev", "wsbtf3b"]).trim()
        );
        // Control: a name saved before the rename now finds nothing.
        assert!(!crate::device::pmtu::tun_facts_for(Some("wsbtf3a")).known);
        refuse_broadcast(&mut d, "after rename");

        // An ordinary routed target, through the same Device: accepted, and
        // its source is the address of the attached interface.
        let peer = key();
        assert_eq!(
            d.set(&with(&peer, &echo("endpoint_preferred", "10.97.0.2"))),
            UAPI_OK
        );
        assert_eq!(
            d.status(&peer).get("pmtu_secondary_state"),
            Some("configured")
        );
        assert_eq!(
            bound_source(&d, &peer),
            Some(IpAddr::V4(Ipv4Addr::new(10, 97, 0, 1)))
        );
        assert!(ip(&["-o", "addr", "show", "dev", "wsbtf3b"]).contains("inet 10.97.0.1/24"));
        assert_eq!(ifindex("wsbtf3b"), index);
        println!(
            "source of the routed target 10.97.0.2: 10.97.0.1 on ifindex {}",
            index
        );
        drop(d);
        drop(tun);
    }
}
