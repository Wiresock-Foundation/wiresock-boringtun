#!/usr/bin/env python3
# Copyright (c) 2026 Vadim Smirnov (doing business as WireSock). All rights reserved.
# SPDX-License-Identifier: BSD-3-Clause
"""Real-kernel DPLPMTUD Task 6 lab driver (Linux, root, disposable namespaces).

Driven by task6_matrix.py; never run on a developer machine's live network.
Each cell gets its own namespaces A -- R -- B with veths, addresses, routes
and namespace-local forwarding. R drops every outer ICMP/ICMPv6 error it would
forward or originate (destination unreachable, packet too big, time exceeded,
parameter problem): a path narrower than a datagram is a silent black hole,
exactly the case the E tier exists for. Neighbor discovery and echo stay
allowed so the lab's own reachability can be checked first.

The endpoints are real processes: the candidate `boringtun-cli` on its own
TUN, configured over its UAPI socket with the per-peer `pmtu_*` keys, and,
for legacy rows, the pinned older BoringTun CLI or a pinned amneziawg-go.
Inner traffic is ordinary sockets inside the namespaces. Observations come
from three independent places: UAPI status (the product's own claim),
captures on R decoded by task6_pcap.py (what crossed the wire), and the
receiving application (what was delivered). Setup problems raise and leave
a cell INCOMPLETE; they are never a product verdict.

The same file provides the in-namespace helpers (`app-recv`, `app-send`,
`udp-control`) the driver runs with `ip netns exec`.
"""

import argparse
import hashlib
import json
import os
import re
import secrets
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import task6_pcap  # noqa: E402

CAP_REQ_U = 160
ACK_U = 136
APP_PORT = 9000
WG_A, WG_B = 51820, 51821
APP_LEN = 64  # inner UDP payload of the background application packets

# ---------------------------------------------------------------- UAPI sockets
#
# A Device publishes its UAPI socket at a fixed host path,
# /var/run/wireguard/IF.sock (the candidate CLI adds an
# /var/run/amneziawg/IF.sock alias; amneziawg-go uses only the latter), and
# first removes whatever is at that name. Network namespaces share those
# paths, so a child that published on the host could replace or remove an
# entry this run does not own. Each Device child therefore runs in its own
# mount namespace whose /run holds only this run's directory, bind-mounted
# at both names: the host paths are never read, replaced or removed. The
# retained suites whose daemons publish there run the same way, in their own
# PID namespace as well (`private_run`). Cleanup removes only a recorded
# directory that is still the one this run created.

RUN_DIR = os.path.realpath("/var/run")
UAPI_SUBDIRS = ("wireguard", "amneziawg")
# A run directory holds this file with the run's random token: a device and
# inode alone do not prove ownership, since a removed directory's inode
# number can be reused at once by whatever takes the name next.
UAPI_MARK = ".t6uapi-owner"


def private_uapi(own):
    """The prefix that runs a command with RUN_DIR private and the UAPI
    directories bound to `own`'s subdirectories."""
    script = ('set -e; mount -t tmpfs -o mode=0755 t6uapi "$0"; '
              'for d in wireguard amneziawg; do mkdir "$0/$d"; mount --bind "$1/$d" "$0/$d"; done; '
              'shift; exec "$@"')
    return ["unshare", "--mount", "--propagation", "private", "--", "sh", "-c", script,
            RUN_DIR, own]


# The retained suites whose daemons publish UAPI sockets under /var/run (the
# candidate CLI, amneziawg-go). The Task 4 smoke and the Task 5 C host
# publish none and run as they are.
UAPI_SUITES = ("awg_go_interop", "hp_interop", "awg31_interop", "awg_interop_poc")


def private_run(own):
    """The prefix that runs a retained suite -- the script, the daemons it
    starts and the helpers that talk to their UAPI sockets -- in its own
    mount and PID namespaces. RUN_DIR is a private tmpfs there, with the UAPI
    directories bound to `own`'s subdirectories and a private netns
    directory for the namespaces the suite names: nothing it publishes or
    names reaches the host's /run, and the host's UAPI directories are not
    even created. Every process the suite leaves dies with it, also when the
    harness is interrupted (`--kill-child`: the suite's PID namespace ends
    with it). The suites themselves are unchanged."""
    script = ('set -e; mount -t tmpfs -o mode=0755 t6run "$0"; '
              'for d in wireguard amneziawg; do mkdir "$0/$d"; mount --bind "$1/$d" "$0/$d"; done; '
              'mkdir "$0/netns"; shift; exec "$@"')
    return ["unshare", "--mount", "--pid", "--fork", "--kill-child", "--mount-proc",
            "--propagation", "private", "--", "sh", "-c", script, RUN_DIR, own]


def identity(path):
    """`device:inode` of `path` itself (a symlink is not followed)."""
    st = os.lstat(path)
    return "%d:%d" % (st.st_dev, st.st_ino)


def published_socket(path):
    """Whether a socket (not a file, directory or link) is at `path`."""
    try:
        return stat.S_ISSOCK(os.lstat(path).st_mode)
    except FileNotFoundError:
        return False


def owner_token(path):
    """The token in `path`'s UAPI_MARK, or None (absent, a link, unreadable)."""
    try:
        fd = os.open(os.path.join(path, UAPI_MARK), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError:
        return None
    with os.fdopen(fd) as f:
        return f.read().strip()


def remove_owned_dir(path, ident, token):
    """Remove `path` only while it is the directory recorded as `ident` and
    still holds this run's `token`. Returns "removed", "absent" or "foreign";
    a foreign entry is left alone. Links inside (the alias, dangling or not)
    are removed, never followed."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return "absent"
    if (not stat.S_ISDIR(st.st_mode) or "%d:%d" % (st.st_dev, st.st_ino) != ident
            or owner_token(path) != token):
        return "foreign"
    shutil.rmtree(path)
    return "removed"

# ---------------------------------------------------------------- X25519 (RFC 7748)

_P = 2 ** 255 - 19


def x25519(k, u):
    k = bytearray(k)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    k = int.from_bytes(bytes(k), "little")
    x1 = int.from_bytes(u, "little") & ((1 << 255) - 1)
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    for t in reversed(range(255)):
        kt = (k >> t) & 1
        swap ^= kt
        if swap:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = kt
        a = (x2 + z2) % _P
        aa = a * a % _P
        b = (x2 - z2) % _P
        bb = b * b % _P
        e = (aa - bb) % _P
        c = (x3 + z3) % _P
        d = (x3 - z3) % _P
        da, cb = d * a % _P, c * b % _P
        x3 = (da + cb) ** 2 % _P
        z3 = x1 * (da - cb) ** 2 % _P
        x2 = aa * bb % _P
        z2 = e * (aa + 121665 * e) % _P
    if swap:
        x2, z2 = x3, z3
    return (x2 * pow(z2, _P - 2, _P) % _P).to_bytes(32, "little")


def keypair():
    private = secrets.token_bytes(32)
    return private.hex(), x25519(private, (9).to_bytes(32, "little")).hex()


# ---------------------------------------------------------------- in-namespace helpers


def payload(tag, seq, length):
    head = struct.pack("!II", tag, seq)
    body = bytes((i * 7 + tag + seq) & 0xFF for i in range(max(0, length - 8)))
    return (head + body)[:length]


def cmd_app_recv(o):
    fam = socket.AF_INET6 if ":" in o.bind else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_DGRAM)
    s.bind((o.bind, o.port))
    s.settimeout(0.5)
    end = time.time() + o.seconds
    with open(o.out, "a") as f:
        while time.time() < end:
            try:
                data, _ = s.recvfrom(70000)
            except socket.timeout:
                continue
            tag, seq = struct.unpack("!II", data[:8]) if len(data) >= 8 else (0, 0)
            f.write(json.dumps({"t": time.time(), "len": len(data), "tag": tag, "seq": seq,
                                "sha": hashlib.sha256(data).hexdigest()}) + "\n")
            f.flush()


IP_MTU_DISCOVER, IP_PMTUDISC_DONT, IP_PMTUDISC_DO, IP_PMTUDISC_PROBE = 10, 0, 2, 3
IPV6_MTU_DISCOVER, IPV6_DONTFRAG = 23, 62
UDP_SEGMENT = 103


def cmd_app_send(o):
    fam = socket.AF_INET6 if ":" in o.dst else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_DGRAM)
    if o.df != "default" and fam == socket.AF_INET:
        s.setsockopt(socket.IPPROTO_IP, IP_MTU_DISCOVER,
                     IP_PMTUDISC_DO if o.df == "do" else IP_PMTUDISC_DONT)
    sent, errors = 0, []
    for seq in range(o.count):
        data = payload(o.tag, seq, o.len)
        try:
            s.sendto(data, (o.dst, o.port))
            sent += 1
        except OSError as e:
            errors.append(e.errno)
        if seq + 1 < o.count:
            time.sleep(o.interval)
    print(json.dumps({"sent": sent, "errors": errors[:10], "len": o.len, "tag": o.tag,
                      "sha": hashlib.sha256(payload(o.tag, 0, o.len)).hexdigest()}))


def cmd_udp_control(o):
    """One send through a socket configured as a qualification control."""
    fam = socket.AF_INET6 if ":" in o.dst else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_DGRAM)
    s.bind(("::" if fam == socket.AF_INET6 else "0.0.0.0", o.sport))
    if o.mode in ("ipv4-df-off",):
        s.setsockopt(socket.IPPROTO_IP, IP_MTU_DISCOVER, IP_PMTUDISC_DONT)
    elif o.mode == "ipv4-probe":
        s.setsockopt(socket.IPPROTO_IP, IP_MTU_DISCOVER, IP_PMTUDISC_PROBE)
    elif o.mode == "ipv6-source-fragments":
        s.setsockopt(socket.IPPROTO_IPV6, IPV6_MTU_DISCOVER, 0)
        s.setsockopt(socket.IPPROTO_IPV6, IPV6_DONTFRAG, 0)
    elif o.mode == "ipv6-probe":
        s.setsockopt(socket.IPPROTO_IPV6, IPV6_MTU_DISCOVER, 3)
        s.setsockopt(socket.IPPROTO_IPV6, IPV6_DONTFRAG, 1)
    elif o.mode == "udp-gso-split":
        s.setsockopt(socket.IPPROTO_IP, IP_MTU_DISCOVER, IP_PMTUDISC_PROBE)
        s.setsockopt(socket.SOL_UDP, UDP_SEGMENT, o.segment)
    try:
        n = s.sendto(payload(7, 1, o.len), (o.dst, o.port))
        print(json.dumps({"sent": n}))
    except OSError as e:
        print(json.dumps({"error": e.errno}))


# ---------------------------------------------------------------- lab


class SetupError(Exception):
    pass


def sh(cmd, check=True, timeout=60):
    r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                       timeout=timeout)
    if check and r.returncode != 0:
        raise SetupError("%s -> %d: %s" % (" ".join(cmd), r.returncode, r.stdout.strip()[-300:]))
    return r


class Cell:
    """One A -- R -- B topology with its processes, captures and files."""

    def __init__(self, lab, name, k):
        self.lab, self.name, self.k = lab, name, k
        self.dir = os.path.join(lab.ev, "lab", name)
        os.makedirs(self.dir, exist_ok=True)
        t = "%s%d" % (lab.tag, k)
        self.ns = {s: "%s-%s" % (t, s) for s in "arb"}
        self.ifname = {"a": t + "a", "b": t + "b"}
        h = "%x" % k
        self.addr4 = {"a": "10.240.%d.1" % k, "ra": "10.240.%d.2" % k,
                      "rb": "10.241.%d.1" % k, "b": "10.241.%d.2" % k}
        self.addr6 = {"a": "fd61:6:%s::1" % h, "ra": "fd61:6:%s::2" % h,
                      "rb": "fd62:6:%s::1" % h, "b": "fd62:6:%s::2" % h}
        self.inner4 = {"a": "10.250.%d.1" % k, "b": "10.250.%d.2" % k}
        self.inner6 = {"a": "fd70:6:%s::1" % h, "b": "fd70:6:%s::2" % h}
        self.procs, self.caps = [], {}
        self.keys = {"a": keypair(), "b": keypair()}
        self.socks = {}

    def ex(self, side, *cmd, check=True, timeout=60):
        return sh(["ip", "netns", "exec", self.ns[side]] + list(cmd), check=check, timeout=timeout)

    def topology(self, mtu_rb=1500, extra_nft=""):
        for s in "arb":
            sh(["ip", "netns", "add", self.ns[s]])
            self.lab.created(self.ns[s])
            self.ex(s, "ip", "link", "set", "lo", "up")
        sh(["ip", "link", "add", "eth0", "netns", self.ns["a"], "type", "veth", "peer", "name",
            "ra", "netns", self.ns["r"]])
        sh(["ip", "link", "add", "rb", "netns", self.ns["r"], "type", "veth", "peer", "name",
            "eth0", "netns", self.ns["b"]])
        for side, dev, key, mtu in (("a", "eth0", "a", 1500), ("r", "ra", "ra", 1500),
                                    ("r", "rb", "rb", mtu_rb), ("b", "eth0", "b", mtu_rb)):
            self.ex(side, "ip", "link", "set", dev, "mtu", str(mtu), "up")
            self.ex(side, "ip", "addr", "add", self.addr4[key] + "/24", "dev", dev)
            self.ex(side, "ip", "-6", "addr", "add", self.addr6[key] + "/64", "dev", dev, "nodad")
        self.ex("a", "ip", "route", "add", "default", "via", self.addr4["ra"])
        self.ex("b", "ip", "route", "add", "default", "via", self.addr4["rb"])
        self.ex("a", "ip", "-6", "route", "add", "default", "via", self.addr6["ra"])
        self.ex("b", "ip", "-6", "route", "add", "default", "via", self.addr6["rb"])
        self.ex("r", "sysctl", "-q", "-w", "net.ipv4.ip_forward=1",
                "net.ipv6.conf.all.forwarding=1")
        rules = (
            "table inet t6 {\n"
            " chain t6forward { type filter hook forward priority 0; policy accept;\n"
            "  icmp type { destination-unreachable, time-exceeded, parameter-problem } drop\n"
            "  icmpv6 type { destination-unreachable, packet-too-big, time-exceeded,"
            " parameter-problem } drop\n%s }\n"
            " chain t6output { type filter hook output priority 0; policy accept;\n"
            "  icmp type { destination-unreachable, time-exceeded, parameter-problem } drop\n"
            "  icmpv6 type { destination-unreachable, packet-too-big, time-exceeded,"
            " parameter-problem } drop\n }\n}\n" % extra_nft)
        path = os.path.join(self.dir, "router.nft")
        with open(path, "w") as f:
            f.write(rules)
        self.ex("r", "nft", "-f", path)
        # Neighbor discovery and link-local addresses settle within a few
        # seconds; a lab whose own paths never work qualifies nothing.
        for dst in (self.addr4["b"], self.addr6["b"]):
            for attempt in range(6):
                if self.ex("a", "ping", "-c", "1", "-W", "2", dst, check=False).returncode == 0:
                    break
                time.sleep(1)
            else:
                raise SetupError("lab reachability %s failed" % dst)

    def set_rb_mtu(self, mtu):
        self.ex("r", "ip", "link", "set", "rb", "mtu", str(mtu))
        self.ex("b", "ip", "link", "set", "eth0", "mtu", str(mtu))

    def capture(self, side, dev, label):
        path = os.path.join(self.dir, label + ".pcap")
        p = subprocess.Popen(["ip", "netns", "exec", self.ns[side], "tcpdump", "-i", dev, "-n",
                              "-s", "256", "-U", "-w", path, "not arp"],
                             stdout=subprocess.DEVNULL, stderr=open(path + ".txt", "w"))
        self.procs.append(p)
        self.caps[label] = (p, path)
        time.sleep(1.0)
        return path

    def bg(self, side, cmd, log):
        p = subprocess.Popen(["ip", "netns", "exec", self.ns[side]] + cmd,
                             stdout=open(log, "w"), stderr=subprocess.STDOUT)
        self.procs.append(p)
        return p

    def start(self, side, binary, kind="candidate", connected=True):
        ifname = self.ifname[side]
        log = os.path.join(self.dir, "%s-%s.log" % (side, kind))
        own = self.lab.uapi_dir()
        if kind == "amneziawg-go":
            sub = "amneziawg"
            cmd = ["env", "LOG_LEVEL=error", binary, "-f", ifname]
        else:
            sub = "wireguard"
            cmd = [binary, ifname, "--foreground", "--disable-drop-privileges", "--threads", "2"]
            if not connected:
                cmd.append("--disable-connected-udp")
        sock = os.path.join(own, sub, ifname + ".sock")
        # The names are this run's own and unused: whatever appears there
        # afterwards is this child's publication.
        for s in UAPI_SUBDIRS:
            if os.path.lexists(os.path.join(own, s, ifname + ".sock")):
                raise SetupError("UAPI name %s is already taken in %s" % (ifname, own))
        if shutil.which("unshare") is None:
            raise SetupError("unshare is required to keep the UAPI socket off the host paths")
        p = self.bg(side, private_uapi(own) + cmd, log)
        for _ in range(100):
            if published_socket(sock) or p.poll() is not None:
                break
            time.sleep(0.1)
        if p.poll() is not None or not published_socket(sock):
            raise SetupError("%s %s did not publish a UAPI socket at %s" % (kind, ifname, sock))
        self.socks[side] = sock
        self.ex(side, "sysctl", "-q", "-w", "net.ipv4.conf.all.rp_filter=0",
                "net.ipv4.conf.%s.rp_filter=0" % ifname, "net.ipv4.conf.%s.accept_local=1" % ifname,
                check=False)
        self.ex(side, "ip", "link", "set", ifname, "up")
        self.ex(side, "ip", "addr", "add", self.inner4[side] + "/24", "dev", ifname)
        self.ex(side, "ip", "-6", "addr", "add", self.inner6[side] + "/64", "dev", ifname, "nodad")
        return p

    def uapi(self, side, text):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(10)
        s.connect(self.socks[side])
        s.sendall(text.encode())
        buf = b""
        while not buf.endswith(b"\n\n"):
            chunk = s.recv(65536)
            if not chunk:
                break
            buf += chunk
        s.close()
        return buf.decode()

    def configure(self, side, family, keys_extra="", port=None):
        other = "b" if side == "a" else "a"
        priv, _ = self.keys[side]
        _, peer_pub = self.keys[other]
        addr = self.addr4[other] if family == 4 else "[%s]" % self.addr6[other]
        port_self = WG_A if side == "a" else WG_B
        port_peer = WG_B if side == "a" else WG_A
        lines = ["set=1", "private_key=" + priv, "listen_port=%d" % port_self,
                 "public_key=" + peer_pub, "endpoint=%s:%d" % (addr, port_peer),
                 "allowed_ip=%s/32" % self.inner4[other], "allowed_ip=%s/128" % self.inner6[other]]
        lines += [line for line in keys_extra.split("\n") if line]
        # A UAPI section ends with one empty line.
        reply = self.uapi(side, "\n".join(lines) + "\n\n")
        if "errno=0" not in reply:
            raise SetupError("UAPI set on %s refused: %r" % (side, reply.strip()))

    def uapi_set(self, side, lines):
        other = "b" if side == "a" else "a"
        body = [line for line in lines.split("\n") if line]
        return self.uapi(side, "\n".join(["set=1", "public_key=" + self.keys[other][1]] + body)
                         + "\n\n")

    def status(self, side):
        other = "b" if side == "a" else "a"
        reply = self.uapi(side, "get=1\n\n")
        out, inside = {}, False
        for line in reply.splitlines():
            if line.startswith("public_key="):
                inside = line == "public_key=" + self.keys[other][1]
                continue
            if inside and "=" in line:
                k, v = line.split("=", 1)
                out[k] = v
        return out

    def app_recv(self, side, seconds):
        out = os.path.join(self.dir, "recv-%s.jsonl" % side)
        self.bg(side, ["python3", "-I", os.path.join(HERE, "task6_lab.py"), "app-recv",
                       "--bind", "0.0.0.0", "--port", str(APP_PORT), "--out", out,
                       "--seconds", str(seconds)], os.path.join(self.dir, "recv-%s.log" % side))
        return out

    def wait_listening(self, side, port, seconds=10):
        """Until a UDP socket listens on `port` in `side`'s namespace."""
        end = time.time() + seconds
        while time.time() < end:
            r = self.ex(side, "ss", "-Hlun", "sport = :%d" % port, check=False)
            if r.stdout.strip():
                return
            time.sleep(0.05)
        raise SetupError("no listener on %s:%d" % (side, port))

    def app_send(self, side, length, count=1, interval=0.0, df="default", tag=1, dst=None,
                 wait=True, port=APP_PORT):
        other = "b" if side == "a" else "a"
        cmd = ["python3", "-I", os.path.join(HERE, "task6_lab.py"), "app-send",
               "--dst", dst or self.inner4[other], "--port", str(port), "--len", str(length),
               "--count", str(count), "--interval", str(interval), "--df", df, "--tag", str(tag)]
        if not wait:
            return self.bg(side, cmd, os.path.join(self.dir, "send-%s-%d.log" % (side, tag)))
        r = self.ex(side, *cmd, check=False, timeout=count * interval + 60)
        for line in reversed(r.stdout.splitlines()):
            if line.startswith("{"):
                return json.loads(line)
        return {"error": r.stdout[-200:]}

    def received(self, side):
        path = os.path.join(self.dir, "recv-%s.jsonl" % side)
        out = []
        if os.path.exists(path):
            with open(path) as f:
                for line in f:
                    try:
                        out.append(json.loads(line))
                    except ValueError:
                        pass
        return out

    def stop(self):
        for p in self.procs:
            if p.poll() is None:
                p.send_signal(signal.SIGINT if p.args[-1] == "not arp" else signal.SIGTERM)
        for p in self.procs:
            try:
                p.wait(timeout=10)
            except subprocess.TimeoutExpired:
                p.kill()
        self.procs = []

    def pcap(self, label, full=False):
        """The decoded packets of a stopped, complete capture; raises
        `task6_pcap.CaptureError` (the cell becomes INCOMPLETE) otherwise."""
        return task6_pcap.packets(self.caps[label][1], full)

    def poll(self, side, pred, seconds, every=1.0, trace=None):
        end = time.time() + seconds
        last = {}
        while time.time() < end:
            try:
                last = self.status(side)
            except OSError:
                last = {}
            if trace is not None:
                trace.append((round(time.time(), 1), last.get("pmtu_state"),
                              last.get("pmtu_confirmed_u"), last.get("pmtu_operational_u")))
            if pred(last):
                return True, last
            time.sleep(every)
        return False, last


def ceiling(family, mtu):
    return mtu - (28 if family == 4 else 48)


def inner_sized(u):
    """Whether an outer WireGuard data U could carry an inner packet of the
    same size: U = 32 + the inner length padded to 16."""
    return lambda total_len: 32 + -(-total_len // 16) * 16 == u


def raw_packets(path):
    """(timestamp, IP packet bytes) of every IP packet in a complete capture
    of whole packets; raises `task6_pcap.CaptureError` otherwise."""
    out = []
    for ts, link, frame in task6_pcap.frames(path, full=True):
        ip = task6_pcap.ip_of(link, frame)
        if ip:
            out.append((ts, bytes(ip)))
    return out


def capture_complete(path, full=False):
    """(complete, why) for one capture: see `task6_pcap.evidence` --
    complete framing and lengths, whole packets when `full`, and tcpdump's
    final report with no kernel drop and a captured count equal to the
    file's records."""
    return task6_pcap.check(path, full)


def legacy_capture_obs(ra_path, a_inner_path, b_inner_path, a_addr, t_outcome):
    """The legacy cells' capture-derived observation, read at the evidence
    boundary. The router capture must be complete (headers suffice: sizes
    are length fields); both tunnel captures must be complete with whole
    packets (carriers are identified by packet bytes). If any is not, the
    request count, pacing, probe count and inner ICMP count are absent --
    the cell cannot pass -- and only explicitly untrusted diagnostics from
    the readable prefix are kept."""
    captures = [capture_complete(ra_path), capture_complete(a_inner_path, full=True),
                capture_complete(b_inner_path, full=True)]
    data_us = {APP_LEN + 8 + 20 + 32 + q for q in range(16)}
    if not all(ok for ok, _ in captures):
        # No capture-derived count of any kind -- not even the size-only
        # one: missing evidence is not an observed zero.
        obs = {"classification_state": "capture_incomplete",
               "classification_why": [why for ok, why in captures if not ok]}
        prefix = task6_pcap.live_packets(ra_path)
        obs["untrusted_diagnostics"] = {
            "note": "readable prefix of an incomplete capture; not evidence",
            "u160_in_prefix": len([p for p in prefix if p.get("sport") == WG_A
                                   and p.get("u") == CAP_REQ_U and not p.get("fragment")]),
        }
        return obs
    ra = [p for p in task6_pcap.packets(ra_path) if p["ts"] <= t_outcome]
    inner = [p for p in task6_pcap.packets(a_inner_path, full=True) if p["ts"] <= t_outcome]
    u160 = [p for p in ra if p.get("sport") == WG_A and p.get("u") == CAP_REQ_U
            and not p.get("fragment")]
    probes = [p["ts"] for p in ra if p.get("sport") == WG_A and (p.get("u") or 0) >= 548
              and p["u"] not in data_us]
    # Per-peer pacing (R3: one CAP_REQ/PROBE per >= 1 s, also across a new
    # cycle) over the resolved E requests; see `resolve_u160`.
    obs = legacy_request_obs(
        u160, [x for x in raw_packets(a_inner_path) if x[0] <= t_outcome],
        raw_packets(b_inner_path), a_addr, probes, captures)
    obs["a_inner_icmp"] = len([p for p in inner if p.get("src") == a_addr
                               and p.get("proto") == 1])
    obs["probe_sends"] = len(probes)
    return obs


def ipv4_src(raw):
    return ".".join(str(b) for b in raw[12:16]) if len(raw) >= 20 and raw[0] >> 4 == 4 else None


ASSIGNMENT_LIMIT = 4096


def resolve_u160(outer, a_inner, b_inner, a_addr, probes=()):
    """Which of A's outer U160 data datagrams are E requests (T6-O1).

    A CAP_REQ seals to U 160, and so does any inner packet of 113..128
    bytes; the encryption hides which is which. The evidence is causal, not
    a time window. Each such inner packet that A's kernel handed to A's
    tunnel (`a_inner`, src `a_addr`) is a candidate. Its carrier is an outer
    U160 (`outer`, captured at the router on A's side) sent no earlier than
    the candidate left A's kernel and captured no later than the same bytes
    appear on B's tunnel (`b_inner`): the legacy oracles deliver only IP to
    their tunnel and drop E control messages, so an E request never appears
    there. A candidate never seen on B's tunnel may have been carried by any
    later U160, or not sent at all.

    Every injective assignment of candidates to carriers consistent with
    that is enumerated. The result is `determined` only if all of them give
    the same request count and pacing outcome (no two consecutive E requests
    -- these and `probes`, timestamps of larger E requests -- less than 1 s
    apart); otherwise `ambiguous`. A candidate seen on B with no outer U160
    inside its bracket is `inconsistent`. Neither of those yields a request
    count or pacing result."""
    fits = inner_sized(CAP_REQ_U)
    cands = [(t, raw) for t, raw in a_inner if ipv4_src(raw) == a_addr and fits(len(raw))]
    used_twins, options = set(), []
    for t_a, raw in cands:
        twin = next((i for i, (t, r) in enumerate(b_inner)
                     if i not in used_twins and r == raw and t >= t_a), None)
        if twin is None:
            opts = [i for i, o in enumerate(outer) if o["ts"] >= t_a] + [None]
        else:
            used_twins.add(twin)
            t_b = b_inner[twin][0]
            opts = [i for i, o in enumerate(outer) if t_a <= o["ts"] <= t_b]
            if not opts:
                return {"classification": "inconsistent", "candidates": len(cands),
                        "why": "an inner packet reached B's tunnel with no outer U160 "
                               "between its departure from A and its arrival"}
        options.append(opts)
    assignments = []

    def walk(k, taken):
        if len(assignments) > ASSIGNMENT_LIMIT:
            return
        if k == len(options):
            assignments.append(dict(taken))
            return
        for o in options[k]:
            if o is not None and o in taken.values():
                continue
            taken[k] = o
            walk(k + 1, taken)
            del taken[k]

    walk(0, {})
    base = {"candidates": len(cands), "twins_at_b": len(used_twins),
            "assignments": len(assignments)}
    if len(assignments) > ASSIGNMENT_LIMIT:
        return dict(base, classification="ambiguous", why="too many possible assignments")
    outcomes, gap_sets, carrier_sets = set(), [], []
    for asg in assignments:
        carriers = {o for o in asg.values() if o is not None}
        times = sorted([o["ts"] for i, o in enumerate(outer) if i not in carriers] + list(probes))
        diffs = [b - a for a, b in zip(times, times[1:])]
        violations = len([d for d in diffs if d < 1.0])
        outcomes.add((len(outer) - len(carriers), violations))
        gap_sets.append([round(d * 1000) for d in diffs])
        carrier_sets.append(sorted(outer[o]["ts"] for o in carriers))
    if len(outcomes) != 1:
        return dict(base, classification="ambiguous",
                    why="possible assignments disagree: %s" % sorted(outcomes))
    (count, violations), = outcomes
    return dict(base, classification="determined", cap_req_sends=count,
                pacing_violations=violations, carriers=len(carrier_sets[0]),
                request_gaps_ms=gap_sets[0] if len(gap_sets) == 1 else gap_sets,
                carrier_times=carrier_sets[0] if len(carrier_sets) == 1 else carrier_sets)


def legacy_request_obs(outer, a_inner, b_inner, a_addr, probes, captures):
    """The legacy cells' request observation: size-only and resolved counts,
    pacing, and the evidence behind them. A request count and a pacing result
    are reported only from complete captures and a determined resolution;
    otherwise they are absent -- with `classification`, set only when
    determined -- so the cell is INCOMPLETE unless another observed check
    proves a failure. `classification_state` always says which case it was.
    The size-only count, too, exists only for complete captures."""
    problems = [why for ok, why in captures if not ok]
    if problems:
        return {"classification_state": "capture_incomplete", "classification_why": problems}
    obs = {"cap_req_sends_size_only": len(outer)}
    r = resolve_u160(outer, a_inner, b_inner, a_addr, probes)
    obs["classification_state"] = r["classification"]
    for k in ("candidates", "twins_at_b", "assignments", "why", "carrier_times"):
        if k in r:
            obs["u160_" + k if k != "why" else "classification_why"] = r[k]
    if r["classification"] == "determined":
        obs["classification"] = "determined"
        obs["cap_req_sends"] = r["cap_req_sends"]
        obs["pacing_violations"] = r["pacing_violations"]
        obs["u160_carrying_inner"] = r["carriers"]
        obs["request_gaps_ms"] = r["request_gaps_ms"]
    return obs


def copy_evidence(src, dst, skip=("target", "target-jni", "export", "src")):
    """Copy a nested suite's evidence tree, minus build and export trees,
    and record every copied file's SHA-256 (and what was left out)."""
    files, skipped = {}, []
    for root, dirs, names in os.walk(src):
        rel_root = os.path.relpath(root, src)
        keep = []
        for d in sorted(dirs):
            rel = os.path.normpath(os.path.join(rel_root, d))
            if rel_root == "." and d in skip:
                skipped.append(rel)
            else:
                keep.append(d)
        dirs[:] = keep
        for n in sorted(names):
            a = os.path.join(root, n)
            rel = os.path.normpath(os.path.join(rel_root, n))
            if not os.path.isfile(a) or os.path.islink(a):
                skipped.append(rel + " (not a regular file)")
                continue
            b = os.path.join(dst, rel)
            os.makedirs(os.path.dirname(b), exist_ok=True)
            shutil.copyfile(a, b)
            h = hashlib.sha256()
            with open(b, "rb") as f:
                for chunk in iter(lambda: f.read(1 << 20), b""):
                    h.update(chunk)
            files[rel] = h.hexdigest()
    meta = {"source": src, "files": files, "skipped": skipped}
    os.makedirs(dst, exist_ok=True)
    with open(os.path.join(dst, "copied-manifest.json"), "w") as f:
        json.dump(meta, f, indent=1, sort_keys=True)
    return {"copied_to": dst, "files": len(files), "skipped": skipped}


def a_requests(pkts, data_us):
    """A's E requests on the wire: CAP_REQs and probes (never data/keepalive)."""
    out = []
    for p in pkts:
        if p.get("sport") == WG_A and p.get("u") is not None:
            u = p["u"]
            if u == CAP_REQ_U or (u >= 548 and u not in data_us):
                out.append(u)
    return out


def cell_keys(family, args):
    """The observation keys a scenario call reports, for its setup failures."""
    if family == "converge":
        fam, conn, mtu = args[:3]
        extra = "-" + args[4] if len(args) > 4 and args[4] else ""
        return ["converge/converge-ipv%d-%s-%d%s" % (fam, "connected" if conn else "shared",
                                                      mtu, extra)]
    if family == "drop_raise":
        return ["drop_raise/drop-raise-ipv4-shared"]
    if family == "asymmetry":
        pol, narrow = args
        return ["asymmetry/asymmetry-%s-%s" % (pol, "fwd1280-rev1500" if narrow else
                                               "fwd1500-rev1280")]
    if family == "ack_outage":
        pol, extra = args
        return ["ack_outage/ack-outage-%s%s" % (pol, "-" + extra.split("=")[1] if extra else "")]
    if family == "inner_feedback":
        return ["inner_feedback/inner-feedback-ipv4-1280"]
    if family == "legacy_oracle":
        oracle, pol, ci = args[:3]
        closed = len(args) > 3 and args[3]
        return ["legacy_oracle/legacy-%s-%s-%s%s" % (oracle, pol, "candidate-initiates" if ci else
                                                     "oracle-initiates",
                                                     "-closed-port" if closed else "")]
    if family == "transport_controls":
        return ["transport_controls/" + m for m in TRANSPORT_MODES]
    return ["%s/unknown" % family]


TRANSPORT_MODES = ("ipv4-df-off", "ipv6-source-fragments", "udp-gso-split", "ipv4-probe",
                   "ipv6-probe")


class Lab:
    def __init__(self, ev, src, args):
        self.ev, self.src, self.args = ev, src, args
        self.tag = args.tag[:8]
        self.meta = {"tag": self.tag}
        self.ns_file = os.path.join(ev, "namespaces.txt")
        self.uapi_file = os.path.join(ev, "uapi-dirs.txt")
        self.own_uapi = None
        self.lock = threading.Lock()
        self.k = 0
        self.ipv6_inner = False
        self.cli = self.old_cli = None

    def created(self, ns):
        with self.lock:
            with open(self.ns_file, "a") as f:
                f.write(ns + "\n")

    def uapi_dir(self):
        """This run's own UAPI directory (see `private_uapi`), created once.
        It is marked with a random token and recorded with its identity and
        that token before any child uses it, so an interrupted run still
        removes exactly it and nothing that later takes its name."""
        with self.lock:
            if self.own_uapi is None:
                own = tempfile.mkdtemp(prefix="t6uapi-%s-" % self.tag)
                token = secrets.token_hex(16)
                with open(os.path.join(own, UAPI_MARK), "x") as f:
                    f.write(token + "\n")
                with open(self.uapi_file, "a") as f:
                    f.write("%s %s %s\n" % (own, identity(own), token))
                for s in UAPI_SUBDIRS:
                    os.mkdir(os.path.join(own, s))
                self.own_uapi = own
            return self.own_uapi

    def next_cell(self, name):
        with self.lock:
            self.k += 1
            return Cell(self, name, self.k)

    def build(self):
        work = getattr(self.args, "work_dir", None) or self.ev
        tgt = os.path.join(work, "target-cli")
        r = subprocess.run(["cargo", "+stable", "build", "--locked", "-p", "boringtun-cli"],
                           cwd=self.src, env=dict(os.environ, CARGO_TARGET_DIR=tgt),
                           stdout=open(os.path.join(self.ev, "build-cli.log"), "w"),
                           stderr=subprocess.STDOUT)
        if r.returncode != 0:
            raise SetupError("candidate CLI build failed")
        self.cli = os.path.join(tgt, "debug", "boringtun-cli")
        self.meta["cli_sha256"] = hashlib.sha256(open(self.cli, "rb").read()).hexdigest()
        old_src = os.path.join(work, "old-src")
        os.makedirs(old_src, exist_ok=True)
        repo = self.args.repo
        archive = subprocess.run(["git", "-c", "safe.directory=" + os.path.abspath(repo), "-C", repo,
                                  "archive", "--format=tar", self.args.old_ref],
                                 capture_output=True, check=True).stdout
        subprocess.run(["tar", "-xm", "-C", old_src], input=archive, check=True)
        otgt = os.path.join(work, "target-old")
        r = subprocess.run(["cargo", "+stable", "build", "--locked", "-p", "boringtun-cli"],
                           cwd=old_src, env=dict(os.environ, CARGO_TARGET_DIR=otgt),
                           stdout=open(os.path.join(self.ev, "build-old.log"), "w"),
                           stderr=subprocess.STDOUT)
        if r.returncode == 0:
            self.old_cli = os.path.join(otgt, "debug", "boringtun-cli")
            self.meta["old_cli"] = {"ref": self.args.old_ref, "sha256": hashlib.sha256(
                open(self.old_cli, "rb").read()).hexdigest()}

    def oracle_provenance(self, key):
        """Record the provenance of the amneziawg-go oracle at `args.<key>`
        (its hash and `go version -m`), once, before the first selected work
        that uses it. Returns None when recorded, or when there is no such
        binary (the work's own availability rule applies); otherwise why it
        cannot be recorded -- that work is then INCOMPLETE, never run with an
        unrecorded oracle. Work that does not use an oracle never asks, so it
        needs no Go."""
        path = getattr(self.args, key, None)
        if not (path and os.path.exists(path)):
            return None
        with self.lock:
            if key in self.meta:
                return None
            go = shutil.which("go")
            if go is None:
                return ("missing prerequisite: go is not on PATH, and `go version -m` must "
                        "record the provenance of %s" % path)
            gv = subprocess.run([go, "version", "-m", path], capture_output=True, text=True)
            if gv.returncode != 0:
                return ("missing prerequisite: `go version -m %s` failed (exit %d): %s"
                        % (path, gv.returncode, (gv.stderr or gv.stdout).strip()[-300:]))
            with open(path, "rb") as f:
                digest = hashlib.sha256(f.read()).hexdigest()
            self.meta[key] = {"path": path, "sha256": digest, "go_version_m": gv.stdout[-1200:]}
            return None

    # ------------------------------------------------------------ scenarios

    def converge(self, family, connected, mtu, policy="endpoint_preferred", s_extra=""):
        name = "converge-ipv%d-%s-%d%s" % (family, "connected" if connected else "shared", mtu,
                                           "-" + s_extra if s_extra else "")
        c = self.next_cell(name)
        obs = {"family": family, "mtu": mtu, "ceiling_u": ceiling(family, mtu)}
        try:
            c.topology(mtu_rb=mtu)
            c.capture("r", "ra", "ra")
            c.capture("r", "rb", "rb")
            c.start("a", self.cli, connected=connected)
            c.start("b", self.cli, connected=connected)
            c.app_recv("b", 1200)
            c.configure("b", family, "pmtu_policy=%s" % policy)
            c.configure("a", family, "pmtu_policy=%s\npmtu_activate=true" % policy)
            t0 = time.time()
            c.app_send("a", APP_LEN, count=600, interval=2.0, tag=1, wait=False)
            trace = []
            ok, st = c.poll("a", lambda s: s.get("pmtu_state") == "complete", 900, trace=trace)
            obs["elapsed_ms"] = int((time.time() - t0) * 1000)
            obs["state"] = st.get("pmtu_state")
            obs["confirmed_u"] = int(st["pmtu_confirmed_u"]) if st.get("pmtu_confirmed_u", "none") != "none" else -1
            obs["operational_u"] = int(st["pmtu_operational_u"]) if st.get("pmtu_operational_u", "none") != "none" else -1
            obs["transport_qualified"] = st.get("pmtu_transport_qualified")
            mps = int(st.get("pmtu_inner_mps", "0") or 0) if st.get("pmtu_inner_mps", "none") != "none" else 0
            obs["inner_mps"] = mps
            full = c.app_send("a", mps - 28, df="do", tag=99) if ok and mps > 28 else {"sent": 0}
            time.sleep(3)
            got = [g for g in c.received("b") if g["tag"] == 99 and g["len"] == mps - 28]
            obs["full_mps_delivered"] = bool(got) and full.get("sent") == 1
            obs["completed"] = ok
            with open(os.path.join(c.dir, "status-trace.json"), "w") as f:
                json.dump({"trace": trace, "final": st}, f)
        finally:
            c.stop()
        ra, rb = c.pcap("ra"), c.pcap("rb")
        data_us = {APP_LEN + 8 + 20 + 32 + pad for pad in range(0, 16)}
        reqs = a_requests(ra, data_us)
        over = {}
        max_u = 1472 if family == 4 else 1452
        base = 1200 if family == 4 else 1232
        not_requests = 0
        for p in ra:
            u = p.get("u")
            if p.get("sport") == WG_A and u is not None and u > obs["ceiling_u"]:
                over[u] = over.get(u, 0) + 1
                # Only an E request may exceed the path: on the 8-byte grid,
                # or the configured maximum or base itself.
                if u % 8 and u not in (max_u, base):
                    not_requests += 1
        rbs = task6_pcap.udp_summary(rb, WG_A)
        ras = task6_pcap.udp_summary(ra, WG_A)
        obs.update(
            accepted_requests_seen=len(reqs),
            max_forwarded_u=rbs["max_u"],
            fragments=rbs["fragments"] + ras["fragments"],
            df_off=rbs["df_off"] + ras["df_off"],
            max_oversize_per_length=max(over.values()) if over else 0,
            oversize_not_requests=not_requests,
            oversize_lengths=sorted(over),
            datagrams_rb=rbs["count"],
        )
        return name, obs

    def drop_raise(self):
        """1500 -> 1280 -> 1500 on real sockets, in separate phases.

        After the initial search completes at the 1500 ceiling, the raise
        timer is armed (600..660 s) and is retained through a later clamp.
        The drop is clamped (<= 82 s) and the base re-confirmed (U 1200);
        the path stays reduced while the controller waits for the retained
        raise deadline and searches again, until the research completes near
        the 1280 ceiling (U 1252 allows confirmed 1248). Only then is the path
        raised, and the next raise (<= 660 s + tick after that completion)
        finds the 1500 ceiling again. Base 1200 is never taken for the end of
        the research; every phase's time is recorded as measured."""
        name = "drop-raise-ipv4-shared"
        c = self.next_cell(name)
        obs = {}
        hi, lo = ceiling(4, 1500), ceiling(4, 1280)
        reduced = lambda s: s.get("pmtu_confirmed_u", "none") not in ("none", "absent") \
            and lo - 7 <= int(s["pmtu_confirmed_u"]) <= lo
        try:
            c.topology(mtu_rb=1500)
            c.capture("r", "ra", "ra")
            c.start("a", self.cli, connected=False)
            c.start("b", self.cli, connected=False)
            c.app_recv("b", 3600)
            c.wait_listening("b", APP_PORT)
            c.configure("b", 4, "pmtu_policy=endpoint_preferred")
            c.configure("a", 4, "pmtu_policy=endpoint_preferred\npmtu_activate=true")
            c.app_send("a", APP_LEN, count=1700, interval=2.0, tag=1, wait=False)
            ok, st = c.poll("a", lambda s: s.get("pmtu_state") == "complete", 300, every=0.5)
            if not ok or st.get("pmtu_confirmed_u") != str(hi):
                raise SetupError("no initial confirmation at %d: %s" % (hi, st.get("pmtu_confirmed_u")))
            # The raise timer is armed at this completion (observed within
            # one 0.5 s poll after it).
            t_complete = time.time()
            t_drop = time.time()
            c.set_rb_mtu(1280)
            lost = c.app_send("a", hi - 32 - 28, df="dont", tag=77)
            ok, st = c.poll("a", lambda s: s.get("pmtu_operational_u", "none") not in ("none", "absent")
                            and int(s["pmtu_operational_u"]) <= lo, 180, every=0.5)
            obs["clamp_ms"] = int((time.time() - t_drop) * 1000) if ok else -1
            obs["reason_at_clamp"] = st.get("pmtu_reason")
            ok, st = c.poll("a", lambda s: s.get("pmtu_confirmed_u") == "1200", 300, every=0.5)
            obs["base_reconfirmed_ms"] = int((time.time() - t_drop) * 1000) if ok else -1
            obs["state_at_base"] = st.get("pmtu_state")
            # Hold the reduced path until the research really completes:
            # the retained raise deadline plus the search itself.
            budget = t_complete + 661 + 900 - time.time()
            ok, st = c.poll("a", lambda s: s.get("pmtu_state") == "complete" and reduced(s),
                            max(budget, 60), every=0.5)
            t_done = time.time()
            obs["research_done_ms"] = int((t_done - t_drop) * 1000) if ok else -1
            obs["reconfirmed_u"] = int(st.get("pmtu_confirmed_u", "-1").replace("none", "-1"))
            obs["reason_after_research"] = st.get("pmtu_reason")
            obs["lost_delivered"] = any(g["tag"] == 77 for g in c.received("b"))
            obs["lost_sent"] = lost.get("sent", 0)
            base_seen = t_drop + obs["base_reconfirmed_ms"] / 1000.0
            if ok:
                c.set_rb_mtu(1500)
            # Waiting for the raise reads the capture as tcpdump writes it:
            # progress only. The measurements below come from the completed
            # capture after it stops.
            up = None
            deadline = t_done + 760
            while ok and time.time() < deadline and up is None:
                time.sleep(5)
                for p in task6_pcap.live_packets(c.caps["ra"][1]):
                    if p["ts"] >= t_done and p.get("sport") == WG_A and (p.get("u") or 0) > lo:
                        up = p["ts"]
                        break
            if up:
                ok, st = c.poll("a", lambda s: s.get("pmtu_state") == "complete"
                                and s.get("pmtu_confirmed_u", "none") not in ("none", "absent")
                                and int(s["pmtu_confirmed_u"]) > lo, 600, every=0.5)
            obs["raised_u"] = int(st.get("pmtu_confirmed_u", "-1").replace("none", "-1"))
        finally:
            c.stop()
        obs["from_u"], obs["to_u"] = hi, lo
        try:
            pk = c.pcap("ra")
        except task6_pcap.CaptureError as e:
            # No research or raise timing without the complete capture.
            obs["capture_error"] = str(e)
            return name, obs
        research = [p["ts"] for p in pk if p["ts"] > base_seen and p.get("sport") == WG_A
                    and 1200 < (p.get("u") or 0) and p["u"] not in (CAP_REQ_U, ACK_U)]
        obs["research_start_after_completion_ms"] = \
            int((research[0] - t_complete) * 1000) if research else -1
        raised = [p["ts"] for p in pk if p["ts"] >= t_done and p.get("sport") == WG_A
                  and (p.get("u") or 0) > lo] if ok else []
        obs["raise_start_ms"] = int((raised[0] - t_done) * 1000) if raised else -1
        return name, obs

    def asymmetry(self, policy, fwd_narrow):
        name = "asymmetry-%s-%s" % (policy, "fwd1280-rev1500" if fwd_narrow else "fwd1500-rev1280")
        c = self.next_cell(name)
        obs = {}
        narrow_if = "ra" if fwd_narrow else "rb"
        try:
            c.topology(mtu_rb=1500, extra_nft='  iifname "%s" ip length > 1280 drop\n' % narrow_if)
            c.capture("r", "ra", "ra")
            c.capture("r", "rb", "rb")
            c.start("a", self.cli, connected=False)
            c.start("b", self.cli, connected=False)
            c.app_recv("b", 1200)
            c.configure("b", 4, "pmtu_policy=%s" % policy)
            c.configure("a", 4, "pmtu_policy=%s\npmtu_activate=true" % policy)
            c.app_send("a", APP_LEN, count=500, interval=2.0, tag=1, wait=False)
            ok, st = c.poll("a", lambda s: s.get("pmtu_state") == "complete", 900)
            obs["a_confirmed_u"] = int(st.get("pmtu_confirmed_u", "-1").replace("none", "-1"))
            obs["forward_ceiling_u"] = 1252 if fwd_narrow else 1472
            b = c.status("b")
            obs["b_inbound_ready"] = int(b.get("pmtu_inbound_ready", "-1"))
            obs["b_confirmed_u"] = b.get("pmtu_confirmed_u")
            obs["a_delivered"] = len([g for g in c.received("b") if g["tag"] == 1])
        finally:
            c.stop()
        rb = c.pcap("rb")
        obs["b_app_datagrams"] = len([p for p in rb if p.get("sport") == WG_B
                                      and (p.get("u") or 0) not in (ACK_U, 32, 92, 148, 64)])
        return name, obs

    def ack_outage(self, policy, extra):
        name = "ack-outage-%s%s" % (policy, "-" + extra.split("=")[1] if extra else "")
        c = self.next_cell(name)
        obs = {}
        try:
            c.topology(mtu_rb=1500, extra_nft='  iifname "rb" udp length %d drop\n' % (ACK_U + 8))
            c.capture("r", "ra", "ra")
            c.start("a", self.cli, connected=False)
            c.start("b", self.cli, connected=False)
            c.app_recv("a", 400)
            c.app_recv("b", 400)
            c.configure("b", 4, "pmtu_policy=endpoint_preferred\npmtu_fallback_u=1200")
            c.configure("a", 4, "pmtu_policy=%s\n%s\npmtu_activate=true" % (policy, extra))
            c.app_send("a", APP_LEN, count=100, interval=2.0, tag=1, wait=False)
            c.app_send("b", APP_LEN, count=100, interval=2.0, tag=2, wait=False)
            ever = []
            t0 = time.time()

            def outcome(s):
                ever.append(s.get("pmtu_confirmed_u", "none") != "none"
                            or s.get("pmtu_capability") == "confirmed")
                return s.get("pmtu_capability") in ("unconfirmed", "confirmed")

            # The first capability outcome comes after three timed-out
            # attempts (about 3T), before WireGuard's first rekey restarts
            # the cycle; judge the state there.
            c.poll("a", outcome, 100)
            t_outcome = time.time()
            st = c.status("a")
            obs["outcome_ms"] = int((t_outcome - t0) * 1000)
            c.poll("a", lambda s: outcome(s) and False, 20)
            obs["ever_confirmed"] = any(ever)
            obs["capability"] = st.get("pmtu_capability")
            obs["state"] = st.get("pmtu_state")
            obs["outbound_ready"] = int(st.get("pmtu_outbound_ready", "-1"))
            obs["operational_u"] = int(st.get("pmtu_operational_u", "-1").replace("none", "-1"))
            obs["b_to_a_delivered"] = len([g for g in c.received("a") if g["tag"] == 2])
        finally:
            c.stop()
        ra = [p for p in c.pcap("ra") if p["ts"] <= t_outcome]
        reqs = a_requests(ra, {APP_LEN + 8 + 20 + 32 + p for p in range(16)})
        obs["cap_req_sends"] = reqs.count(CAP_REQ_U)
        obs["probe_sends"] = len([u for u in reqs if u != CAP_REQ_U])
        return name, obs

    def inner_feedback(self):
        name = "inner-feedback-ipv4-1280"
        c = self.next_cell(name)
        obs = {}
        try:
            c.topology(mtu_rb=1280)
            c.start("a", self.cli, connected=False)
            c.start("b", self.cli, connected=False)
            c.app_recv("b", 1200)
            c.configure("b", 4, "pmtu_policy=endpoint_preferred")
            c.configure("a", 4, "pmtu_policy=endpoint_preferred\npmtu_activate=true")
            c.app_send("a", APP_LEN, count=500, interval=2.0, tag=1, wait=False)
            ok, st = c.poll("a", lambda s: s.get("pmtu_state") == "complete", 900)
            if not ok:
                raise SetupError("no completion at 1280: %s" % st.get("pmtu_state"))
            mps = int(st["pmtu_inner_mps"])
            obs["inner_mps"] = mps
            c.capture("a", c.ifname["a"], "tun-a")
            ping = c.ex("a", "ping", "-c", "3", "-i", "0.3", "-W", "1", "-M", "do", "-s",
                        str(mps + 72), c.inner4["b"], check=False)
            with open(os.path.join(c.dir, "ping.txt"), "w") as f:
                f.write(ping.stdout)
            df0 = c.app_send("a", 1400, df="dont", tag=55)
            time.sleep(3)
            got = [g for g in c.received("b") if g["tag"] == 55]
            obs["df0_delivered"] = bool(got) and got[0]["len"] == 1400 and \
                got[0]["sha"] == df0.get("sha")
            fb = c.status("a").get("pmtu_feedback", "")
            obs["feedback_counters"] = fb
        finally:
            c.stop()
        icmp = [p for p in c.pcap("tun-a") if p.get("icmp_type") == 3 and p.get("icmp_code") == 4]
        obs["icmp_frag_needed"] = len(icmp)
        obs["icmp_mtu"] = icmp[0]["icmp_mtu"] if icmp else -1
        obs["icmp_src_is_local_tun"] = bool(icmp) and icmp[0]["src"] == c.inner4["a"]
        obs["icmp_df"] = bool(icmp) and icmp[0]["df"]
        return name, obs

    def legacy_oracle(self, oracle, policy_name, candidate_initiates, closed_port=False):
        """One candidate/oracle pair. `closed_port`: the oracle's first packet
        goes to a closed inner port of A, so A's kernel answers it with an
        ICMP port-unreachable that seals to U 160 like a CAP_REQ -- the
        deterministic form of the c99f774 startup race (a receiver not yet
        bound), which the U-only count took for a fourth request."""
        name = "legacy-%s-%s-%s%s" % (oracle, policy_name,
                                      "candidate-initiates" if candidate_initiates else "oracle-initiates",
                                      "-closed-port" if closed_port else "")
        c = self.next_cell(name)
        keys = {
            "disabled": "",
            "preferred": "pmtu_policy=endpoint_preferred\npmtu_activate=true",
            "preferred-fallback1300": "pmtu_policy=endpoint_preferred\npmtu_fallback_u=1300\npmtu_activate=true",
            "required": "pmtu_policy=endpoint_required\npmtu_activate=true",
        }[policy_name]
        obs = {}
        if oracle == "boringtun-ea0f5f8":
            binary, kind = self.old_cli, "candidate"
        else:
            binary, kind = getattr(self.args, "awg31_go", None), "amneziawg-go"
        if not binary or not os.path.exists(binary):
            return name, {"unavailable": "oracle %s not available" % oracle}
        try:
            c.topology(mtu_rb=1500)
            c.capture("r", "ra", "ra")
            c.start("a", self.cli, connected=False)
            c.start("b", binary, kind=kind)
            # Both tunnel sides: every inner packet A's kernel hands its
            # Device, and every inner packet B's implementation delivers --
            # the two ends of each carrier's causal bracket.
            c.capture("a", c.ifname["a"], "a-inner")
            c.capture("b", c.ifname["b"], "b-inner")
            c.app_recv("a", 300)
            c.app_recv("b", 300)
            # No packet before both receivers listen (c99f774 raced this).
            c.wait_listening("a", APP_PORT)
            c.wait_listening("b", APP_PORT)
            c.configure("b", 4, "")
            # A's identities through startup, every 25 ms, for the pacing
            # trace: which path, session, profile and evidence generation
            # each CAP_REQ was sent under.
            trace, stop = [], threading.Event()

            def sample():
                while not stop.is_set():
                    try:
                        st = c.status("a")
                    except OSError:
                        st = {}
                    trace.append({"t": time.time()} | {
                        k: st.get(k) for k in (
                            "pmtu_path_generation", "pmtu_session_generation",
                            "pmtu_profile_generation", "pmtu_evidence_generation",
                            "pmtu_capability", "pmtu_pending_probes",
                            "pmtu_accepted_attempts", "pmtu_state", "pmtu_reason")})
                    time.sleep(0.025)

            c.configure("a", 4, keys)
            sampler = threading.Thread(target=sample)
            sampler.start()
            first = "a" if candidate_initiates else "b"
            c.app_send(first, APP_LEN, tag=10 if first == "a" else 20,
                       port=APP_PORT + 1 if closed_port else APP_PORT)
            time.sleep(1)
            pa = c.app_send("a", APP_LEN, count=12, interval=3.0, tag=11, wait=False)
            pb = c.app_send("b", APP_LEN, count=12, interval=3.0, tag=21, wait=False)
            pa.wait(timeout=120)
            pb.wait(timeout=120)
            time.sleep(3)
            # Judge the policy at its capability outcome (three attempts
            # time out after about 3T), before a rekey restarts the cycle.
            if keys:
                c.poll("a", lambda s: s.get("pmtu_capability") not in ("pending",), 40)
            st = c.status("a")
            t_outcome = time.time()
            stop.set()
            sampler.join()
            with open(os.path.join(c.dir, "identity-trace.json"), "w") as f:
                json.dump(trace, f)
            obs["a_to_b_delivered"] = len([g for g in c.received("b") if g["tag"] == 11])
            obs["b_to_a_delivered"] = len([g for g in c.received("a") if g["tag"] == 21])
            obs["sent_each"] = 12
            obs["state"] = st.get("pmtu_state", "absent")
            obs["tier"] = st.get("pmtu_tier", "absent")
            obs["confirmed_u"] = st.get("pmtu_confirmed_u", "absent")
            obs["operational_u"] = st.get("pmtu_operational_u", "absent")
            obs["capability"] = st.get("pmtu_capability", "absent")
            obs["accepted_attempts"] = st.get("pmtu_accepted_attempts", "absent")
            obs["feedback"] = st.get("pmtu_feedback", "absent")
            obs["inner_drops"] = st.get("pmtu_inner_drops", "absent")
        finally:
            c.stop()
        # Captures are read only now, stopped and with tcpdump's report.
        obs.update(legacy_capture_obs(c.caps["ra"][1], c.caps["a-inner"][1],
                                      c.caps["b-inner"][1], c.inner4["a"], t_outcome))
        obs["oracle"] = oracle
        if keys:
            gens = sorted({(x["pmtu_path_generation"], x["pmtu_session_generation"],
                            x["pmtu_profile_generation"]) for x in trace
                           if x.get("pmtu_path_generation")})
            obs["identity_generations"] = [list(g) for g in gens]
        return name, obs

    def transport_controls(self):
        out = {}
        c = self.next_cell("transport-controls")
        try:
            c.topology(mtu_rb=1500)
            for i, (mode, dst, length) in enumerate((
                    ("ipv4-df-off", c.addr4["b"], 1600),
                    ("ipv6-source-fragments", c.addr6["b"], 1600),
                    ("udp-gso-split", c.addr4["b"], 1200),
                    ("ipv4-probe", c.addr4["b"], 1400),
                    ("ipv6-probe", c.addr6["b"], 1400))):
                cap = c.capture("r", "ra", mode)
                sport = 40000 + i
                recv = os.path.join(c.dir, "recv-%s.jsonl" % mode)
                c.bg("b", ["python3", "-I", os.path.join(HERE, "task6_lab.py"), "app-recv",
                           "--bind", "::" if ":" in dst else "0.0.0.0", "--port", "9999",
                           "--out", recv, "--seconds", "4"], recv + ".log")
                time.sleep(0.5)
                r = c.ex("a", "python3", "-I", os.path.join(HERE, "task6_lab.py"), "udp-control",
                         "--mode", mode, "--dst", dst, "--port", "9999", "--sport", str(sport),
                         "--len", str(length), "--segment", "400", check=False)
                time.sleep(1.5)
                c.caps[mode][0].send_signal(signal.SIGINT)
                c.caps[mode][0].wait(timeout=10)
                time.sleep(3)
                try:
                    pk = task6_pcap.packets(cap)
                except task6_pcap.CaptureError as e:
                    out["transport_controls/" + mode] = {"incomplete": "capture: %s" % e}
                    continue
                verdict, detail = task6_pcap.qualification(pk, length, sport)
                # The receiving socket's view: one datagram of the sent
                # length, or the transport split it (GSO segments are one
                # super-packet on the sender's veth but several datagrams
                # at the receiver).
                got = []
                if os.path.exists(recv):
                    with open(recv) as f:
                        got = [json.loads(line)["len"] for line in f if line.strip()]
                if got != [length] and verdict == "QUALIFIED":
                    verdict, detail = "UNQUALIFIED", "receiver got datagrams of %s" % got
                out["transport_controls/" + mode] = {"verdict": verdict, "detail": detail,
                                                     "send": r.stdout.strip()[-100:],
                                                     "captured": len(pk), "received": got}
        finally:
            c.stop()
        return out

    # ------------------------------------------------------------ orchestration

    def run_scenarios(self, families):
        try:
            self.build()
        except (SetupError, subprocess.CalledProcessError) as e:
            return {"%s/*" % f: {"incomplete": str(e)} for f in families}
        jobs = []
        if "converge" in families:
            for fam in (4, 6):
                for conn in (False, True):
                    for mtu in (1500, 1420, 1280):
                        jobs.append((self.converge, (fam, conn, mtu)))
            jobs.append((self.converge, (4, False, 1420, "endpoint_required", "required")))
        if "drop_raise" in families:
            jobs.append((self.drop_raise, ()))
        if "asymmetry" in families:
            for pol in ("endpoint_preferred", "endpoint_required"):
                for narrow in (False, True):
                    jobs.append((self.asymmetry, (pol, narrow)))
        if "ack_outage" in families:
            jobs.append((self.ack_outage, ("endpoint_preferred", "pmtu_fallback_u=1300")))
            jobs.append((self.ack_outage, ("endpoint_required", "")))
        if "inner_feedback" in families:
            jobs.append((self.inner_feedback, ()))
        results = {}
        if "legacy_oracle" in families:
            # Only the amneziawg-go oracle cells need its recorded provenance
            # (and so Go); without it they are INCOMPLETE, the rest still run.
            missing = self.oracle_provenance("awg31_go")
            for oracle in ("boringtun-ea0f5f8", "amneziawg-go-v3.1.20260828"):
                for pol in ("disabled", "preferred", "preferred-fallback1300", "required"):
                    for ci in (True, False):
                        if missing and oracle.startswith("amneziawg-go"):
                            for key in cell_keys("legacy_oracle", (oracle, pol, ci)):
                                results[key] = {"incomplete": missing}
                        else:
                            jobs.append((self.legacy_oracle, (oracle, pol, ci)))
            jobs.append((self.legacy_oracle, ("boringtun-ea0f5f8", "preferred", False, True)))
        sem = threading.Semaphore(12)

        def work(fn, args):
            with sem:
                try:
                    r = fn(*args)
                except Exception as e:  # setup failure: incomplete, never a verdict
                    with self.lock:
                        for key in cell_keys(fn.__name__, args):
                            results[key] = {"incomplete": "%s: %s" % (type(e).__name__, e)}
                    return
                with self.lock:
                    items = r.items() if isinstance(r, dict) else [("%s/%s" % (fn.__name__, r[0]), r[1])]
                    for key, value in items:
                        # One observation per identity: a second record for
                        # the same key is refused, never chosen first or last.
                        if key in results:
                            results[key] = {"incomplete": "duplicate observation for %s" % key}
                        else:
                            results[key] = value

        threads = [threading.Thread(target=work, args=j) for j in jobs]
        if "transport_controls" in families:
            threads.append(threading.Thread(target=work, args=(self.transport_controls, ())))
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        with open(os.path.join(self.ev, "lab-observations.json"), "w") as f:
            json.dump(results, f, indent=1, sort_keys=True)
        return results

    def run_scripts(self, scripts):
        """Run the retained suites. A suite that keeps FIFOs, sockets or
        build trees in its evidence directory runs on a newly created
        directory of the run's own local ext4 work directory (never the
        evidence directory, which may be a mounted host filesystem); after it
        finishes, its complete evidence -- logs, captures, meta, everything
        but build trees -- is copied into the matrix evidence with a SHA-256
        manifest, failed runs included."""
        out = {}
        base = os.path.join(self.ev, "scripts")
        os.makedirs(base, exist_ok=True)
        cli = self.cli
        awg_go = getattr(self.args, "awg_go", None)
        awg31 = getattr(self.args, "awg31_go", None)
        nested_root = os.path.join(self.args.work_dir, "nested")
        fs = subprocess.run(["stat", "-f", "-c", "%T", self.args.work_dir],
                            capture_output=True, text=True).stdout.strip()
        local_ext4 = fs == "ext2/ext3"
        for name in scripts:
            log = os.path.join(base, name + ".log")
            env = dict(os.environ)
            nested = os.path.join(nested_root, name)
            if name in ("task4_socket_smoke", "task5_ffi_conformance", "awg31_interop"):
                if not local_ext4:
                    out[name] = {"incomplete": "work dir %s is %r, not local ext4"
                                               % (self.args.work_dir, fs)}
                    continue
                if os.path.exists(nested):
                    out[name] = {"incomplete": "nested directory %s already exists" % nested}
                    continue
                os.makedirs(nested_root, exist_ok=True)
            if name == "task4_socket_smoke":
                cmd = ["bash", os.path.join(self.src, "tests/pmtu/task4_socket_smoke.sh"),
                       "--evidence-dir", nested]
            elif name == "task5_ffi_conformance":
                cmd = ["bash", os.path.join(self.src, "tests/pmtu/task5_ffi_conformance.sh"),
                       "--candidate", self.args.candidate,
                       "--base", "de27f03f8006a5825e40efdf8daa672f80252260",
                       "--repo", self.args.repo, "--evidence-dir", nested]
            elif name == "awg_go_interop":
                if not (cli and awg_go):
                    out[name] = {"unavailable": "no verified amneziawg-go"}
                    continue
                cmd = ["bash", os.path.join(self.src, "scripts/awg-go-interop.sh"), cli, awg_go]
            elif name == "hp_interop":
                if not (cli and awg_go):
                    out[name] = {"unavailable": "no verified amneziawg-go"}
                    continue
                cmd = ["python3", os.path.join(self.src, "scripts/hp-interop.py"), cli, awg_go]
            elif name == "awg31_interop":
                if not (cli and awg31):
                    out[name] = {"unavailable": "no pinned amneziawg-go v3.1.20260828"}
                    continue
                cmd = ["bash", os.path.join(self.src, "scripts/awg31-interop.sh"), cli, awg31]
                env["AWG31_EVIDENCE_DIR"] = nested
            elif name == "awg_interop_poc":
                if not os.path.isdir("/sys/module/amneziawg"):
                    out[name] = {"unavailable": "amneziawg kernel module not loaded; loading host "
                                                "modules is not permitted in this lab"}
                    continue
                cmd = ["bash", os.path.join(self.src, "scripts/awg-interop-poc.sh"), cli]
            else:
                continue
            oracle = {"awg_go_interop": "awg_go", "hp_interop": "awg_go",
                      "awg31_interop": "awg31_go"}.get(name)
            missing = self.oracle_provenance(oracle) if oracle else None
            if missing:
                out[name] = {"incomplete": missing}
                continue
            isolation = None
            if name in UAPI_SUITES:
                cmd = private_run(self.uapi_dir()) + cmd
                isolation = "private_run"
            started = time.time()
            with open(log, "w") as f:
                r = subprocess.run(cmd, cwd=self.src, env=env, stdout=f, stderr=subprocess.STDOUT)
            out[name] = {"exit": r.returncode, "log": log, "seconds": int(time.time() - started),
                         "isolation": isolation}
            if os.path.isdir(nested):
                out[name]["nested"] = copy_evidence(nested, os.path.join(base, name))
        return out

    def cleanup(self):
        """Delete exactly what this run recorded: its namespaces (and their
        processes) first, then its own UAPI directories. Repeatable: a name
        already removed, or now held by something else, is left alone, and
        every decision is appended to uapi-cleanup.txt."""
        if os.path.exists(self.ns_file):
            with open(self.ns_file) as f:
                namespaces = f.read().split()
            for ns in namespaces:
                pids = subprocess.run(["ip", "netns", "pids", ns], capture_output=True,
                                      text=True).stdout.split()
                for pid in pids:
                    try:
                        os.kill(int(pid), signal.SIGKILL)
                    except (OSError, ValueError):
                        pass
                subprocess.run(["ip", "netns", "del", ns], capture_output=True)
        if os.path.exists(self.uapi_file):
            with open(self.uapi_file) as f:
                recorded = [line.split() for line in f if line.strip()]
            with open(os.path.join(self.ev, "uapi-cleanup.txt"), "a") as log:
                for path, ident, token in recorded:
                    try:
                        outcome = remove_owned_dir(path, ident, token)
                    except OSError as e:
                        outcome = "error: %s" % e
                    log.write("%s %s %s\n" % (path, ident, outcome))


def main(argv=None):
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("app-recv")
    r.add_argument("--bind", required=True)
    r.add_argument("--port", type=int, required=True)
    r.add_argument("--out", required=True)
    r.add_argument("--seconds", type=float, required=True)
    s = sub.add_parser("app-send")
    s.add_argument("--dst", required=True)
    s.add_argument("--port", type=int, required=True)
    s.add_argument("--len", type=int, required=True)
    s.add_argument("--count", type=int, default=1)
    s.add_argument("--interval", type=float, default=0.0)
    s.add_argument("--df", default="default", choices=["default", "do", "dont"])
    s.add_argument("--tag", type=int, default=1)
    u = sub.add_parser("udp-control")
    u.add_argument("--mode", required=True)
    u.add_argument("--dst", required=True)
    u.add_argument("--port", type=int, required=True)
    u.add_argument("--sport", type=int, required=True)
    u.add_argument("--len", type=int, required=True)
    u.add_argument("--segment", type=int, default=400)
    o = ap.parse_args(argv)
    {"app-recv": cmd_app_recv, "app-send": cmd_app_send, "udp-control": cmd_udp_control}[o.cmd](o)


if __name__ == "__main__":
    main()
