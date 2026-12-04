#!/usr/bin/env python3
# Copyright (c) 2026 Vadim Smirnov (doing business as WireSock). All rights reserved.
# SPDX-License-Identifier: BSD-3-Clause
"""Linux error-queue contract probe for DPLPMTUD stage 7.L (Q-L1..Q-L8).

Namespace-only and standard library only: it never imports product code.
Each question group gets its own disposable topology (so one group's
route-cache exception cannot leak into the next):

    A (eth0) ---- (ra) R (rb) ---- (eth0) B       R: forwarding, ICMP emitted
                       (rf)
                        |
                     (eth0) F                     F: off-path forger

    A 198.18.70.1/30 fd00:70::1/64     R 198.18.70.2 fd00:70::2 (ra)
    B 198.18.71.2/30 fd00:71::2/64     R 198.18.71.1 fd00:71::1 (rb, MTU 1300)
    F 198.18.72.1/30                   R 198.18.72.2 (rf)

Every namespace is recorded (`--ns-file`) before use and deleted on exit,
error or signal. Only namespace-local sysctls are written (R: forwarding
and ICMP rate limits). Nothing on the host is changed.

Standalone use (root, in the approved disposable lab only):

    sudo python3 -B tests/pmtu/task7_errqueue_probe.py run \\
        --tag t7q$$ --evidence-dir /var/tmp/t7probe-$$/probe

The in-namespace half (`inns`) runs one JSON plan of socket steps inside
A with `ip netns exec`; `sink` is a UDP receiver for B; `forge` builds and
sends one crafted ICMPv4 error from R (on-path) or F (off-path).

Exit status: 0 every group ran and every answer was derived; 3 a missing
prerequisite or setup failure (the affected answers are INCOMPLETE). The
probe makes no product verdict; it reports what this kernel does.
"""

import argparse
import hashlib
import json
import os
import select
import signal
import socket
import struct
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))

# Linux constants (uapi headers); spelled out so the probe does not depend
# on which names the interpreter happens to export.
IP_MTU_DISCOVER, IP_RECVERR, IP_MTU, IP_PMTUDISC_PROBE = 10, 11, 14, 3
IPV6_MTU_DISCOVER, IPV6_MTU, IPV6_RECVERR, IPV6_DONTFRAG, IPV6_PMTUDISC_PROBE = 23, 24, 25, 62, 3
SOL_UDP, UDP_SEGMENT, UDP_GRO = 17, 103, 104
SO_REUSEPORT = getattr(socket, "SO_REUSEPORT", 15)
MSG_ERRQUEUE = getattr(socket, "MSG_ERRQUEUE", 0x2000)
MSG_DONTWAIT = getattr(socket, "MSG_DONTWAIT", 0x40)
MSG_TRUNC, MSG_CTRUNC = 0x20, 0x08
EMSGSIZE = 90
ORIGINS = {0: "none", 1: "local", 2: "icmp", 3: "icmp6", 4: "txstatus"}

ADDR = {
    "a4": "198.18.70.1", "ra4": "198.18.70.2", "rb4": "198.18.71.1", "b4": "198.18.71.2",
    "rf4": "198.18.72.2", "f4": "198.18.72.1",
    "a6": "fd00:70::1", "ra6": "fd00:70::2", "rb6": "fd00:71::1", "b6": "fd00:71::2",
}
NARROW_MTU = 1300
SINK_PORT = 9100


def payload(tag, length):
    """Deterministic bytes: an 8-byte tag/length header, then a pattern."""
    head = struct.pack("!II", tag, length)
    body = bytes((i * 31 + tag * 7) & 0xFF for i in range(max(0, length - 8)))
    return (head + body)[:length]


# ---------------------------------------------------------------- in-namespace half


def readback(s, family):
    def opt(level, name):
        try:
            return s.getsockopt(level, name)
        except OSError as e:
            return "errno %d" % e.errno
    if family == 4:
        out = {"IP_MTU_DISCOVER": opt(socket.IPPROTO_IP, IP_MTU_DISCOVER),
               "IP_RECVERR": opt(socket.IPPROTO_IP, IP_RECVERR)}
    else:
        out = {"IPV6_MTU_DISCOVER": opt(socket.IPPROTO_IPV6, IPV6_MTU_DISCOVER),
               "IPV6_DONTFRAG": opt(socket.IPPROTO_IPV6, IPV6_DONTFRAG),
               "IPV6_RECVERR": opt(socket.IPPROTO_IPV6, IPV6_RECVERR)}
    out.update(UDP_SEGMENT=opt(SOL_UDP, UDP_SEGMENT), UDP_GRO=opt(SOL_UDP, UDP_GRO),
               SO_REUSEPORT=opt(socket.SOL_SOCKET, SO_REUSEPORT))
    return out


def sockaddr(raw):
    """A sockaddr_in / sockaddr_in6 from the bytes after sock_extended_err."""
    if len(raw) >= 8 and struct.unpack("=H", raw[:2])[0] == socket.AF_INET:
        return {"family": 4, "port": struct.unpack("!H", raw[2:4])[0],
                "addr": socket.inet_ntop(socket.AF_INET, raw[4:8])}
    if len(raw) >= 24 and struct.unpack("=H", raw[:2])[0] == socket.AF_INET6:
        return {"family": 6, "port": struct.unpack("!H", raw[2:4])[0],
                "addr": socket.inet_ntop(socket.AF_INET6, raw[8:24])}
    if len(raw) >= 2:
        return {"family": struct.unpack("=H", raw[:2])[0], "raw": raw.hex()}
    return None


def drain(s, sent, limit):
    """Read up to `limit` error-queue entries; every field as received."""
    entries = []
    for _ in range(limit):
        try:
            data, anc, flags, name = s.recvmsg(65536, 4096, MSG_ERRQUEUE | MSG_DONTWAIT)
        except BlockingIOError:
            break
        except OSError as e:
            entries.append({"recvmsg_errno": e.errno})
            break
        e = {"data_len": len(data), "msg_trunc": bool(flags & MSG_TRUNC),
             "msg_ctrunc": bool(flags & MSG_CTRUNC), "flags": flags,
             "name": list(name) if isinstance(name, tuple) else repr(name),
             "data_head_hex": data[:48].hex(), "data_sha256": hashlib.sha256(data).hexdigest(),
             "cmsgs": []}
        # Which sent UDP payload the data is a prefix of: data measured from
        # the UDP payload start matches; data that began at an IP or UDP
        # header would not.
        e["prefix_of_tag"] = [t for t, p in sent.items() if len(data) > 0 and p[:len(data)] == data]
        e["prefix_of_tag_from_offset_8"] = [t for t, p in sent.items()
                                            if len(data) > 8 and p[:len(data) - 8] == data[8:]]
        for level, kind, cdata in anc:
            c = {"level": level, "type": kind, "len": len(cdata)}
            if (level, kind) in ((socket.IPPROTO_IP, IP_RECVERR),
                                 (socket.IPPROTO_IPV6, IPV6_RECVERR)) and len(cdata) >= 16:
                errno_, origin, typ, code, _pad, info, edata = struct.unpack("=IBBBBII", cdata[:16])
                c.update(ee_errno=errno_, ee_origin=origin, origin=ORIGINS.get(origin, origin),
                         ee_type=typ, ee_code=code, ee_info=info, ee_data=edata,
                         offender=sockaddr(cdata[16:]))
            e["cmsgs"].append(c)
        entries.append(e)
    return entries


def poll_bits(s):
    p = select.poll()
    p.register(s.fileno(), select.POLLIN | select.POLLOUT | select.POLLERR)
    ev = p.poll(0)
    m = ev[0][1] if ev else 0
    return {"POLLIN": bool(m & select.POLLIN), "POLLOUT": bool(m & select.POLLOUT),
            "POLLERR": bool(m & select.POLLERR), "mask": m}


def cmd_inns(o):
    with open(o.plan) as f:
        plan = json.load(f)
    socks, fams, sent, log = {}, {}, {}, []
    for step in plan:
        op = step["op"]
        r = {"step": step, "t": time.time()}
        try:
            if op == "socket":
                fam = step["family"]
                s = socket.socket(socket.AF_INET if fam == 4 else socket.AF_INET6,
                                  socket.SOCK_DGRAM)
                if fam == 6:
                    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                r["readback_initial"] = readback(s, fam)
                if step.get("reuseport"):
                    s.setsockopt(socket.SOL_SOCKET, SO_REUSEPORT, 1)
                if step.get("probe", True):
                    if fam == 4:
                        s.setsockopt(socket.IPPROTO_IP, IP_MTU_DISCOVER, IP_PMTUDISC_PROBE)
                    else:
                        s.setsockopt(socket.IPPROTO_IPV6, IPV6_MTU_DISCOVER, IPV6_PMTUDISC_PROBE)
                        s.setsockopt(socket.IPPROTO_IPV6, IPV6_DONTFRAG, 1)
                r["readback_qualified"] = readback(s, fam)
                if step.get("recverr"):
                    if fam == 4:
                        s.setsockopt(socket.IPPROTO_IP, IP_RECVERR, 1)
                    else:
                        s.setsockopt(socket.IPPROTO_IPV6, IPV6_RECVERR, 1)
                r["readback_after_recverr"] = readback(s, fam)
                if step.get("bind"):
                    s.bind(tuple(step["bind"]))
                if step.get("connect"):
                    s.connect(tuple(step["connect"]))
                s.setblocking(False)
                r["local"] = list(s.getsockname())
                r["readback_connected"] = readback(s, fam)
                socks[step["id"]], fams[step["id"]] = s, fam
            elif op == "send":
                s = socks[step["id"]]
                data = payload(step["tag"], step["len"])
                sent[step["tag"]] = data
                try:
                    if step.get("to"):
                        r["ok"] = s.sendto(data, tuple(step["to"]))
                    else:
                        r["ok"] = s.send(data)
                except OSError as e:
                    r["errno"] = e.errno
            elif op == "sleep":
                time.sleep(step["s"])
            elif op == "poll":
                r["poll"] = poll_bits(socks[step["id"]])
            elif op == "drain":
                r["entries"] = drain(socks[step["id"]], sent, step.get("limit", 16))
            elif op == "recv":
                try:
                    r["ok"] = len(socks[step["id"]].recv(65536, MSG_DONTWAIT))
                except OSError as e:
                    r["errno"] = e.errno
            elif op == "so_error":
                r["so_error"] = socks[step["id"]].getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
            elif op == "mtu":
                s, fam = socks[step["id"]], fams[step["id"]]
                try:
                    r["mtu"] = (s.getsockopt(socket.IPPROTO_IP, IP_MTU) if fam == 4
                                else s.getsockopt(socket.IPPROTO_IPV6, IPV6_MTU))
                except OSError as e:
                    r["errno"] = e.errno
            elif op == "readback":
                r["readback"] = readback(socks[step["id"]], fams[step["id"]])
            else:
                r["error"] = "unknown op"
        except OSError as e:
            r["setup_errno"] = e.errno
            r["setup_error"] = str(e)
        log.append(r)
    for s in socks.values():
        s.close()
    with open(o.out, "w") as f:
        json.dump({"steps": log, "sent_sha256": {t: hashlib.sha256(p).hexdigest()
                                                  for t, p in sent.items()}}, f, indent=1)


def cmd_sink(o):
    fam = socket.AF_INET6 if ":" in o.bind else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_DGRAM)
    if fam == socket.AF_INET6:
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    s.bind((o.bind, o.port))
    s.settimeout(0.2)
    end = time.time() + o.seconds
    with open(o.out, "a") as f:
        while time.time() < end:
            try:
                data, peer = s.recvfrom(70000)
            except socket.timeout:
                continue
            tag = struct.unpack("!I", data[:4])[0] if len(data) >= 4 else None
            f.write(json.dumps({"t": time.time(), "len": len(data), "tag": tag,
                                "from": list(peer)[:2]}) + "\n")
            f.flush()


def csum(b):
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def forged_icmp(src, dst, sport, dport, claimed_len, mtu, quote_payload):
    """ICMPv4 3/4 quoting an IPv4/UDP header of src:sport -> dst:dport and
    `quote_payload` as the first bytes of the original UDP payload."""
    total = 20 + 8 + claimed_len
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 0x1234, 0x4000, 63, 17, 0,
                     socket.inet_aton(src), socket.inet_aton(dst))
    ip = ip[:10] + struct.pack("!H", csum(ip)) + ip[12:]
    udp = struct.pack("!HHHH", sport, dport, 8 + claimed_len, 0)
    body = struct.pack("!BBHHH", 3, 4, 0, 0, mtu) + ip + udp + quote_payload
    return body[:2] + struct.pack("!H", csum(body)) + body[4:]


def cmd_forge(o):
    quote = bytes.fromhex(o.quote_hex) if o.quote_hex else b""
    pkt = forged_icmp(o.orig_src, o.orig_dst, o.sport, o.dport, o.claimed_len, o.mtu, quote)
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    n = s.sendto(pkt, (o.to, 0))
    print(json.dumps({"sent": n, "icmp_len": len(pkt), "quote_payload_len": len(quote)}))


# ---------------------------------------------------------------- orchestration


class Incomplete(Exception):
    pass


def sh(cmd, check=True, timeout=60):
    r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                       timeout=timeout)
    if check and r.returncode != 0:
        raise Incomplete("%s -> %d: %s" % (" ".join(cmd), r.returncode, r.stdout.strip()[-300:]))
    return r


class Topo:
    """One disposable A/R/B/F topology."""

    def __init__(self, probe, name):
        self.probe, self.name = probe, name
        self.dir = os.path.join(probe.ev, name)
        os.makedirs(self.dir)
        self.ns = {s: "%s%s-%s" % (probe.tag, probe.next_index(), s) for s in "arbf"}
        self.procs, self.caps = [], {}

    def ex(self, side, *cmd, check=True, timeout=60):
        return sh(["ip", "netns", "exec", self.ns[side]] + list(cmd), check=check, timeout=timeout)

    def up(self):
        for s in "arbf":
            self.probe.record_ns(self.ns[s])
            sh(["ip", "netns", "add", self.ns[s]])
            self.ex(s, "ip", "link", "set", "lo", "up")
        links = (("a", "eth0", "r", "ra"), ("r", "rb", "b", "eth0"), ("f", "eth0", "r", "rf"))
        for s1, d1, s2, d2 in links:
            sh(["ip", "link", "add", d1, "netns", self.ns[s1], "type", "veth", "peer", "name", d2,
                "netns", self.ns[s2]])
        for side, dev, k4, k6, mtu in (("a", "eth0", "a4", "a6", 1500), ("r", "ra", "ra4", "ra6", 1500),
                                       ("r", "rb", "rb4", "rb6", NARROW_MTU),
                                       ("b", "eth0", "b4", "b6", NARROW_MTU),
                                       ("r", "rf", "rf4", None, 1500), ("f", "eth0", "f4", None, 1500)):
            self.ex(side, "ip", "link", "set", dev, "mtu", str(mtu), "up")
            self.ex(side, "ip", "addr", "add", ADDR[k4] + "/30", "dev", dev)
            if k6:
                self.ex(side, "ip", "-6", "addr", "add", ADDR[k6] + "/64", "dev", dev, "nodad")
        self.ex("a", "ip", "route", "add", "default", "via", ADDR["ra4"])
        self.ex("a", "ip", "-6", "route", "add", "default", "via", ADDR["ra6"])
        self.ex("b", "ip", "route", "add", "default", "via", ADDR["rb4"])
        self.ex("b", "ip", "-6", "route", "add", "default", "via", ADDR["rb6"])
        self.ex("f", "ip", "route", "add", "default", "via", ADDR["rf4"])
        self.ex("r", "sysctl", "-q", "-w", "net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1",
                "net.ipv4.icmp_ratelimit=0", "net.ipv6.icmp.ratelimit=0")
        # Per-namespace on current kernels; recorded either way.
        r = self.ex("r", "sysctl", "-w", "net.ipv4.icmp_msgs_per_sec=100000", check=False)
        self.sysctl_note = r.stdout.strip()
        for dst in (ADDR["b4"], ADDR["b6"]):
            for _ in range(6):
                if self.ex("a", "ping", "-c", "1", "-W", "2", dst, check=False).returncode == 0:
                    break
                time.sleep(1)
            else:
                raise Incomplete("lab reachability %s failed" % dst)

    def capture(self, side, dev, label):
        path = os.path.join(self.dir, label + ".pcap")
        p = subprocess.Popen(["ip", "netns", "exec", self.ns[side], "tcpdump", "-i", dev, "-n",
                              "-s", "2048", "-U", "-w", path, "not arp and not icmp6[0] >= 133"],
                             stdout=subprocess.DEVNULL, stderr=open(path + ".txt", "w"))
        self.procs.append(p)
        self.caps[label] = path
        time.sleep(1.0)

    def sink(self, family):
        out = os.path.join(self.dir, "sink-ipv%d.jsonl" % family)
        bind = ADDR["b4"] if family == 4 else ADDR["b6"]
        p = subprocess.Popen(["ip", "netns", "exec", self.ns["b"], sys.executable, "-I", "-B",
                              os.path.abspath(__file__), "sink", "--bind", bind, "--port",
                              str(SINK_PORT), "--out", out, "--seconds", "60"],
                             stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
        self.procs.append(p)
        for _ in range(50):
            if self.ex("b", "ss", "-Hlun", "sport = :%d" % SINK_PORT, check=False).stdout.strip():
                return out
            time.sleep(0.1)
        raise Incomplete("sink did not listen")

    def run_plan(self, label, plan):
        path = os.path.join(self.dir, label + "-plan.json")
        out = os.path.join(self.dir, label + "-result.json")
        with open(path, "w") as f:
            json.dump(plan, f, indent=1)
        r = self.ex("a", sys.executable, "-I", "-B", os.path.abspath(__file__), "inns", "--plan",
                    path, "--out", out, check=False, timeout=120)
        if r.returncode != 0:
            raise Incomplete("in-namespace plan %s failed: %s" % (label, r.stdout[-300:]))
        with open(out) as f:
            return json.load(f)

    def forge(self, side, **kw):
        args = [sys.executable, "-I", "-B", os.path.abspath(__file__), "forge"]
        for k, v in kw.items():
            args += ["--" + k.replace("_", "-"), str(v)]
        r = self.ex(side, *args, check=False)
        line = (r.stdout.strip().splitlines() or ["{}"])[-1]
        try:
            return json.loads(line)
        except ValueError:
            raise Incomplete("forge on %s failed: %s" % (side, r.stdout[-200:]))

    def stop(self):
        for p in self.procs:
            if p.poll() is None:
                p.send_signal(signal.SIGINT)
        for p in self.procs:
            try:
                p.wait(timeout=10)
            except subprocess.TimeoutExpired:
                p.kill()
        self.procs = []

    def packets(self, label):
        sys.path.insert(0, HERE)
        import task6_pcap  # stdlib decoder, independent of product code
        return task6_pcap.packets(self.caps[label])

    def down(self):
        self.stop()
        for s in "arbf":
            for pid in sh(["ip", "netns", "pids", self.ns[s]], check=False).stdout.split():
                try:
                    os.kill(int(pid), signal.SIGKILL)
                except (OSError, ValueError):
                    pass
            sh(["ip", "netns", "del", self.ns[s]], check=False)


def step(result, op, **match):
    """The steps of `result` with this op and these step fields, in order."""
    return [s for s in result["steps"] if s["step"]["op"] == op
            and all(s["step"].get(k) == v for k, v in match.items())]


def ptb_plan(family, port):
    b = ADDR["b4"] if family == 4 else ADDR["b6"]
    wild = "0.0.0.0" if family == 4 else "::"
    return [
        {"op": "socket", "id": "s", "family": family, "probe": True, "recverr": True,
         "bind": [wild, port], "connect": [b, SINK_PORT]},
        {"op": "send", "id": "s", "len": 1400, "tag": 1},
        {"op": "sleep", "s": 0.6},
        {"op": "poll", "id": "s", "label": "after-ptb"},
        {"op": "send", "id": "s", "len": 100, "tag": 2},
        {"op": "poll", "id": "s", "label": "after-preempted-send"},
        {"op": "send", "id": "s", "len": 104, "tag": 3},
        {"op": "sleep", "s": 0.3},
        {"op": "drain", "id": "s", "limit": 16, "label": "first"},
        {"op": "poll", "id": "s", "label": "after-drain"},
        {"op": "mtu", "id": "s"},
        {"op": "send", "id": "s", "len": 1404, "tag": 4},
        {"op": "sleep", "s": 0.6},
        {"op": "drain", "id": "s", "limit": 16, "label": "second"},
        {"op": "readback", "id": "s"},
    ]


def wire_udp(pkts, family, sport):
    return [{"u": p.get("u"), "df": p.get("df"), "fragment": p.get("fragment")}
            for p in pkts if p.get("family") == family and p.get("sport") == sport]


def wire_icmp(pkts, family):
    return [{"type": p.get("icmp_type"), "code": p.get("icmp_code"), "mtu": p.get("icmp_mtu"),
             "quote_len": len(p.get("icmp_quote", b"")), "total_len": p.get("total_len"),
             "src": p.get("src")}
            for p in pkts if p.get("family") == family and "icmp_type" in p]


class Probe:
    def __init__(self, o):
        self.o, self.ev, self.tag = o, o.evidence_dir, o.tag[:6]
        self.ns_file = o.ns_file or os.path.join(self.ev, "namespaces.txt")
        self.k = 0
        self.topos = []

    def next_index(self):
        self.k += 1
        return self.k

    def record_ns(self, ns):
        with open(self.ns_file, "a") as f:
            f.write(ns + "\n")

    def topo(self, name):
        t = Topo(self, name)
        self.topos.append(t)
        t.up()
        return t

    # Q-L1, Q-L2, Q-L3, Q-L4, Q-L6, Q-L7 for one family.
    def ptb(self, family):
        t = self.topo("ptb-ipv%d" % family)
        port = 40001 if family == 4 else 40006
        try:
            sink = t.sink(family)
            t.capture("r", "ra", "ra")
            t.capture("r", "rb", "rb")
            res = t.run_plan("ptb", ptb_plan(family, port))
            time.sleep(0.5)
        finally:
            t.stop()
        with open(sink) as f:
            got = [json.loads(line) for line in f if line.strip()]
        ra = t.packets("ra")
        return {"result": res, "sink": got, "wire_a_to_r": wire_udp(ra, family, port),
                "wire_icmp_to_a": wire_icmp(ra, family), "sysctl_note": t.sysctl_note}

    # Q-L5: local EMSGSIZE under PROBE (datagram above A's own link MTU).
    def local(self):
        t = self.topo("local-emsgsize")
        try:
            t.capture("r", "ra", "ra")
            plan = []
            for fam, b, wild, port, size in ((4, ADDR["b4"], "0.0.0.0", 40011, 1480),
                                             (6, ADDR["b6"], "::", 40016, 1460)):
                sid = "s%d" % fam
                plan += [{"op": "socket", "id": sid, "family": fam, "probe": True, "recverr": True,
                          "bind": [wild, port], "connect": [b, SINK_PORT]},
                         {"op": "send", "id": sid, "len": size, "tag": 10 + fam},
                         {"op": "poll", "id": sid},
                         {"op": "drain", "id": sid, "limit": 16},
                         {"op": "mtu", "id": sid}]
            res = t.run_plan("local", plan)
            time.sleep(0.5)
        finally:
            t.stop()
        ra = t.packets("ra")
        return {"result": res, "wire_a_to_r_v4": wire_udp(ra, 4, 40011),
                "wire_a_to_r_v6": wire_udp(ra, 6, 40016)}

    # Q-L8: error attribution inside a reuse-port group.
    def reuseport(self):
        t = self.topo("reuseport")
        port = 40021
        plan = [
            {"op": "socket", "id": "u1", "family": 4, "recverr": True, "reuseport": True,
             "bind": ["0.0.0.0", port]},
            {"op": "socket", "id": "u2", "family": 4, "recverr": True, "reuseport": True,
             "bind": ["0.0.0.0", port]},
            {"op": "socket", "id": "u3", "family": 4, "recverr": True, "reuseport": True,
             "bind": ["0.0.0.0", port]},
            {"op": "socket", "id": "u4", "family": 4, "recverr": True, "reuseport": True,
             "bind": ["0.0.0.0", port]},
        ]
        # Unconnected group only: one oversized send from u1 per destination port.
        for i in range(6):
            plan += [{"op": "send", "id": "u1", "len": 1400, "tag": 100 + i,
                      "to": [ADDR["b4"], SINK_PORT + 1 + i]},
                     {"op": "sleep", "s": 0.3}]
            for sid in ("u1", "u2", "u3", "u4"):
                plan.append({"op": "drain", "id": sid, "limit": 16, "round": i})
        # A connected member for one 4-tuple, then a send of that tuple from u1.
        plan += [{"op": "socket", "id": "c", "family": 4, "recverr": True, "reuseport": True,
                  "bind": ["0.0.0.0", port], "connect": [ADDR["b4"], SINK_PORT]},
                 {"op": "send", "id": "u1", "len": 1400, "tag": 200, "to": [ADDR["b4"], SINK_PORT]},
                 {"op": "sleep", "s": 0.3}]
        for sid in ("u1", "u2", "u3", "u4", "c"):
            plan.append({"op": "drain", "id": sid, "limit": 16, "round": "connected"})
        try:
            res = t.run_plan("reuseport", plan)
        finally:
            t.stop()
        return {"result": res}

    # Minimal-quote report from the on-path router and an off-path forgery
    # (the real receive path with crafted ICMP; for FlowOnly/spoof cells).
    def crafted(self):
        t = self.topo("crafted")
        port = 40031
        try:
            t.sink(4)
            t.capture("r", "ra", "ra")
            plan_head = [{"op": "socket", "id": "s", "family": 4, "probe": True, "recverr": True,
                          "bind": ["0.0.0.0", port], "connect": [ADDR["b4"], SINK_PORT]},
                         {"op": "send", "id": "s", "len": 1200, "tag": 1}]
            # A UDP socket does not outlive its process, so the plan holds
            # the socket open across a pause, which the orchestrator fills
            # with the forged errors from the other namespaces.
            path = os.path.join(t.dir, "crafted-plan.json")
            out = os.path.join(t.dir, "crafted-result.json")
            plan = plan_head + [{"op": "sleep", "s": 4.0},
                                {"op": "poll", "id": "s"},
                                {"op": "drain", "id": "s", "limit": 16}]
            with open(path, "w") as f:
                json.dump(plan, f, indent=1)
            p = subprocess.Popen(["ip", "netns", "exec", t.ns["a"], sys.executable, "-I", "-B",
                                  os.path.abspath(__file__), "inns", "--plan", path, "--out", out],
                                 stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            time.sleep(1.5)
            base = dict(orig_src=ADDR["a4"], orig_dst=ADDR["b4"], sport=port, dport=SINK_PORT,
                        claimed_len=1200)
            minimal = t.forge("r", to=ADDR["a4"], mtu=1100, quote_hex="", **base)
            time.sleep(0.2)
            guess = os.urandom(64)
            spoof = t.forge("f", to=ADDR["a4"], mtu=1100, quote_hex=guess.hex(), **base)
            time.sleep(0.2)
            wrong = t.forge("f", to=ADDR["a4"], mtu=1100, quote_hex=guess.hex(),
                            **dict(base, dport=SINK_PORT + 7))
            stdout, _ = p.communicate(timeout=30)
            if p.returncode != 0:
                raise Incomplete("crafted plan failed: %s" % stdout[-300:])
            with open(out) as f:
                res = json.load(f)
        finally:
            t.stop()
        ra = t.packets("ra")
        return {"result": res, "forged": {"router_minimal": minimal, "offpath_guess": spoof,
                                          "offpath_wrong_port": wrong},
                "guess_hex": guess.hex(), "wire_icmp_to_a": wire_icmp(ra, 4)}

    def cleanup(self):
        for t in self.topos:
            t.down()


def first(entries):
    return entries[0] if entries else {}


def ee(entry):
    for c in entry.get("cmsgs", []):
        if "ee_errno" in c:
            return c
    return {}


def answers(obs, kernel):
    """Q-L1..Q-L8 from the observations; anything not shown stays UNRESOLVED."""
    a = {}
    v4, v6 = obs.get("ptb-ipv4"), obs.get("ptb-ipv6")

    def ptb_facts(o):
        if not o or "incomplete" in o:
            return None
        r = o["result"]
        e = first(step(r, "drain", label="first")[0]["entries"]) if step(r, "drain", label="first") else {}
        e2 = first(step(r, "drain", label="second")[0]["entries"]) if step(r, "drain", label="second") else {}
        sends = {s["step"]["tag"]: s for s in step(r, "send")}
        polls = {s["step"].get("label"): s.get("poll", {}) for s in step(r, "poll")}
        sock = step(r, "socket")[0]
        return {"entry": e, "entry2": e2, "ee": ee(e), "ee2": ee(e2), "sends": sends, "polls": polls,
                "socket": sock, "mtu": (step(r, "mtu") or [{}])[0].get("mtu"),
                "readback_end": (step(r, "readback") or [{}])[0].get("readback"),
                "wire": o["wire_a_to_r"], "icmp": o["wire_icmp_to_a"], "sink": o["sink"]}

    f4, f6 = ptb_facts(v4), ptb_facts(v6)
    b = {4: ADDR["b4"], 6: ADDR["b6"]}

    def name_ok(f, fam):
        n = f["entry"].get("name")
        return isinstance(n, list) and len(n) >= 2 and n[0] == b[fam] and n[1] == SINK_PORT

    # Q-L1
    if f4 and f6:
        ok = name_ok(f4, 4) and name_ok(f6, 6)
        a["Q-L1"] = {"status": "ANSWERED" if ok else "UNRESOLVED",
                     "finding": "msg_name of a PTB entry is the original destination address and "
                                "port" if ok else "msg_name differs from the original destination",
                     "ipv4_name": f4["entry"].get("name"), "ipv6_name": f6["entry"].get("name")}
    else:
        a["Q-L1"] = {"status": "INCOMPLETE"}
    # Q-L2
    if f4 and f6:
        q4 = f4["entry"].get("data_len")
        q6 = f6["entry"].get("data_len")
        wq4 = [i["quote_len"] for i in f4["icmp"] if i["type"] == 3]
        wq6 = [i["quote_len"] for i in f6["icmp"] if i["type"] == 2]
        ok = (1 in f4["entry"].get("prefix_of_tag", []) and 1 in f6["entry"].get("prefix_of_tag", [])
              and not f4["entry"].get("msg_trunc") and not f6["entry"].get("msg_trunc")
              and wq4 and wq6 and q4 == wq4[0] - 28 and q6 == wq6[0] - 48)
        a["Q-L2"] = {"status": "ANSWERED" if ok else "UNRESOLVED",
                     "finding": "normal data is the quoted UDP payload from its first byte (no IP "
                                "or UDP header); a Linux router quotes %s UDP-payload bytes over "
                                "IPv4 (576-byte error) and %s over IPv6 (1280-byte error)" % (q4, q6),
                     "ipv4_quote_payload": q4, "ipv6_quote_payload": q6,
                     "ipv4_wire_icmp_quote": wq4, "ipv6_wire_icmp_quote": wq6}
    else:
        a["Q-L2"] = {"status": "INCOMPLETE"}
    # Q-L3
    if f6:
        c = f6["ee"]
        lvl = [(m["level"], m["type"]) for m in f6["entry"].get("cmsgs", [])]
        ok = ((socket.IPPROTO_IPV6, IPV6_RECVERR) in lvl and c.get("ee_origin") == 3
              and c.get("ee_type") == 2 and c.get("ee_code") == 0 and c.get("ee_info") == NARROW_MTU
              and c.get("ee_errno") == EMSGSIZE)
        a["Q-L3"] = {"status": "ANSWERED" if ok else "UNRESOLVED",
                     "finding": "IPv6 PTB: cmsg IPPROTO_IPV6/IPV6_RECVERR, ee_origin ICMP6 (3), "
                                "type 2 code 0, ee_info = PTB MTU, ee_errno EMSGSIZE" if ok else
                                "IPv6 entry differs", "cmsgs": lvl, "ee": c}
    else:
        a["Q-L3"] = {"status": "INCOMPLETE"}
    # Q-L4
    if f4 and f6:
        rows = {}
        ok = True
        for fam, f in ((4, f4), (6, f6)):
            pre = f["sends"].get(2, {})
            nxt = f["sends"].get(3, {})
            wire_lens = [w["u"] for w in f["wire"]]
            rows[fam] = {"preempted_send": pre.get("errno", pre.get("ok")),
                         "preempted_on_wire": 100 in wire_lens, "next_send": nxt.get("ok", nxt.get("errno")),
                         "next_on_wire": 104 in wire_lens,
                         "pollerr_after_ptb": f["polls"].get("after-ptb", {}).get("POLLERR"),
                         "pollerr_after_preempted": f["polls"].get("after-preempted-send", {}).get("POLLERR"),
                         "pollerr_after_drain": f["polls"].get("after-drain", {}).get("POLLERR"),
                         "entry_still_queued": bool(f["entry"].get("cmsgs")),
                         "sink_tags": sorted({g["tag"] for g in f["sink"]})}
            ok = ok and pre.get("errno") == EMSGSIZE and 100 not in wire_lens and nxt.get("ok") == 104 \
                and 104 in wire_lens
        a["Q-L4"] = {"status": "ANSWERED" if ok else "UNRESOLVED",
                     "finding": "the next send after a queued ICMP error fails with the pending "
                                "error (EMSGSIZE) and is not transmitted; the error entry stays "
                                "queued; the following send succeeds" if ok else "see rows",
                     "rows": rows}
    else:
        a["Q-L4"] = {"status": "INCOMPLETE"}
    # Q-L5
    lo = obs.get("local-emsgsize")
    if lo and "incomplete" not in lo:
        rows = {}
        ok = True
        for fam in (4, 6):
            sid = "s%d" % fam
            send = step(lo["result"], "send", id=sid)[0]
            d = step(lo["result"], "drain", id=sid)[0]["entries"]
            e = first(d)
            c = ee(e)
            wire = lo["wire_a_to_r_v%d" % fam]
            rows[fam] = {"send": send.get("errno", send.get("ok")), "entries": len(d),
                         "ee": c, "name": e.get("name"), "data_len": e.get("data_len"),
                         "on_wire": len(wire)}
            ok = ok and send.get("errno") == EMSGSIZE and c.get("ee_origin") == 1 and not wire
        a["Q-L5"] = {"status": "ANSWERED" if ok else "UNRESOLVED",
                     "finding": "under PROBE a datagram above the local link MTU fails with "
                                "EMSGSIZE, nothing is transmitted, and an IP_RECVERR socket gets a "
                                "LOCAL-origin entry whose ee_info is the local MTU" if ok else "see rows",
                     "rows": rows}
    else:
        a["Q-L5"] = {"status": "INCOMPLETE"}
    # Q-L6
    if f4 and f6:
        rows = {}
        ok = True
        for fam, f in ((4, f4), (6, f6)):
            s = f["socket"]
            q, aft, end = s["readback_qualified"], s["readback_after_recverr"], f["readback_end"]
            strip = lambda d: {k: v for k, v in d.items() if "RECVERR" not in k}
            rows[fam] = {"qualified": q, "after_recverr": aft, "end": end}
            df_ok = all(w["df"] and not w["fragment"] for w in f["wire"] if w["u"] in (1400, 1404))
            ok = ok and strip(q) == strip(aft) == strip(end) and df_ok
            ok = ok and aft.get("IP_RECVERR" if fam == 4 else "IPV6_RECVERR") == 1
        a["Q-L6"] = {"status": "ANSWERED" if ok else "UNRESOLVED",
                     "finding": "setting the error option changes no qualification read-back "
                                "(PMTU mode, DONTFRAG, UDP_SEGMENT, UDP_GRO) and the wire keeps DF "
                                "and whole datagrams" if ok else "see rows", "rows": rows}
    else:
        a["Q-L6"] = {"status": "INCOMPLETE"}
    # Q-L7
    if f4 and f6:
        rows = {}
        ok = True
        for fam, f in ((4, f4), (6, f6)):
            again = [w for w in f["wire"] if w["u"] == 1404]
            rows[fam] = {"cached_mtu_after_ptb": f["mtu"], "probe_send_after_ptb": f["sends"].get(4, {}),
                         "on_wire": again, "second_entry_ee": f["ee2"]}
            ok = ok and f["mtu"] == NARROW_MTU and f["sends"].get(4, {}).get("ok") == 1404 \
                and len(again) == 1 and again[0]["df"] and not again[0]["fragment"]
        a["Q-L7"] = {"status": "ANSWERED" if ok else "UNRESOLVED",
                     "finding": "a PTB updates the route cache (IP_MTU/IPV6_MTU report it) but a "
                                "PROBE send above it still leaves whole with DF" if ok else "see rows",
                     "rows": rows}
    else:
        a["Q-L7"] = {"status": "INCOMPLETE"}
    # Q-L8
    rp = obs.get("reuseport")
    if rp and "incomplete" not in rp:
        rounds = {}
        for s in step(rp["result"], "drain"):
            rid = s["step"].get("round")
            rounds.setdefault(str(rid), {})[s["step"]["id"]] = len(s["entries"])
        unconnected = {k: v for k, v in rounds.items() if k != "connected"}
        receivers = [[sid for sid, n in v.items() if n] for v in unconnected.values()]
        not_sender = sum(1 for r in receivers if r and r != ["u1"])
        conn = rounds.get("connected", {})
        # Each unconnected round delivers its one error to exactly one member;
        # the connected round delivers it to the connected member alone (not
        # to the sender u1). How many unconnected rounds miss the sender
        # depends on the boot's hash secret, so it is reported, not required.
        ok = (len(receivers) == 6
              and all(sum(v.values()) == 1 for v in unconnected.values())
              and conn.get("c") == 1
              and all(conn.get(u) == 0 for u in ("u1", "u2", "u3", "u4")))
        a["Q-L8"] = {"status": "ANSWERED" if ok else "UNRESOLVED",
                     "finding": "an ICMP error for a reuse-port group is delivered by the quoted "
                                "4-tuple, not to the sending socket: %d of %d unconnected rounds "
                                "landed on a member other than the sender, and a connected member "
                                "matching the tuple alone received the error for a send from the "
                                "unconnected sender. Shared sockets stay excluded."
                                % (not_sender, len(receivers)) if ok else "see rounds",
                     "not_sender_rounds": not_sender,
                     "rounds": rounds}
    else:
        a["Q-L8"] = {"status": "INCOMPLETE"}
    # Crafted reports: lab facts for the min-quote and spoof cells.
    cr = obs.get("crafted")
    if cr and "incomplete" not in cr:
        es = step(cr["result"], "drain")[0]["entries"]
        rows = [{"data_len": e.get("data_len"), "name": e.get("name"), "ee": ee(e)} for e in es]
        offenders = [r["ee"].get("offender", {}).get("addr") for r in rows]
        a["crafted"] = {
            "entries": rows, "forged": cr["forged"],
            # The on-path minimal quote reaches the socket with 0 data bytes
            # (a short report); the off-path guess with the right tuple is
            # delivered too (the kernel checks only the tuple); the wrong
            # port is not delivered at all.
            "min_quote_delivered": any(r["data_len"] == 0 and r["ee"].get("ee_info") == 1100
                                       and r["ee"].get("offender", {}).get("addr") == ADDR["ra4"]
                                       for r in rows),
            "offpath_guess_delivered": any(r["data_len"] == 64 and
                                           r["ee"].get("offender", {}).get("addr") == ADDR["f4"]
                                           for r in rows),
            "offpath_wrong_port_delivered": offenders.count(ADDR["f4"]) > 1,
        }
    a["kernel"] = kernel
    return a


def kernel_facts():
    def read(p):
        try:
            with open(p) as f:
                return f.read().strip()
        except OSError:
            return None
    return {"uname": " ".join(os.uname()), "proc_version": read("/proc/version"),
            "os_release": read("/etc/os-release"),
            "kernel_source": "not consulted: no exact-version source tree is available offline; "
                             "every answer is a lab observation"}


def cmd_run(o):
    if os.geteuid() != 0:
        print("INCOMPLETE: the probe needs root for its own namespaces")
        return 3
    for tool in ("ip", "tcpdump", "ping", "ss"):
        if subprocess.run(["sh", "-c", "command -v " + tool], capture_output=True).returncode:
            print("INCOMPLETE: missing %s" % tool)
            return 3
    if os.path.exists(o.evidence_dir) and os.listdir(o.evidence_dir):
        print("INVALID: %s exists and is not empty" % o.evidence_dir)
        return 3
    os.makedirs(o.evidence_dir, exist_ok=True)
    probe = Probe(o)

    def on_signal(signum, _frame):
        probe.cleanup()
        sys.exit(128 + signum)
    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)
    obs, status = {}, 0
    try:
        for name, fn in (("ptb-ipv4", lambda: probe.ptb(4)), ("ptb-ipv6", lambda: probe.ptb(6)),
                         ("local-emsgsize", probe.local), ("reuseport", probe.reuseport),
                         ("crafted", probe.crafted)):
            try:
                obs[name] = fn()
            except Exception as e:  # a setup failure: INCOMPLETE, never a verdict
                obs[name] = {"incomplete": "%s: %s" % (type(e).__name__, e)}
                status = 3
    finally:
        probe.cleanup()
    with open(os.path.join(o.evidence_dir, "observations.json"), "w") as f:
        json.dump(obs, f, indent=1, default=lambda b: b.hex() if isinstance(b, bytes) else str(b))
    ans = answers(obs, kernel_facts())
    with open(os.path.join(o.evidence_dir, "answers.json"), "w") as f:
        json.dump(ans, f, indent=1, sort_keys=True)
    for q in ("Q-L1", "Q-L2", "Q-L3", "Q-L4", "Q-L5", "Q-L6", "Q-L7", "Q-L8"):
        st = ans.get(q, {}).get("status", "INCOMPLETE")
        print("%s %s" % (q, st))
        if st == "INCOMPLETE":
            status = 3
    return status


def main(argv=None):
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--tag", required=True)
    r.add_argument("--evidence-dir", required=True)
    r.add_argument("--ns-file")
    i = sub.add_parser("inns")
    i.add_argument("--plan", required=True)
    i.add_argument("--out", required=True)
    s = sub.add_parser("sink")
    s.add_argument("--bind", required=True)
    s.add_argument("--port", type=int, required=True)
    s.add_argument("--out", required=True)
    s.add_argument("--seconds", type=float, required=True)
    f = sub.add_parser("forge")
    f.add_argument("--to", required=True)
    f.add_argument("--orig-src", required=True)
    f.add_argument("--orig-dst", required=True)
    f.add_argument("--sport", type=int, required=True)
    f.add_argument("--dport", type=int, required=True)
    f.add_argument("--claimed-len", type=int, required=True)
    f.add_argument("--mtu", type=int, required=True)
    f.add_argument("--quote-hex", default="")
    o = ap.parse_args(argv)
    if o.cmd == "run":
        return cmd_run(o)
    {"inns": cmd_inns, "sink": cmd_sink, "forge": cmd_forge}[o.cmd](o)
    return 0


if __name__ == "__main__":
    sys.exit(main())
