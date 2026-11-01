#!/usr/bin/env python3
# Copyright (c) 2026 Vadim Smirnov (doing business as WireSock). All rights reserved.
# SPDX-License-Identifier: BSD-3-Clause
"""DPLPMTUD Task 5 C-host conformance: the scenario driver and the
independent decoder.

Started by task5_ffi_conformance.sh, which owns the namespaces, the exact
candidate build and the cleanup. This driver runs two independent
task5-ffi-host processes (one per namespace, each with its own qualified
UDP socket and TUN), drives inner applications through the TUNs, captures
at the receiving side, and decides every row from the hosts' JSON logs,
the captures and the inner applications' own observations -- never from a
library-internal value. Unavailable is recorded as unavailable, not PASS.

Subcommands run inside namespaces too (app-send, app-recv, app-df, prime,
control); `run` is the orchestrator.
"""
import hashlib
import json
import os
import socket
import struct
import subprocess
import sys
import time

# ------------------------------------------------------------------ inner apps

# Linux values; Python's socket module does not export them.
IP_MTU_DISCOVER = 10
IP_PMTUDISC_DONT = 0
IP_PMTUDISC_DO = 2
IPV6_MTU_DISCOVER = 23
IPV6_PMTUDISC_DO = 2


def cmd_app_send(opts):
    """Send `count` UDP datagrams of `size` payload bytes to dst:port."""
    fam = socket.AF_INET6 if ":" in opts["--dst"] else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_DGRAM)
    if fam == socket.AF_INET:
        mode = IP_PMTUDISC_DO if opts.get("--df", "1") == "1" else IP_PMTUDISC_DONT
        s.setsockopt(socket.IPPROTO_IP, IP_MTU_DISCOVER, mode)
    if "--src" in opts:
        s.bind((opts["--src"], 0))
    size, count = int(opts["--size"]), int(opts.get("--count", "1"))
    gap = float(opts.get("--gap", "0.05"))
    sent, errors = 0, []
    payload = bytes((i * 7) & 0xFF for i in range(size))
    for _ in range(count):
        try:
            s.sendto(payload, (opts["--dst"], int(opts["--port"])))
            sent += 1
        except OSError as e:
            errors.append(e.errno)
        time.sleep(gap)
    print(json.dumps({"sent": sent, "errors": errors, "size": size,
                      "sha256": hashlib.sha256(payload).hexdigest()}))


def cmd_app_recv(opts):
    """Receive for `seconds`; report sizes and payload hashes."""
    fam = socket.AF_INET6 if ":" in opts["--bind"] else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_DGRAM)
    s.bind((opts["--bind"], int(opts["--port"])))
    s.settimeout(0.2)
    end = time.time() + float(opts["--seconds"])
    got = []
    while time.time() < end:
        try:
            data, src = s.recvfrom(65535)
        except socket.timeout:
            continue
        got.append({"len": len(data), "sha256": hashlib.sha256(data).hexdigest()})
    print(json.dumps({"received": got}))


IP_RECVERR = 11
IPV6_RECVERR = 25


def cmd_app_df(opts):
    """The originating inner stack: a DF=1 send over the inner MPS, then the
    socket's error queue -- the ICMP fragmentation-needed the host injected
    into its TUN, as the kernel delivered it to this socket."""
    fam = socket.AF_INET6 if ":" in opts["--dst"] else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_DGRAM)
    if fam == socket.AF_INET:
        s.setsockopt(socket.IPPROTO_IP, IP_MTU_DISCOVER, IP_PMTUDISC_DO)
        s.setsockopt(socket.IPPROTO_IP, IP_RECVERR, 1)
    else:
        s.setsockopt(socket.IPPROTO_IPV6, IPV6_RECVERR, 1)
    s.bind((opts["--src"], 0))
    size = int(opts["--size"])
    out = {"size": size, "send_errno": None, "errqueue": []}
    try:
        s.sendto(b"\x5a" * size, (opts["--dst"], int(opts["--port"])))
    except OSError as e:
        out["send_errno"] = e.errno
    end = time.time() + float(opts.get("--wait", "3"))
    while time.time() < end:
        try:
            data, anc, flags, addr = s.recvmsg(2048, 512, socket.MSG_ERRQUEUE | socket.MSG_DONTWAIT)
        except BlockingIOError:
            time.sleep(0.05)
            continue
        for level, kind, payload in anc:
            if len(payload) >= 16:
                ee_errno, origin, etype, ecode, _pad, info, _data = struct.unpack("=IBBBBII", payload[:16])
                out["errqueue"].append({"errno": ee_errno, "origin": origin, "type": etype,
                                        "code": ecode, "info": info})
        break
    print(json.dumps(out))


def cmd_prime(opts):
    """A DF datagram through the bottleneck: the router's ICMP primes the cache."""
    fam = socket.AF_INET6 if ":" in opts["--dst"] else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_DGRAM)
    if fam == socket.AF_INET:
        s.setsockopt(socket.IPPROTO_IP, IP_MTU_DISCOVER, IP_PMTUDISC_DO)
    else:
        s.setsockopt(socket.IPPROTO_IPV6, IPV6_MTU_DISCOVER, IPV6_PMTUDISC_DO)  # IPV6_MTU_DISCOVER = DO
    res = []
    for _ in range(3):
        try:
            s.sendto(b"\x00" * int(opts["--size"]), (opts["--dst"], int(opts["--port"])))
            res.append("sent")
        except OSError as e:
            res.append(e.errno)
        time.sleep(0.3)
    print(json.dumps({"prime": res}))


def cmd_control(opts):
    """A PMTUDISC_DO send of `size`: refused locally while the cache is stale."""
    fam = socket.AF_INET6 if ":" in opts["--dst"] else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_DGRAM)
    if fam == socket.AF_INET:
        s.setsockopt(socket.IPPROTO_IP, IP_MTU_DISCOVER, IP_PMTUDISC_DO)
    else:
        s.setsockopt(socket.IPPROTO_IPV6, IPV6_MTU_DISCOVER, IPV6_PMTUDISC_DO)
    try:
        s.sendto(b"\x00" * int(opts["--size"]), (opts["--dst"], int(opts["--port"])))
        print(json.dumps({"result": "sent"}))
    except OSError as e:
        print(json.dumps({"result": "emsgsize" if e.errno == 90 else e.errno}))


# ------------------------------------------------------------------ decoding


def pcap_frames(path):
    try:
        f = open(path, "rb")
    except OSError:
        return
    with f:
        head = f.read(24)
        if len(head) < 24:
            return
        magic = struct.unpack("<I", head[:4])[0]
        e = "<" if magic in (0xA1B2C3D4, 0xA1B23C4D) else ">"
        link = struct.unpack(e + "I", head[20:24])[0]
        while True:
            rec = f.read(16)
            if len(rec) < 16:
                return
            incl = struct.unpack(e + "IIII", rec)[2]
            yield link, f.read(incl)


def decode(link, frame):
    """(family, src_port, dst_port, udp_payload_len, is_fragment) or None."""
    if link == 1:
        if len(frame) < 14:
            return None
        et, ip = struct.unpack("!H", frame[12:14])[0], frame[14:]
    elif link == 113:
        et, ip = struct.unpack("!H", frame[14:16])[0], frame[16:]
    else:
        return None
    if et == 0x0800 and len(ip) >= 20:
        ihl = (ip[0] & 0xF) * 4
        frag = struct.unpack("!H", ip[6:8])[0]
        fragment = bool(frag & 0x2000) or (frag & 0x1FFF) != 0
        if ip[9] != 17 or fragment:
            return ("ipv4", None, None, None, fragment)
        sp, dp, ulen = struct.unpack("!HHH", ip[ihl:ihl + 6])
        return ("ipv4", sp, dp, ulen - 8, False)
    if et == 0x86DD and len(ip) >= 48:
        nh = ip[6]
        if nh == 44:
            return ("ipv6", None, None, None, True)
        if nh != 17:
            return ("ipv6", None, None, None, False)
        sp, dp, ulen = struct.unpack("!HHH", ip[40:46])
        return ("ipv6", sp, dp, ulen - 8, False)
    return None


def log_lines(path):
    out = []
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if line.startswith("{"):
                    try:
                        out.append(json.loads(line))
                    except ValueError:
                        pass
    except OSError:
        pass
    return out


def statuses(lines):
    return [l["status"] for l in lines if "status" in l]


def sends(lines, result="sent"):
    return [l for l in lines if "send" in l and l.get("result") == result]


# ------------------------------------------------------------------ orchestration


class Lab:
    def __init__(self, ev, host, nsa, nsr, nsb, here):
        self.ev, self.host, self.nsa, self.nsr, self.nsb = ev, host, nsa, nsr, nsb
        self.here = here
        self.results = open(os.path.join(ev, "results.jsonl"), "a")
        self.procs = []

    def row(self, rid, ok, **details):
        result = {True: "PASS", False: "FAILED", None: "UNAVAILABLE"}[None if ok is None else bool(ok)]
        rec = {"row": rid, "result": result}
        rec.update(details)
        self.results.write(json.dumps(rec) + "\n")
        self.results.flush()
        print("ROW", json.dumps(rec), flush=True)

    def ns(self, ns, *cmd, check=False, out=None, timeout=60):
        full = ["ip", "netns", "exec", ns] + list(cmd)
        r = subprocess.run(full, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           timeout=timeout, text=True)
        if out:
            with open(out, "w") as f:
                f.write(r.stdout)
        if check and r.returncode != 0:
            raise RuntimeError(f"{full}: {r.returncode}: {r.stdout[-400:]}")
        return r

    def app(self, ns, *args, timeout=60):
        r = self.ns(ns, "python3", os.path.join(self.here, "task5_ffi_conformance.py"),
                    *args, timeout=timeout)
        for line in reversed(r.stdout.splitlines()):
            if line.startswith("{"):
                return json.loads(line)
        return {"error": r.stdout[-300:]}

    def bg(self, ns, *cmd, log=None):
        f = open(log, "w") if log else subprocess.DEVNULL
        p = subprocess.Popen(["ip", "netns", "exec", ns] + list(cmd), stdout=f,
                             stderr=subprocess.STDOUT)
        self.procs.append(p)
        return p

    def keys(self):
        out = subprocess.run([self.host, "--genkey"], stdout=subprocess.PIPE, text=True,
                             check=True).stdout.split()
        return out[0], out[1]

    def start_pair(self, name, fam=4, policy=1, connected=0, s4=0, extra_a=(), extra_b=(),
                   duration=60000, capture=None):
        d = os.path.join(self.ev, name)
        os.makedirs(d, exist_ok=True)
        self.cap = None
        if capture:
            # Started first, so the hosts' first datagrams are captured.
            self.cap = self.capture(self.nsb, os.path.join(d, "b-eth0.pcap"), capture)
            time.sleep(2)
        (ka, pa), (kb, pb) = self.keys(), self.keys()
        if fam == 4:
            la, lb = "10.241.1.1:51820", "10.241.2.2:51821"
        else:
            la, lb = "[fd41:5:1::1]:51820", "[fd41:5:2::2]:51821"
        hosts = {}
        for side, ns, me, peer, key, pkey, idx, tun, i4, i6, extra in (
                ("a", self.nsa, la, lb, ka, pb, 1, "tuna", "10.77.0.1", "fd77::1", extra_a),
                ("b", self.nsb, lb, la, kb, pa, 2, "tunb", "10.77.0.2", "fd77::2", extra_b)):
            ctl = os.path.join(d, f"{side}.ctl")
            if os.path.exists(ctl):
                os.unlink(ctl)
            os.mkfifo(ctl)
            log = os.path.join(d, f"{side}.jsonl")
            args = [self.host, "--family", str(fam), "--listen", me, "--peer", peer,
                    "--key", key, "--peer-key", pkey, "--index", str(idx),
                    "--policy", str(policy), "--connected", str(connected), "--s4", str(s4),
                    "--ifname", "eth0", "--tun", tun, "--inner4", i4, "--inner6", i6,
                    "--ctl", ctl, "--log", log, "--duration-ms", str(duration)] + list(extra)
            p = self.bg(ns, *args, log=os.path.join(d, f"{side}.stderr"))
            hosts[side] = {"proc": p, "ctl": ctl, "log": log, "ns": ns, "tun": tun,
                           "inner4": i4, "inner6": i6}
        setup = open(os.path.join(d, "tun-setup.txt"), "w")
        for side in ("a", "b"):
            h = hosts[side]
            n = h["ns"]
            # The host creates its TUN; wait for it (or for the host to exit).
            for _ in range(50):
                if self.ns(n, "ip", "link", "show", h["tun"]).returncode == 0 or h["proc"].poll() is not None:
                    break
                time.sleep(0.1)
            # Feedback is injected with the host's own tunnel address as its
            # source (R3): Linux drops such a packet as a martian unless the
            # interface accepts local sources. Namespace-local settings.
            for cmd in (["sysctl", "-q", "-w", f"net.ipv4.conf.{h['tun']}.accept_local=1",
                         f"net.ipv4.conf.{h['tun']}.rp_filter=0", "net.ipv4.conf.all.rp_filter=0"],
                        ["ip", "link", "set", h["tun"], "up"],
                        ["ip", "addr", "add", h["inner4"] + "/24", "dev", h["tun"]],
                        ["ip", "-6", "addr", "add", h["inner6"] + "/64", "dev", h["tun"], "nodad"]):
                r = self.ns(n, *cmd)
                setup.write(f"{side}: {' '.join(cmd)} -> {r.returncode} {r.stdout.strip()}\n")
                if r.returncode != 0 and h["proc"].poll() is None:
                    # A running host whose interface could not be set up
                    # makes every row of this pair meaningless: incomplete.
                    setup.close()
                    raise RuntimeError(f"INCOMPLETE: {side}: {' '.join(cmd)}: {r.stdout.strip()}")
            setup.write(self.ns(n, "ip", "addr", "show", "dev", h["tun"]).stdout)
        setup.close()
        time.sleep(0.5)
        return d, hosts

    def ctl(self, h, line):
        """One control line; a host that already exited has no reader."""
        try:
            fd = os.open(h["ctl"], os.O_WRONLY | os.O_NONBLOCK)
        except OSError:
            return False
        try:
            os.write(fd, (line + "\n").encode())
        finally:
            os.close(fd)
        return True

    def stop(self, hosts):
        for h in hosts.values():
            try:
                self.ctl(h, "quit")
            except OSError:
                pass
        for h in hosts.values():
            try:
                h["proc"].wait(timeout=10)
            except subprocess.TimeoutExpired:
                h["proc"].kill()

    def wait(self, h, pred, seconds):
        end = time.time() + seconds
        while time.time() < end:
            if pred(log_lines(h["log"])):
                return True
            time.sleep(0.5)
        return False

    def capture(self, ns, path, filt):
        return self.bg(ns, "tcpdump", "-i", "eth0", "-n", "-s", "0", "-U", "-w", path, filt,
                       log=path + ".txt")


def app_json(path):
    try:
        with open(path) as f:
            return json.loads(f.read().strip().splitlines()[-1])
    except (OSError, ValueError, IndexError):
        return {}


def confirmed(lines, at_least=1):
    return any(s.get("confirmed", 0) >= at_least for s in statuses(lines))


def last_status(lines):
    st = statuses(lines)
    return st[-1] if st else {}


def whole_datagrams(pcap, port, logs):
    """Every captured UDP datagram on the tunnel port is whole (no IP
    fragment) and every one of the sending host's 'sent' lengths was seen."""
    seen, fragments = [], 0
    for link, frame in pcap_frames(pcap):
        d = decode(link, frame)
        if not d:
            continue
        if d[4]:
            fragments += 1
        elif d[1] == port or d[2] == port:
            seen.append(d[3])
    sent = [l["len"] for l in sends(logs)]
    missing = [u for u in set(sent) if u not in seen]
    return fragments == 0 and not missing and len(seen) > 0, {
        "captured": len(seen), "fragments": fragments, "sent_lengths": sorted(set(sent)),
        "missing": missing, "max_captured": max(seen) if seen else 0}


def scenario_basic(lab, name, fam, connected, s4=0, policy=1):
    """Confirm, exchange inner traffic, capture: the core of every family/mode."""
    d, hosts = lab.start_pair(name, fam=fam, policy=policy, connected=connected, s4=s4,
                              capture="udp port 51821 or (ip[6:2] & 0x3fff != 0) or (ip6 and ip6[6] == 44)")
    a, b = hosts["a"], hosts["b"]
    pcap = os.path.join(d, "b-eth0.pcap")
    cap = lab.cap
    rx = lab.bg(lab.nsb, "python3", os.path.join(lab.here, "task5_ffi_conformance.py"), "app-recv",
                "--bind", "10.77.0.2", "--port", "7000", "--seconds", "25",
                log=os.path.join(d, "b-app.json"))
    send = lab.app(lab.nsa, "app-send", "--dst", "10.77.0.2", "--port", "7000", "--size", "200",
                   "--count", "40", "--gap", "0.25", "--src", "10.77.0.1", timeout=60)
    ok = lab.wait(a, lambda l: confirmed(l), 30)
    rx.wait(timeout=40)
    time.sleep(1)
    cap.terminate()
    cap.wait()
    lab.stop(hosts)
    la, lb = log_lines(a["log"]), log_lines(b["log"])
    got = app_json(os.path.join(d, "b-app.json")).get("received", [])
    want = send.get("sha256")
    delivered = sum(1 for g in got if g["sha256"] == want and g["len"] == 200)
    return d, la, lb, ok, delivered, send, pcap


def run(opts):
    ev = opts["--evidence"]
    only = opts.get("--only")

    def sel(*names):
        return not only or only in names

    lab = Lab(ev, opts["--host"], opts["--nsa"], opts["--nsr"], opts["--nsb"],
              os.path.dirname(os.path.abspath(__file__)))

    if sel("refusals"):
        # R02/R03: refusals of an incomplete host or an unqualified transport.
        for rid, extra, want in (("R02_missing_host_features_refused", ["--host-features", "3"], -10),
                                 ("R03_unqualified_transport_refused", ["--qualify", "0"], -5)):
            d, hosts = lab.start_pair(rid, extra_a=extra, duration=3000)
            time.sleep(3.5)
            lab.stop(hosts)
            la = log_lines(hosts["a"]["log"])
            create = [l["create"] for l in la if "create" in l]
            qual = [l["qualification"] for l in la if "qualification" in l]
            lab.row(rid, create == [want], create=create, qualification=qual)

    if sel("R01"):
        # R01: a legacy (disabled-policy) pair exchanges through the old API.
        d, hosts = lab.start_pair("R01_legacy", policy=0, duration=20000)
        rx = lab.bg(lab.nsb, "python3", os.path.join(lab.here, "task5_ffi_conformance.py"), "app-recv",
                    "--bind", "10.77.0.2", "--port", "7000", "--seconds", "12",
                    log=os.path.join(d, "b-app.json"))
        send = lab.app(lab.nsa, "app-send", "--dst", "10.77.0.2", "--port", "7000", "--size", "200",
                       "--count", "20", "--gap", "0.3", "--src", "10.77.0.1")
        rx.wait(timeout=30)
        lab.stop(hosts)
        got = app_json(os.path.join(d, "b-app.json")).get("received", [])
        create = [l["create"] for l in log_lines(hosts["a"]["log"]) if "create" in l]
        lab.row("R01_legacy_unattached_exchange", create == [1] and len(got) > 0, create=create,
                delivered=len(got))

    if sel("core"):
        # Core rows, IPv4 unconnected.
        d, la, lb, ok, delivered, send, pcap = scenario_basic(lab, "R05_v4_unconnected", 4, 0)
        st = last_status(la)
        q = [l["qualification"] for l in la if "qualification" in l]
        lab.row("R04_qualification_readback_v4", bool(q) and q[0]["bits"] == 31 and q[0]["pmtudisc_probe"] == 1
                and q[0]["udp_segment"] == 0 and q[0]["udp_gro"] == 0, qualification=q[:1])
        lab.row("R05_v4_unconnected_confirm_and_exchange", ok and delivered > 0, status=st,
                delivered=delivered, app=send)
        w, info = whole_datagrams(pcap, 51821, la)
        lab.row("R06_v4_one_whole_datagram_no_fragments", w, **info)
        ex = [l["legacy_ex_refused"] for l in la if "legacy_ex_refused" in l]
        lab.row("R21_ex_refused_while_attached", ex == [{"op": 2, "size": 20, "info_written": 0}], seen=ex)

    if sel("modes"):
        # IPv4 connected, IPv6 unconnected and connected.
        for rid, fam, conn in (("R17_v4_connected", 4, 1), ("R18_v6_unconnected", 6, 0),
                               ("R19_v6_connected", 6, 1)):
            d, la, lb, ok, delivered, send, pcap = scenario_basic(lab, rid, fam, conn)
            w, info = whole_datagrams(pcap, 51821, la)
            q = [l["qualification"] for l in la if "qualification" in l]
            lab.row(rid + "_confirm_exchange_whole", ok and delivered > 0 and w,
                    status=last_status(la), delivered=delivered, qualification=q[:1], **info)
            if fam == 6 and conn == 0:
                lab.row("R04_qualification_readback_v6", bool(q) and q[0]["bits"] == 31 and q[0]["dontfrag"] == 1,
                        qualification=q[:1])

    if sel("awg"):
        # AWG S4 profile: the captured U includes the fixed prefix.
        d, la, lb, ok, delivered, send, pcap = scenario_basic(lab, "R20_awg_s4", 4, 0, s4=64)
        w, info = whole_datagrams(pcap, 51821, la)
        probes = [l for l in la if l.get("call") == "poll" and l.get("kind") == 1 and l.get("flags", 0) & 64]
        lab.row("R20_awg_s4_cap_arithmetic", ok and delivered > 0 and w and all(p["len"] <= 1472 for p in probes),
                status=last_status(la), probes=sorted({p["len"] for p in probes}), **info)

    if sel("required"):
        # Required mode: data both ways only after each direction's readiness.
        d, hosts = lab.start_pair("R16_required", policy=2, duration=45000)
        a, b = hosts["a"], hosts["b"]
        rxb = lab.bg(lab.nsb, "python3", os.path.join(lab.here, "task5_ffi_conformance.py"), "app-recv",
                     "--bind", "10.77.0.2", "--port", "7000", "--seconds", "30", log=os.path.join(d, "b-app.json"))
        rxa = lab.bg(lab.nsa, "python3", os.path.join(lab.here, "task5_ffi_conformance.py"), "app-recv",
                     "--bind", "10.77.0.1", "--port", "7001", "--seconds", "30", log=os.path.join(d, "a-app.json"))
        lab.app(lab.nsa, "app-send", "--dst", "10.77.0.2", "--port", "7000", "--size", "300", "--count", "60",
                "--gap", "0.25", "--src", "10.77.0.1", timeout=60)
        lab.app(lab.nsb, "app-send", "--dst", "10.77.0.1", "--port", "7001", "--size", "300", "--count", "40",
                "--gap", "0.25", "--src", "10.77.0.2", timeout=60)
        rxa.wait(timeout=60)
        rxb.wait(timeout=60)
        lab.stop(hosts)
        la, lb = log_lines(a["log"]), log_lines(b["log"])
        gb = app_json(os.path.join(d, "b-app.json")).get("received", [])
        ga = app_json(os.path.join(d, "a-app.json")).get("received", [])
        blocked = sum(1 for l in la if l.get("call") == "write" and l.get("ret") == 2 and l.get("consumed") == 0)
        lab.row("R16_required_mode_exchange_after_readiness", confirmed(la) and confirmed(lb) and bool(gb) and bool(ga),
                a_to_b=len(gb), b_to_a=len(ga), blocked_writes_retained=blocked,
                a_status=last_status(la), b_status=last_status(lb))

    if sel("deadline"):
        # R23: every attached host here wakes only at deadlines the library
        # advertised, on socket/TUN/control events and on its held outputs'
        # own deadlines -- no periodic poll or status. Both directions of
        # the real path drop everything for the first 2 s (blackhole routes
        # in the lab's own router namespace), so the first initiation each
        # host sends is lost. A host shows the contract when its WireGuard
        # retransmission comes from a poll, the last sleep before it
        # targeted the deadline the library advertised, and the only wake in
        # between was that deadline (a peer's datagram arriving first can
        # pre-empt one host, never both). Loss: real kernel drop. Clock: real.
        holes = ("10.241.2.2/32", "10.241.1.1/32")
        for hole in holes:
            lab.ns(lab.nsr, "ip", "route", "add", "blackhole", hole, check=True)
        try:
            d, hosts = lab.start_pair("R23_deadline_only", duration=25000)
            # No kernel IPv6 traffic (router solicitations, MLD) on the TUNs
            # after setup: a TUN read is an event wake.
            for h in hosts.values():
                lab.ns(h["ns"], "sysctl", "-q", "-w", f"net.ipv6.conf.{h['tun']}.disable_ipv6=1",
                       check=True)
            rx = lab.bg(lab.nsb, "python3", os.path.join(lab.here, "task5_ffi_conformance.py"),
                        "app-recv", "--bind", "10.77.0.2", "--port", "7000", "--seconds", "18",
                        log=os.path.join(d, "b-app.json"))
            send = lab.app(lab.nsa, "app-send", "--dst", "10.77.0.2", "--port", "7000",
                           "--size", "200", "--count", "1", "--gap", "0", "--src", "10.77.0.1")
            time.sleep(2)
        finally:
            for hole in holes:
                lab.ns(lab.nsr, "ip", "route", "del", "blackhole", hole)
        rx.wait(timeout=30)
        lab.stop(hosts)

        def retransmission(lines):
            idx = [i for i, l in enumerate(lines) if l.get("send") is not None
                   and l.get("len") == 148 and l.get("result") == "sent"]
            out = {"initiation_times": [lines[i]["t"] for i in idx][:4]}
            if len(idx) < 2:
                return False, out
            first, retry = idx[0], idx[1]
            calls = [l for l in lines[first:retry] if "call" in l and l.get("len") == 148]
            sleeps = [l for l in lines[first:retry] if "sleep" in l]
            plan = sleeps[-1] if sleeps else None
            t0, t1 = lines[first]["t"], lines[retry]["t"]
            out.update(gap_ms=t1 - t0, produced_by=calls[-1].get("call") if calls else None,
                       wakes_between=[l["woke"] for l in lines[first:retry] if "woke" in l],
                       wake_plan=plan)
            ok = (5000 <= t1 - t0 <= 5600 and out["produced_by"] == "poll"
                  and out["wakes_between"] == ["deadline"] and plan is not None
                  and plan["advertised"] != 0 and plan["until"] == plan["advertised"]
                  and plan["advertised"] <= t1 <= plan["advertised"] + 200)
            return ok, out

        la, lb = log_lines(hosts["a"]["log"]), log_lines(hosts["b"]["log"])
        sched = [l.get("schedule") for l in la + lb if "create" in l]
        oka, ra = retransmission(la)
        okb, rb = retransmission(lb)
        got = app_json(os.path.join(d, "b-app.json")).get("received", [])
        delivered = len(got) == 1 and got[0]["sha256"] == send.get("sha256")
        lab.row("R23_deadline_only_host_retries_lost_initiation",
                sched == ["deadline", "deadline"] and (oka or okb) and delivered,
                schedule=sched, a=dict(ra, shows_contract=oka), b=dict(rb, shows_contract=okb),
                delivered=len(got), loss="real: router blackhole routes both ways for 2 s",
                clock="real")

    if sel("feature"):
        # The feature run: stale cache, DF feedback, DF=0 fragments, inner IPv6,
        # socket replacement, roam and forgery -- one IPv4 unconnected pair.
        lab.ns(lab.nsr, "ip", "link", "set", "rb", "mtu", "1280")
        rxp = lab.bg(lab.nsb, "python3", os.path.join(lab.here, "task5_ffi_conformance.py"), "app-recv",
                     "--bind", "10.241.2.2", "--port", "38999", "--seconds", "3", log=os.path.join(ev, "prime-sink.json"))
        time.sleep(0.5)
        prime = lab.app(lab.nsa, "prime", "--dst", "10.241.2.2", "--port", "38999", "--size", "1400")
        rxp.wait(timeout=10)
        primed = lab.ns(lab.nsa, "ip", "route", "get", "10.241.2.2").stdout
        lab.ns(lab.nsr, "ip", "link", "set", "rb", "mtu", "1500")
        stale = lab.ns(lab.nsa, "ip", "route", "get", "10.241.2.2").stdout
        control = lab.app(lab.nsa, "control", "--dst", "10.241.2.2", "--port", "38999", "--size", "1400")
        d, hosts = lab.start_pair("FEAT_v4", duration=90000,
                                  capture="udp port 51821 or udp port 51999 or (ip[6:2] & 0x3fff != 0)")
        a, b = hosts["a"], hosts["b"]
        pcap = os.path.join(d, "b-eth0.pcap")
        cap = lab.cap
        lab.app(lab.nsa, "app-send", "--dst", "10.77.0.2", "--port", "7000", "--size", "100", "--count", "8",
                "--gap", "0.25", "--src", "10.77.0.1")
        reached = lab.wait(a, lambda l: confirmed(l, 1300), 40)
        still = lab.ns(lab.nsa, "ip", "route", "get", "10.241.2.2").stdout
        la = log_lines(a["log"])
        big = [l for l in sends(la) if l["len"] > 1252]
        lab.row("R07_v4_send_above_stale_cached_pmtu",
                "mtu 1280" in primed and "mtu 1280" in stale and control.get("result") == "emsgsize"
                and reached and bool(big),
                primed="mtu 1280" in primed, stale_after_restore="mtu 1280" in stale,
                control=control, prime=prime, sent_above_stale=sorted({l["len"] for l in big}),
                stale_during_run="mtu 1280" in still, status=last_status(la))
        # DF=1 over the inner MPS: the originating socket receives the feedback.
        lab.ctl(a, "limits 1200 1200 65507")
        time.sleep(0.5)
        df = lab.app(lab.nsa, "app-df", "--dst", "10.77.0.2", "--port", "7002", "--size", "1300",
                     "--src", "10.77.0.1", "--wait", "3")
        la = log_lines(a["log"])
        fb = [l for l in la if l.get("tun") == "feedback"]
        eq = df.get("errqueue", [])
        lab.row("R12_v4_df_feedback_reaches_source",
                bool(fb) and fb[-1]["written"] == fb[-1]["len"] and any(e["errno"] == 90 and e["info"] == 1168 for e in eq),
                injected=fb[-1:] if fb else [], app=df)
        # DF=0 over the inner MPS: encrypted fragments, reassembled by B's stack.
        rx = lab.bg(lab.nsb, "python3", os.path.join(lab.here, "task5_ffi_conformance.py"), "app-recv",
                    "--bind", "10.77.0.2", "--port", "7003", "--seconds", "6", log=os.path.join(d, "b-frag.json"))
        time.sleep(0.5)
        fr = lab.app(lab.nsa, "app-send", "--dst", "10.77.0.2", "--port", "7003", "--size", "1400",
                     "--count", "3", "--gap", "0.5", "--df", "0", "--src", "10.77.0.1")
        rx.wait(timeout=20)
        got = app_json(os.path.join(d, "b-frag.json")).get("received", [])
        la = log_lines(a["log"])
        frag_out = [l for l in la if l.get("kind") == 1 and l.get("flags", 0) & 256 and l.get("len", 0) <= 1200
                    and l.get("call") in ("write", "poll")]
        lab.row("R13_v4_df0_encrypted_fragments_delivered",
                any(g["len"] == 1400 and g["sha256"] == fr.get("sha256") for g in got) and len(frag_out) >= 2,
                reassembled=got, encrypted_fragment_outputs=len(frag_out))
        # Inner IPv6 below and at MPS 1280.
        lab.ctl(a, "limits 1300 1300 65507")
        time.sleep(0.3)
        lab.app(lab.nsa, "app-send", "--dst", "fd77::2", "--port", "7004", "--size", "100", "--count", "1",
                "--src", "fd77::1")
        time.sleep(1)
        la = log_lines(a["log"])
        unsupported = [l for l in la if l.get("call") == "write" and l.get("ret") == -13]
        lab.row("R14_inner_ipv6_unsupported_explicit", bool(unsupported), seen=unsupported[-1:] if unsupported else [])
        lab.ctl(a, "limits 65507 65507 65507")
        rx6 = lab.bg(lab.nsb, "python3", os.path.join(lab.here, "task5_ffi_conformance.py"), "app-recv",
                     "--bind", "fd77::2", "--port", "7005", "--seconds", "5", log=os.path.join(d, "b-v6.json"))
        time.sleep(0.5)
        v6 = lab.app(lab.nsa, "app-send", "--dst", "fd77::2", "--port", "7005", "--size", "1232", "--count", "3",
                     "--gap", "0.3", "--src", "fd77::1")
        rx6.wait(timeout=15)
        got6 = app_json(os.path.join(d, "b-v6.json")).get("received", [])
        lab.row("R15_inner_ipv6_supported_delivered", any(g["len"] == 1232 for g in got6),
                delivered=got6, status=last_status(log_lines(a["log"])))
        # Socket replacement at unchanged endpoint bytes: a new path generation.
        before = last_status(log_lines(a["log"]))
        lab.ctl(a, "replace-socket")
        time.sleep(1.5)
        la = log_lines(a["log"])
        pc = [l for l in la if "path_change" in l]
        after = last_status(la)
        lab.app(lab.nsa, "app-send", "--dst", "10.77.0.2", "--port", "7000", "--size", "100", "--count", "8",
                "--gap", "0.25", "--src", "10.77.0.1")
        reconf = lab.wait(a, lambda l: statuses(l) and statuses(l)[-1].get("path") == (pc[-1]["path_change"] if pc else -1)
                          and statuses(l)[-1].get("confirmed", 0) > 0, 30)
        lab.row("R09_v4_same_endpoint_socket_replacement_invalidates",
                bool(pc) and pc[-1]["ret"] == 0 and after.get("path") != before.get("path") and reconf,
                path_change=pc[-1:] if pc else [], before=before, after=after, reconfirmed=reconf)
        # Authenticated roam: B rebinds to a new port; A adopts on authentication.
        lab.ctl(b, "rebind 51999")
        time.sleep(0.5)
        lab.app(lab.nsb, "app-send", "--dst", "10.77.0.1", "--port", "7006", "--size", "100", "--count", "6",
                "--gap", "0.3", "--src", "10.77.0.2")
        time.sleep(2)
        la = log_lines(a["log"])
        adopted = [l for l in la if "adopted" in l]
        lab.row("R10_v4_authenticated_roam_adopts", any(":51999" in x.get("from", "") for x in adopted),
                adopted=adopted[-1:] if adopted else [])
        # Forged: unauthenticated bytes from another source adopt nothing.
        before = last_status(log_lines(a["log"]))
        lab.ns(lab.nsb, "python3", "-c",
               "import socket;s=socket.socket();s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);"
               "s.bind(('10.241.2.2',52000));[s.sendto(bytes([1,0,0,0])+b'\\x07'*144,('10.241.1.1',51820)) for _ in range(3)]")
        time.sleep(1.5)
        la = log_lines(a["log"])
        forged = [l for l in la if "recv" in l and ":52000" in l.get("from", "")]
        reads = [l for l in la if l.get("call") == "read"][-6:]
        after = last_status(la)
        adopted52000 = [l for l in la if "adopted" in l and ":52000" in l.get("from", "")]
        lab.row("R11_v4_forged_source_no_adoption", bool(forged) and not adopted52000 and after.get("path") == before.get("path"),
                forged_received=len(forged), last_reads=reads, before_path=before.get("path"), after_path=after.get("path"))
        time.sleep(1)
        cap.terminate()
        cap.wait()
        lab.stop(hosts)
        la = log_lines(a["log"])
        w, info = whole_datagrams(pcap, 51821, [l for l in la if l.get("path", 0) < 10 ** 9])
        lab.row("R06b_feature_run_no_fragments_on_wire", info["fragments"] == 0, **info)

    if sel("ceiling"):
        # Ceiling + 1: the interface ceiling is 1372; the host claims one more,
        # the kernel refuses it locally, and nothing above 1372 is confirmed.
        lab.ns(lab.nsa, "ip", "link", "set", "eth0", "mtu", "1400")
        d, hosts = lab.start_pair("R08_ceiling_plus_one", extra_a=["--hard-delta", "1"], duration=40000)
        a = hosts["a"]
        lab.app(lab.nsa, "app-send", "--dst", "10.77.0.2", "--port", "7000", "--size", "100", "--count", "40",
                "--gap", "0.5", "--src", "10.77.0.1", timeout=60)
        lab.wait(a, lambda l: any(x.get("len") == 1373 and x.get("result") == "refused" for x in l if "send" in x), 25)
        lab.stop(hosts)
        lab.ns(lab.nsa, "ip", "link", "set", "eth0", "mtu", "1500")
        la = log_lines(a["log"])
        refused = [l for l in la if "send" in l and l.get("result") == "refused"]
        st = last_status(la)
        ev_refused = [l for l in la if l.get("event") == 3]
        lab.row("R08_ceiling_plus_one_local_refusal",
                any(r["len"] == 1373 and r["errno"] == 90 for r in refused) and st.get("confirmed", 0) <= 1372
                and all(e.get("code") == 1 for e in ev_refused),
                refused=refused[-2:], refused_events=ev_refused[-2:], status=st)

    print(json.dumps({"done": True}))


REQUIRED = [
    "R01_legacy_unattached_exchange", "R02_missing_host_features_refused",
    "R03_unqualified_transport_refused", "R04_qualification_readback_v4",
    "R04_qualification_readback_v6", "R05_v4_unconnected_confirm_and_exchange",
    "R06_v4_one_whole_datagram_no_fragments", "R06b_feature_run_no_fragments_on_wire",
    "R07_v4_send_above_stale_cached_pmtu", "R08_ceiling_plus_one_local_refusal",
    "R09_v4_same_endpoint_socket_replacement_invalidates", "R10_v4_authenticated_roam_adopts",
    "R11_v4_forged_source_no_adoption", "R12_v4_df_feedback_reaches_source",
    "R13_v4_df0_encrypted_fragments_delivered", "R14_inner_ipv6_unsupported_explicit",
    "R15_inner_ipv6_supported_delivered", "R16_required_mode_exchange_after_readiness",
    "R17_v4_connected_confirm_exchange_whole", "R18_v6_unconnected_confirm_exchange_whole",
    "R19_v6_connected_confirm_exchange_whole", "R20_awg_s4_cap_arithmetic",
    "R21_ex_refused_while_attached", "R22_legacy_caller_binary_compat",
    "R23_deadline_only_host_retries_lost_initiation",
]


def summary(path):
    rows = {}
    for line in open(path):
        r = json.loads(line)
        rows[r["row"]] = r["result"]
    status = 0
    for rid in REQUIRED:
        res = rows.get(rid, "MISSING")
        print(f"{rid}\t{res}")
        if res != "PASS":
            status = 1
    for rid, res in rows.items():
        if rid not in REQUIRED:
            print(f"{rid}\t{res}\t(extra)")
    return status


def main(argv):
    cmd, rest = argv[1], argv[2:]
    opts = dict(zip(rest[0::2], rest[1::2]))
    if cmd == "app-send":
        cmd_app_send(opts)
    elif cmd == "app-recv":
        cmd_app_recv(opts)
    elif cmd == "app-df":
        cmd_app_df(opts)
    elif cmd == "prime":
        cmd_prime(opts)
    elif cmd == "control":
        cmd_control(opts)
    elif cmd == "run":
        run(opts)
    elif cmd == "summary":
        return summary(rest[0])
    else:
        print("unknown subcommand", cmd, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
