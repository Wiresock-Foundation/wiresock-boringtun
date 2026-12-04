#!/usr/bin/env python3
# Copyright (c) 2026 Vadim Smirnov (doing business as WireSock). All rights reserved.
# SPDX-License-Identifier: BSD-3-Clause
"""Real-kernel DPLPMTUD stage 7.L lab driver: Linux OS hints (root, disposable
namespaces only). Driven by task7_matrix.py; never run on a live network.

Each cell gets its own namespaces A -- R -- B (plus the off-path forger F
and, for the mixed-peer cell, a second remote B2 in B) with veths,
addresses, routes and namespace-local forwarding. Unlike Task 6, R emits
ICMP/ICMPv6 errors for datagrams wider than its narrow link (rate limits
off, namespace-local), except in the blocked-ICMP cell, which drops them as
Task 6 does. The endpoints are the candidate `boringtun-cli` processes,
configured over their UAPI sockets with the per-peer `pmtu_*` keys, A with
`pmtu_os_hints=on` unless a cell says otherwise.

Every cell is judged from three independent places: A's UAPI status (the
product's claim: grades, counters, sizes), captures on R decoded by
task6_pcap.py (what crossed the wire, including every ICMP error and its
quote length), and the receiving application in B (what was delivered).
Crafted ICMP errors (the minimal quote, the 64-byte quote of the shaped
cell, the off-path guess) are built and sent by the probe's own `forge`
helper (task7_errqueue_probe.py) from R or F: real kernel receive path,
crafted input, recorded as such. Setup problems raise and leave a cell
INCOMPLETE; they are never a product verdict.
"""

import json
import os
import signal
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import task6_lab  # noqa: E402
import task6_pcap  # noqa: E402

from task6_lab import APP_PORT, WG_A, WG_B, SetupError, sh  # noqa: E402

WG_B2 = 51822
NARROW = 1300
PROBE = os.path.join(HERE, "task7_errqueue_probe.py")


HINT_COUNTERS = ("applied", "ignored", "short", "insufficient", "ambiguous",
                 "below_min", "contradicted")
# The classifier's 16 rejection reasons, in the Device's status order.
HINT_REASONS = ("inactive", "hints_disabled", "shared_socket", "unqualified_family",
                "other_errno", "local_origin", "no_mtu", "mtu_invalid", "impossible_age",
                "too_old", "nonmatching_quote", "duplicate", "stale_socket", "wrong_flow",
                "endpoint_unknown", "not_smaller")
HINT_DEVICE = ("drained", "malformed", "entry_faults", "preempted_sends")


def parse_exact_counters(key, line, names):
    """A counter status line that must be exactly `names`, in order, each as
    `name:digits`. Anything else (absent, reordered, padded, extra or
    missing fields) raises, so a cell never reads a missing counter as 0."""
    fields = [f.partition(":") for f in (line or "").split(",")]
    if line is None or tuple(k for k, _, _ in fields) != tuple(names) or             not all(v.isdigit() for _, _, v in fields):
        raise ValueError("malformed %s status line: %r" % (key, line))
    return {k: int(v) for k, _, v in fields}


def parse_hint_counters(line):
    """The `pmtu_hints` line: exactly the seven counters, in order."""
    return parse_exact_counters("pmtu_hints", line, HINT_COUNTERS)


def u_or_none(v):
    return int(v) if v not in (None, "none", "") and str(v).isdigit() else None


# ICMP error types (destination unreachable, time exceeded, parameter
# problem; ICMPv6 also packet too big): never echo, neighbor discovery or MLD.
ICMP4_ERRORS = {3, 11, 12}
ICMP6_ERRORS = {1, 2, 3, 4}


def icmp_errors(pkts):
    return [p for p in pkts if "icmp_type" in p and p["icmp_type"] in
            (ICMP4_ERRORS if p.get("family") == 4 else ICMP6_ERRORS)]


def deltas(before, after):
    """Numeric after - before of two status summaries (nested one level)."""
    out = {}
    for k, v in (after or {}).items():
        b = (before or {}).get(k)
        if isinstance(v, int) and not isinstance(v, bool) and isinstance(b, int):
            out[k] = v - b
        elif isinstance(v, dict):
            bd = b if isinstance(b, dict) else {}
            out[k] = {kk: vv - bd.get(kk, 0) for kk, vv in v.items() if isinstance(vv, int)}
    return out


class Cell7(task6_lab.Cell):
    """A Task 6 cell with an ICMP-emitting router and an off-path forger."""

    def __init__(self, lab, name, k):
        super().__init__(lab, name, k)
        t = "%s%d" % (lab.tag, k)
        self.ns["f"] = "%s-f" % t
        self.addr4.update({"rf": "10.242.%d.1" % k, "f": "10.242.%d.2" % k,
                           "b2": "10.241.%d.3" % k})
        self.inner4["b2"] = "10.250.%d.3" % k
        self.inner6["b2"] = "fd70:6:%x::3" % k
        self.keys["b2"] = task6_lab.keypair()
        self.ifname["b2"] = t + "c"

    def topology(self, mtu_rb=1500, drop_icmp=False):
        for s in "arbf":
            sh(["ip", "netns", "add", self.ns[s]])
            self.lab.created(self.ns[s])
            self.ex(s, "ip", "link", "set", "lo", "up")
        sh(["ip", "link", "add", "eth0", "netns", self.ns["a"], "type", "veth", "peer", "name",
            "ra", "netns", self.ns["r"]])
        sh(["ip", "link", "add", "rb", "netns", self.ns["r"], "type", "veth", "peer", "name",
            "eth0", "netns", self.ns["b"]])
        sh(["ip", "link", "add", "eth0", "netns", self.ns["f"], "type", "veth", "peer", "name",
            "rf", "netns", self.ns["r"]])
        for side, dev, key, mtu in (("a", "eth0", "a", 1500), ("r", "ra", "ra", 1500),
                                    ("r", "rb", "rb", mtu_rb), ("b", "eth0", "b", mtu_rb)):
            self.ex(side, "ip", "link", "set", dev, "mtu", str(mtu), "up")
            self.ex(side, "ip", "addr", "add", self.addr4[key] + "/24", "dev", dev)
            self.ex(side, "ip", "-6", "addr", "add", self.addr6[key] + "/64", "dev", dev, "nodad")
        self.ex("b", "ip", "addr", "add", self.addr4["b2"] + "/24", "dev", "eth0")
        for side, dev, key in (("r", "rf", "rf"), ("f", "eth0", "f")):
            self.ex(side, "ip", "link", "set", dev, "up")
            self.ex(side, "ip", "addr", "add", self.addr4[key] + "/24", "dev", dev)
        self.ex("a", "ip", "route", "add", "default", "via", self.addr4["ra"])
        self.ex("b", "ip", "route", "add", "default", "via", self.addr4["rb"])
        self.ex("f", "ip", "route", "add", "default", "via", self.addr4["rf"])
        self.ex("a", "ip", "-6", "route", "add", "default", "via", self.addr6["ra"])
        self.ex("b", "ip", "-6", "route", "add", "default", "via", self.addr6["rb"])
        # Namespace-local only: forwarding and unthrottled ICMP errors on R.
        self.ex("r", "sysctl", "-q", "-w", "net.ipv4.ip_forward=1",
                "net.ipv6.conf.all.forwarding=1", "net.ipv4.icmp_ratelimit=0",
                "net.ipv6.icmp.ratelimit=0")
        self.ex("r", "sysctl", "-q", "-w", "net.ipv4.icmp_msgs_per_sec=100000", check=False)
        if drop_icmp:
            rules = ("table inet t7 {\n"
                     " chain f { type filter hook forward priority 0; policy accept;\n"
                     "  icmp type { destination-unreachable, time-exceeded, parameter-problem } drop\n"
                     "  icmpv6 type { destination-unreachable, packet-too-big, time-exceeded,"
                     " parameter-problem } drop\n }\n"
                     " chain o { type filter hook output priority 0; policy accept;\n"
                     "  icmp type { destination-unreachable, time-exceeded, parameter-problem } drop\n"
                     "  icmpv6 type { destination-unreachable, packet-too-big, time-exceeded,"
                     " parameter-problem } drop\n }\n}\n")
            path = os.path.join(self.dir, "router.nft")
            with open(path, "w") as f:
                f.write(rules)
            self.ex("r", "nft", "-f", path)
        for dst in (self.addr4["b"], self.addr6["b"]):
            for _ in range(6):
                if self.ex("a", "ping", "-c", "1", "-W", "2", dst, check=False).returncode == 0:
                    break
                time.sleep(1)
            else:
                raise SetupError("lab reachability %s failed" % dst)

    def capture(self, side, dev, label, snap=2048):
        path = os.path.join(self.dir, label + ".pcap")
        p = subprocess.Popen(["ip", "netns", "exec", self.ns[side], "tcpdump", "-i", dev, "-n",
                              "-s", str(snap), "-U", "-w", path, "not arp"],
                             stdout=subprocess.DEVNULL, stderr=open(path + ".txt", "w"))
        self.procs.append(p)
        self.caps[label] = (p, path)
        time.sleep(1.0)
        return path

    def start_b2(self, binary):
        """A second candidate Device in B (port WG_B2, its own TUN)."""
        saved = self.ifname["b"], self.socks.get("b")
        self.ifname["b"] = self.ifname["b2"]
        try:
            p = self.start("b", binary, kind="candidate-b2")
            self.socks["b2"] = self.socks["b"]
        finally:
            self.ifname["b"] = saved[0]
            if saved[1] is not None:
                self.socks["b"] = saved[1]
        self.ex("b", "ip", "addr", "del", self.inner4["b"] + "/24", "dev", self.ifname["b2"],
                check=False)
        self.ex("b", "ip", "-6", "addr", "del", self.inner6["b"] + "/64", "dev",
                self.ifname["b2"], check=False)
        self.ex("b", "ip", "addr", "add", self.inner4["b2"] + "/32", "dev", self.ifname["b2"])
        return p

    def stop(self):
        # A capture's last packets may still sit in the socket buffer when a
        # short cell ends: give tcpdump time to write them before SIGINT, so
        # a complete capture holds every packet the cell caused.
        if any(p.poll() is None for p, _ in self.caps.values()):
            time.sleep(2.0)
        super().stop()

    def uapi_on(self, sock, text):
        saved = self.socks.get("x")
        self.socks["x"] = sock
        try:
            return self.uapi("x", text)
        finally:
            if saved is None:
                self.socks.pop("x", None)

    def set_peer(self, sock, private, port, peer_pub, endpoint, allowed, extra="",
                 device_extra=""):
        lines = ["set=1", "private_key=" + private, "listen_port=%d" % port]
        lines += [x for x in device_extra.split("\n") if x]
        lines += ["public_key=" + peer_pub, "endpoint=" + endpoint]
        lines += ["allowed_ip=" + a for a in allowed]
        lines += [x for x in extra.split("\n") if x]
        reply = self.uapi_on(sock, "\n".join(lines) + "\n\n")
        if "errno=0" not in reply:
            raise SetupError("UAPI set refused: %r" % reply.strip())

    def add_peer(self, sock, peer_pub, endpoint, allowed, extra=""):
        lines = ["set=1", "public_key=" + peer_pub, "endpoint=" + endpoint]
        lines += ["allowed_ip=" + a for a in allowed]
        lines += [x for x in extra.split("\n") if x]
        reply = self.uapi_on(sock, "\n".join(lines) + "\n\n")
        if "errno=0" not in reply:
            raise SetupError("UAPI set refused: %r" % reply.strip())

    def peer_status(self, sock, peer_pub):
        reply = self.uapi_on(sock, "get=1\n\n")
        out, inside = {}, False
        for line in reply.splitlines():
            if line.startswith("public_key="):
                inside = line == "public_key=" + peer_pub
                continue
            if inside and "=" in line:
                k, v = line.split("=", 1)
                out[k] = v
        return out

    def forge(self, side, **kw):
        """One crafted ICMPv4 error from `side` (the probe's `forge`)."""
        args = ["python3", "-I", "-B", PROBE, "forge"]
        for k, v in kw.items():
            args += ["--" + k.replace("_", "-"), str(v)]
        r = self.ex(side, *args, check=False)
        lines = [x for x in r.stdout.splitlines() if x.startswith("{")]
        if r.returncode != 0 or not lines:
            raise SetupError("forge on %s failed: %s" % (side, r.stdout[-200:]))
        return json.loads(lines[-1])


def summarize_status(st):
    """The hint-relevant fields of one status read, as numbers."""
    hints = parse_hint_counters(st.get("pmtu_hints"))
    ignored = parse_exact_counters("pmtu_hints_ignored", st.get("pmtu_hints_ignored"),
                                   HINT_REASONS)
    device = parse_exact_counters("pmtu_hint_device", st.get("pmtu_hint_device"), HINT_DEVICE)
    return {
        "state": st.get("pmtu_state"),
        "os_hints": st.get("pmtu_os_hints"),
        "confirmed_u": u_or_none(st.get("pmtu_confirmed_u")),
        "operational_u": u_or_none(st.get("pmtu_operational_u")),
        "os_hint_u": u_or_none(st.get("pmtu_os_hint_u")),
        "os_hint_grade": st.get("pmtu_os_hint_grade"),
        "os_hint_identity": st.get("pmtu_os_hint_identity"),
        "search_bound_u": u_or_none(st.get("pmtu_search_bound_u")),
        "kernel_cached_mtu": u_or_none(st.get("pmtu_kernel_cached_mtu")),
        "confirmation_due_in_ms": u_or_none(st.get("pmtu_confirmation_due_in_ms")),
        "inner_mps": u_or_none(st.get("pmtu_inner_mps")),
        "applied": hints["applied"],
        "ignored": hints["ignored"],
        "short": hints["short"],
        "insufficient": hints["insufficient"],
        "ambiguous": hints["ambiguous"],
        "below_min": hints["below_min"],
        "contradicted": hints["contradicted"],
        "ignored_by_reason": ignored,
        "drained": device["drained"],
        "malformed": device["malformed"],
        "entry_faults": device["entry_faults"],
        "preempted_sends": device["preempted_sends"],
    }


class Lab7(task6_lab.Lab):
    """Stage 7.L cells on Task 6's recorded namespace and UAPI machinery."""

    def next_cell(self, name):
        with self.lock:
            self.k += 1
            return Cell7(self, name, self.k)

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
        import hashlib
        with open(self.cli, "rb") as f:
            self.meta["cli_sha256"] = hashlib.sha256(f.read()).hexdigest()

    # ------------------------------------------------------------ common

    def pair(self, c, family, a_extra, b_extra="", device_extra=""):
        """Start both candidate Devices and configure A -> B and B -> A."""
        c.start("a", self.cli)
        c.start("b", self.cli)
        pa, pb = c.keys["a"], c.keys["b"]
        b_addr = c.addr4["b"] if family == 4 else "[%s]" % c.addr6["b"]
        a_addr = c.addr4["a"] if family == 4 else "[%s]" % c.addr6["a"]
        c.set_peer(c.socks["b"], pb[0], WG_B, pa[1], "%s:%d" % (a_addr, WG_A),
                   [c.inner4["a"] + "/32", c.inner6["a"] + "/128"],
                   "pmtu_policy=endpoint_preferred\n" + b_extra, device_extra)
        c.set_peer(c.socks["a"], pa[0], WG_A, pb[1], "%s:%d" % (b_addr, WG_B),
                   [c.inner4["b"] + "/32", c.inner6["b"] + "/128"],
                   "pmtu_policy=endpoint_preferred\npmtu_activate=true\n" + a_extra, device_extra)

    def a_status(self, c, peer="b"):
        return summarize_status(c.peer_status(c.socks["a"], c.keys[peer][1]))

    def converge(self, c, until, seconds, peer="b", every=1.0, traffic_to=None):
        """Application traffic A -> B every `every` s until `until(status)`;
        returns (reached, final summary, trace of summaries)."""
        dst = traffic_to or c.inner4["b"]
        trace = []
        end = time.time() + seconds
        # One background sender for this wait (stopped with the cell).
        self.tags = getattr(self, "tags", 0) + 1
        c.app_send("a", task6_lab.APP_LEN, count=int(seconds / every) + 1, interval=every,
                   dst=dst, wait=False, tag=self.tags)
        while time.time() < end:
            try:
                s = self.a_status(c, peer)
            except OSError:
                s = {}
            if s:
                trace.append(dict(s, t=round(time.time(), 1)))
                if until(s):
                    return True, s, trace
            time.sleep(0.5)
        return False, (trace[-1] if trace else {}), trace

    @staticmethod
    def seen(trace, key, value):
        return any(t.get(key) == value for t in trace)

    @staticmethod
    def wire(c, label):
        return c.pcap(label)

    def finish(self, c, name, obs, trace):
        with open(os.path.join(c.dir, "status-trace.json"), "w") as f:
            json.dump(trace, f)
        obs["captures"] = sorted(c.caps)
        return name, obs

    def delivered(self, c, side="b"):
        return len(c.received(side))

    # ------------------------------------------------------------ cells

    def ptb_matched(self, family):
        """t7-l-ptb-v4-connected-matched / t7-l-ptb-v6-connected."""
        name = "ptb-ipv%d-connected" % family
        c = self.next_cell(name)
        obs = {"family": family, "narrow_mtu": NARROW, "source": "real_kernel"}
        trace = []
        try:
            c.topology(mtu_rb=NARROW)
            c.capture("r", "ra", "ra")
            c.capture("r", "rb", "rb")
            c.app_recv("b", 900)
            self.pair(c, family, "pmtu_os_hints=on")
            ok, s, trace = self.converge(c, lambda s: s.get("state") == "complete", 600)
            obs.update(completed=ok, final=s)
            obs["matched_seen"] = self.seen(trace, "os_hint_grade", "matched")
            mps = s.get("inner_mps") or 0
            if ok and mps > 28:
                tag = 777
                c.app_send("a", mps - 28, df="do", tag=tag)
                time.sleep(3)
                obs["full_mps_delivered"] = any(g["tag"] == tag and g["len"] == mps - 28
                                                for g in c.received("b"))
        finally:
            c.stop()
        ra = self.wire(c, "ra")
        icmp_type = 3 if family == 4 else 2
        icmps = [p for p in ra if p.get("family") == family and p.get("icmp_type") == icmp_type]
        hard = 1472 if family == 4 else 1452
        probes = [p for p in ra if p.get("sport") == WG_A and p.get("u") == hard
                  and p.get("family") == family]
        first_icmp = min((p["ts"] for p in icmps), default=None)
        after = [p.get("u") for p in ra if p.get("sport") == WG_A and p.get("family") == family
                 and first_icmp is not None and p["ts"] > first_icmp and p.get("u")]
        obs.update(
            icmp_to_a=len(icmps),
            icmp_mtus=sorted({p.get("icmp_mtu") for p in icmps}),
            icmp_quote_lens=sorted({len(p.get("icmp_quote", b"")) for p in icmps}),
            hard_max_probes=len(probes),
            max_u_after_first_icmp=max(after) if after else 0,
            delivered_b=self.delivered(c),
        )
        return self.finish(c, name, obs, trace)

    def min_quote(self):
        """t7-l-ptb-min-quote-flow-only: an RFC 792 minimum quote (IP + 8)
        crafted by the on-path router for A's connected tuple."""
        name = "min-quote"
        c = self.next_cell(name)
        obs = {"source": "real_kernel_crafted_icmp"}
        trace = []
        try:
            c.topology(mtu_rb=1500)
            c.capture("r", "ra", "ra")
            c.app_recv("b", 600)
            self.pair(c, 4, "pmtu_os_hints=on")
            ok, s0, trace = self.converge(c, lambda s: s.get("state") == "complete", 300)
            obs.update(completed=ok, before=s0)
            forged = c.forge("r", to=c.addr4["a"], orig_src=c.addr4["a"], orig_dst=c.addr4["b"],
                             sport=WG_A, dport=WG_B, claimed_len=1400, mtu=1100, quote_hex="")
            obs["forged"] = forged
            ok2, s1, t2 = self.converge(c, lambda s: s.get("short", 0) > s0.get("short", 0), 20)
            trace += t2
            obs.update(reported=ok2, after=s1, deltas=deltas(s0, s1))
        finally:
            c.stop()
        ra = self.wire(c, "ra")
        crafted = [p for p in ra if p.get("icmp_type") == 3 and p.get("icmp_mtu") == 1100]
        obs.update(crafted_on_wire=len(crafted),
                   crafted_quote_lens=sorted({len(p.get("icmp_quote", b"")) for p in crafted}),
                   delivered_b=self.delivered(c))
        return self.finish(c, name, obs, trace)

    def shaped_s4(self):
        """t7-l-quote-coverage-shaped-s4: W = 64; the router's 520-byte quote
        covers W + 32 = 96, a crafted 64-byte quote does not."""
        name = "shaped-s4"
        c = self.next_cell(name)
        obs = {"source": "real_kernel_and_crafted", "s4": 64, "w_plus_32": 96}
        trace = []
        try:
            c.topology(mtu_rb=NARROW)
            c.capture("r", "ra", "ra")
            c.app_recv("b", 900)
            self.pair(c, 4, "pmtu_os_hints=on", device_extra="s4=64")
            ok, s0, trace = self.converge(c, lambda s: s.get("state") == "complete", 600)
            obs.update(completed=ok, before=s0,
                       matched_seen=self.seen(trace, "os_hint_grade", "matched"))
            # Live ring entries (U >= 556 within T) before the crafted quote.
            for i in range(3):
                c.app_send("a", 900, tag=900 + i)
            forged = c.forge("r", to=c.addr4["a"], orig_src=c.addr4["a"], orig_dst=c.addr4["b"],
                             sport=WG_A, dport=WG_B, claimed_len=1300, mtu=1100,
                             quote_hex="00" * 64)
            obs["forged"] = forged
            ok2, s1, t2 = self.converge(
                c, lambda s: s.get("insufficient", 0) > s0.get("insufficient", 0), 20)
            trace += t2
            obs.update(insufficient_reported=ok2, after=s1, deltas=deltas(s0, s1))
        finally:
            c.stop()
        ra = self.wire(c, "ra")
        router = [p for p in ra if p.get("icmp_type") == 3 and p.get("icmp_mtu") == NARROW]
        obs.update(router_quote_payload=sorted({len(p.get("icmp_quote", b"")) - 28 for p in router}),
                   delivered_b=self.delivered(c))
        return self.finish(c, name, obs, trace)

    def spoof(self):
        """t7-l-spoof-offpath-rejected: F guesses the tuple right and the
        window wrong (64 random bytes), and once the port wrong."""
        name = "spoof-offpath"
        c = self.next_cell(name)
        obs = {"source": "real_kernel_crafted_icmp"}
        trace = []
        try:
            c.topology(mtu_rb=1500)
            c.capture("r", "ra", "ra")
            c.app_recv("b", 600)
            self.pair(c, 4, "pmtu_os_hints=on")
            ok, s0, trace = self.converge(c, lambda s: s.get("state") == "complete", 300)
            obs.update(completed=ok, before=s0)
            for i in range(3):
                c.app_send("a", 900, tag=900 + i)
            guess = os.urandom(64).hex()
            obs["forged"] = c.forge("f", to=c.addr4["a"], orig_src=c.addr4["a"],
                                    orig_dst=c.addr4["b"], sport=WG_A, dport=WG_B,
                                    claimed_len=1400, mtu=1100, quote_hex=guess)
            obs["forged_wrong_port"] = c.forge("f", to=c.addr4["a"], orig_src=c.addr4["a"],
                                               orig_dst=c.addr4["b"], sport=WG_A, dport=WG_B + 9,
                                               claimed_len=1400, mtu=1100, quote_hex=guess)
            ok2, s1, t2 = self.converge(c, lambda s: s.get("ignored", 0) > s0.get("ignored", 0), 20)
            time.sleep(2)
            s1 = self.a_status(c)
            trace += t2
            obs.update(rejected_reported=ok2, after=s1, deltas=deltas(s0, s1))
        finally:
            c.stop()
        ra = self.wire(c, "ra")
        from_f = [p for p in ra if p.get("icmp_type") == 3 and p.get("src") == c.addr4["f"]]
        obs.update(forged_on_wire=len(from_f), delivered_b=self.delivered(c))
        return self.finish(c, name, obs, trace)

    def stale_cache(self):
        """t7-l-stale-cache-after-ptb: hints off, so E retries its candidate
        after the kernel learned the PTB: every retry still leaves whole with
        DF, and the cached value is only a diagnostic."""
        name = "stale-cache"
        c = self.next_cell(name)
        obs = {"source": "real_kernel"}
        trace = []
        try:
            c.topology(mtu_rb=NARROW)
            c.capture("r", "ra", "ra")
            c.app_recv("b", 900)
            self.pair(c, 4, "pmtu_os_hints=off")
            ok, s, trace = self.converge(c, lambda s: s.get("state") == "complete", 600)
            obs.update(completed=ok, final=s,
                       cached_mtus=sorted({t.get("kernel_cached_mtu") for t in trace
                                           if t.get("kernel_cached_mtu") is not None}))
        finally:
            c.stop()
        ra = self.wire(c, "ra")
        icmps = sorted(p["ts"] for p in ra if p.get("icmp_type") == 3)
        after = [p for p in ra if p.get("sport") == WG_A and p.get("u") == 1472
                 and icmps and p["ts"] > icmps[0]]
        obs.update(icmp_to_a=len(icmps), hard_max_after_ptb=len(after),
                   hard_max_after_ptb_whole_df=all(p.get("df") and not p.get("fragment")
                                                   for p in after),
                   delivered_b=self.delivered(c))
        return self.finish(c, name, obs, trace)

    def blocked_icmp(self):
        """t7-l-blocked-icmp-no-responder: ICMP dropped at R, nothing answers
        oversize datagrams; hints on change nothing."""
        name = "blocked-icmp"
        c = self.next_cell(name)
        obs = {"source": "real_kernel"}
        trace = []
        try:
            c.topology(mtu_rb=NARROW, drop_icmp=True)
            c.capture("r", "ra", "ra")
            c.app_recv("b", 900)
            self.pair(c, 4, "pmtu_os_hints=on")
            ok, s, trace = self.converge(c, lambda s: s.get("state") == "complete", 600)
            obs.update(completed=ok, final=s)
        finally:
            c.stop()
        ra = self.wire(c, "ra")
        obs.update(icmp_to_a=len(icmp_errors(ra)),
                   hard_max_probes=len([p for p in ra if p.get("sport") == WG_A
                                        and p.get("u") == 1472]),
                   delivered_b=self.delivered(c))
        return self.finish(c, name, obs, trace)

    def mixed_peers(self):
        """t7-l-mixed-peers-shared-untouched: A has peer B (hints on) and B2
        (hints off) through the same narrow router; each peer's accounting is
        its own and a PTB for B2's flow reaches no hint path."""
        name = "mixed-peers"
        c = self.next_cell(name)
        obs = {"source": "real_kernel"}
        trace = []
        try:
            c.topology(mtu_rb=NARROW)
            c.capture("r", "ra", "ra")
            c.app_recv("b", 900)
            self.pair(c, 4, "pmtu_os_hints=on")
            c.start_b2(self.cli)
            pa, p2 = c.keys["a"], c.keys["b2"]
            c.set_peer(c.socks["b2"], p2[0], WG_B2, pa[1], "%s:%d" % (c.addr4["a"], WG_A),
                       [c.inner4["a"] + "/32"], "pmtu_policy=endpoint_preferred")
            c.add_peer(c.socks["a"], p2[1], "%s:%d" % (c.addr4["b2"], WG_B2),
                       [c.inner4["b2"] + "/32"],
                       "pmtu_policy=endpoint_preferred\npmtu_activate=true\npmtu_os_hints=off")
            ok, s, trace = self.converge(c, lambda s: s.get("state") == "complete", 600)
            ok2, s2, t2 = self.converge(c, lambda s: s.get("state") == "complete", 600,
                                        peer="b2", traffic_to=c.inner4["b2"])
            obs.update(b_completed=ok, b=s, b2_completed=ok2, b2=s2,
                       b_matched_seen=self.seen(trace, "os_hint_grade", "matched"))
        finally:
            c.stop()
        ra = self.wire(c, "ra")
        obs.update(icmp_to_a=len([p for p in ra if p.get("icmp_type") == 3]),
                   delivered_b=self.delivered(c))
        return self.finish(c, name, obs, trace + t2)

    def converge_hints_on(self, family, mtu):
        """Connected primary-E regression with hints on and ICMP dropped (the
        Task 6 black-hole model)."""
        name = "e-hints-on-ipv%d-connected-%d" % (family, mtu)
        c = self.next_cell(name)
        ceiling = task6_lab.ceiling(family, mtu)
        obs = {"family": family, "mtu": mtu, "ceiling_u": ceiling, "source": "real_kernel"}
        trace = []
        try:
            c.topology(mtu_rb=mtu, drop_icmp=True)
            c.capture("r", "ra", "ra")
            c.capture("r", "rb", "rb")
            c.app_recv("b", 1200)
            self.pair(c, family, "pmtu_os_hints=on")
            ok, s, trace = self.converge(c, lambda s: s.get("state") == "complete", 900, every=2.0)
            obs.update(completed=ok, final=s)
        finally:
            c.stop()
        rb = task6_pcap.udp_summary(self.wire(c, "rb"), WG_A)
        ra = task6_pcap.udp_summary(self.wire(c, "ra"), WG_A)
        obs.update(max_forwarded_u=rb["max_u"], fragments=rb["fragments"] + ra["fragments"],
                   df_off=rb["df_off"] + ra["df_off"], delivered_b=self.delivered(c))
        return self.finish(c, name, obs, trace)

    # ------------------------------------------------------------ orchestration

    def run_cells(self, selected):
        """Run the selected cells (ids from the manifest) in parallel; each
        result keyed by cell id; a setup failure is INCOMPLETE."""
        jobs = {
            "t7-l-ptb-v4-connected-matched": (self.ptb_matched, (4,)),
            "t7-l-ptb-v6-connected": (self.ptb_matched, (6,)),
            "t7-l-ptb-min-quote-flow-only": (self.min_quote, ()),
            "t7-l-quote-coverage-shaped-s4": (self.shaped_s4, ()),
            "t7-l-spoof-offpath-rejected": (self.spoof, ()),
            "t7-l-stale-cache-after-ptb": (self.stale_cache, ()),
            "t7-l-blocked-icmp-no-responder": (self.blocked_icmp, ()),
            "t7-l-mixed-peers-shared-untouched": (self.mixed_peers, ()),
        }
        for fam, mtu in ((4, 1500), (4, 1420), (4, 1280), (6, 1500), (6, 1420), (6, 1280)):
            jobs["t7-l-e-hints-on-ipv%d-connected-%d" % (fam, mtu)] = (
                self.converge_hints_on, (fam, mtu))
        results = {}
        try:
            self.build()
        except (SetupError, subprocess.CalledProcessError) as e:
            return {k: {"incomplete": str(e)} for k in selected if k in jobs}
        sem = threading.Semaphore(8)

        def work(key, fn, args):
            with sem:
                try:
                    _, obs = fn(*args)
                except Exception as e:  # a setup failure: never a verdict
                    obs = {"incomplete": "%s: %s" % (type(e).__name__, e)}
            with self.lock:
                results[key] = obs

        threads = [threading.Thread(target=work, args=(k,) + jobs[k]) for k in selected if k in jobs]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        return results


def default(o):
    if isinstance(o, bytes):
        return o.hex()
    return str(o)


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--evidence-dir", required=True)
    ap.add_argument("--work-dir", required=True)
    ap.add_argument("--src", required=True)
    ap.add_argument("--tag", required=True)
    ap.add_argument("--cell", action="append", default=[])
    o = ap.parse_args(argv)
    lab = Lab7(o.evidence_dir, o.src, o)

    def stop(signum, _frame):
        lab.cleanup()
        sys.exit(128 + signum)
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    try:
        res = lab.run_cells(o.cell)
    finally:
        lab.cleanup()
    with open(os.path.join(o.evidence_dir, "lab-observations.json"), "w") as f:
        json.dump({"meta": lab.meta, "cells": res}, f, indent=1, sort_keys=True, default=default)
    return 0


if __name__ == "__main__":
    sys.exit(main())
