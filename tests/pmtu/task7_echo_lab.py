#!/usr/bin/env python3
# Copyright (c) 2026 Vadim Smirnov (doing business as WireSock). All rights reserved.
# SPDX-License-Identifier: BSD-3-Clause
"""Real-kernel DPLPMTUD stage 7.I lab driver: the configured inner echo
(root, disposable namespaces only). Driven by task7_echo.py; never run on a
live network.

Each cell gets its own namespaces A -- R -- B, plus X -- S behind B for a
target beyond the peer: A runs the candidate `boringtun-cli` with
`pmtu_policy=endpoint_preferred` and `pmtu_secondary=echo`; B is an
unchanged peer (the legacy BoringTun with PMTU disabled, or a pinned
amneziawg-go) whose own kernel answers the echo -- for its tunnel address,
or forwarded to S. R drops every outer ICMP error (Task 6 rules) and
applies per-direction clamps as namespace-local nft length drops, so an
oversized datagram vanishes in that direction only, and fragments never
pass (no reassembly can hide a clamp). The inner segment X -- S has MTU
1000: a larger DF request is dropped there.

Every cell is judged from independent places: A's UAPI status (the
product's claim), captures on both sides of R and on A's and B's tunnel
interfaces (decoded by task6_pcap.py), and an independent stdlib oracle of
the echo bytes on B's tunnel (request layout, the reply's source and its
byte-identical payload) and of the outer mapping U = L + 32 + S4. Setup
problems raise and leave a cell INCOMPLETE; they are never a verdict.
"""

import hashlib
import ipaddress
import json
import os
import struct
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import task6_lab  # noqa: E402
import task6_pcap  # noqa: E402

from task6_lab import APP_PORT, WG_A, WG_B, SetupError  # noqa: E402

MAGIC = b"BTPMTUI1"
SEGMENT_MTU = 1000
MANDATORY = (
    "t7-i-tunnel-host-v4-asym-a",
    "t7-i-tunnel-host-v4-asym-b",
    "t7-i-echo-blocked",
    "t7-i-ptb-blocked-echo-allowed",
    "t7-i-beyond-peer-segment",
    "t7-i-no-responder",
    "t7-i-user-ping-delivered",
    "t7-i-stock-wg-plain",
    "t7-i-awg-s4-64",
    "t7-i-ipv6-inner",
)
DIAGNOSTIC = ("t7-i-remote-handshake-observation",)
UNMATCHED = ("fragment", "header", "ip_checksum", "length", "type", "source",
             "icmp_checksum", "identifier", "sequence", "payload", "nonce", "filler",
             "stale_session", "inexact", "late", "stale_path", "duplicate", "previous_epoch")
CLAIMS = ("requests", "claimed", "verified", "unowned")


def exact_counters(key, line, names):
    """A counter line that must be exactly `names`, in order, as
    `name:digits`; anything else raises (never read as 0)."""
    if not isinstance(line, str):
        raise SetupError("%s is absent" % key)
    parts = line.split(",")
    if len(parts) != len(names):
        raise SetupError("%s has %d fields, not %d: %r" % (key, len(parts), len(names), line))
    out = {}
    for name, part in zip(names, parts):
        k, sep, v = part.partition(":")
        if k != name or not sep or not v.isdigit():
            raise SetupError("%s field %r is not %s:<digits>" % (key, part, name))
        out[name] = int(v)
    return out


def u_or_none(v):
    return None if v in (None, "none", "absent") else int(v)


def summarize(st):
    """The product's claim, parsed strictly."""
    return {
        "state": st.get("pmtu_state"),
        "tier": st.get("pmtu_tier"),
        "scope": st.get("pmtu_scope"),
        "reason": st.get("pmtu_reason"),
        "capability": st.get("pmtu_capability"),
        "confirmed_u": u_or_none(st.get("pmtu_confirmed_u")),
        "operational_u": u_or_none(st.get("pmtu_operational_u")),
        "rr_upper_u": u_or_none(st.get("pmtu_rr_upper_u")),
        "reverse_envelope_u": u_or_none(st.get("pmtu_reverse_envelope_u")),
        "secondary": st.get("pmtu_secondary"),
        "secondary_state": st.get("pmtu_secondary_state"),
        "secondary_stop": st.get("pmtu_secondary_stop"),
        "claims": exact_counters("pmtu_secondary_claims", st.get("pmtu_secondary_claims"), CLAIMS),
        "unmatched": exact_counters("pmtu_claimed_unmatched", st.get("pmtu_claimed_unmatched"),
                                    UNMATCHED),
    }


# ---------------------------------------------------------------- oracle


def csum(data):
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def raw_ips(path):
    """(ts, raw IP bytes) of every frame of a complete full capture."""
    out = []
    for ts, link, frame in task6_pcap.frames(path, full=True):
        ip = task6_pcap.ip_of(link, frame)
        if ip:
            out.append((ts, bytes(ip)))
    return out


def echo_fields(ip):
    """The echo fields of one inner packet, independently of the product:
    None unless it is an ICMP/ICMPv6 echo request or reply carrying the
    BTPMTUI1 magic directly (no extension header, unfragmented)."""
    v = ip[0] >> 4
    if v == 4 and len(ip) >= 28 and ip[9] == 1:
        ihl = (ip[0] & 0x0F) * 4
        total = struct.unpack("!H", ip[2:4])[0]
        flags = struct.unpack("!H", ip[6:8])[0]
        icmp = ip[ihl:total]
        if len(icmp) < 16 or icmp[8:16] != MAGIC or icmp[0] not in (0, 8):
            return None
        return {"family": 4, "len": total, "type": "request" if icmp[0] == 8 else "reply",
                "src": ".".join(map(str, ip[12:16])), "dst": ".".join(map(str, ip[16:20])),
                "ihl": ihl, "df": bool(flags & 0x4000), "mf": bool(flags & 0x2000),
                "offset": flags & 0x1FFF, "ident_ip": struct.unpack("!H", ip[4:6])[0],
                "ttl": ip[8], "ip_ok": csum(bytes(ip[:ihl])) == 0, "icmp_ok": csum(bytes(icmp)) == 0,
                "code": icmp[1], "id": struct.unpack("!H", icmp[4:6])[0],
                "seq": struct.unpack("!H", icmp[6:8])[0], "payload": bytes(icmp[8:])}
    if v == 6 and len(ip) >= 56 and ip[6] == 58:
        plen = struct.unpack("!H", ip[4:6])[0]
        icmp = ip[40:40 + plen]
        if len(icmp) < 16 or icmp[8:16] != MAGIC or icmp[0] not in (128, 129):
            return None
        pseudo = bytes(ip[8:40]) + struct.pack("!I", len(icmp)) + b"\0\0\0" + bytes([58])
        return {"family": 6, "len": 40 + plen, "type": "request" if icmp[0] == 128 else "reply",
                "src": ip[8:24].hex(), "dst": ip[24:40].hex(), "ihl": 40, "df": True,
                "mf": False, "offset": 0, "ident_ip": None, "ttl": ip[7], "ip_ok": True,
                "icmp_ok": csum(pseudo + bytes(icmp)) == 0, "code": icmp[1],
                "id": struct.unpack("!H", icmp[4:6])[0], "seq": struct.unpack("!H", icmp[6:8])[0],
                "payload": bytes(icmp[8:])}
    return None


def oracle(b_tun_path, source, target):
    """The echo exchange as B's tunnel saw it: every request's layout
    (section 4.2/7.2) and, for each, a reply from the target carrying the
    identical payload (RFC 792 / RFC 4443 section 4.2)."""
    pkts = [(ts, echo_fields(ip)) for ts, ip in raw_ips(b_tun_path)]
    reqs = [(ts, f) for ts, f in pkts if f and f["type"] == "request"
            and f["src"] == source and f["dst"] == target]
    reps = [(ts, f) for ts, f in pkts if f and f["type"] == "reply"]
    layout_bad = []
    for ts, f in reqs:
        p = f["payload"]
        seq64 = struct.unpack("<Q", p[8:16])[0] if len(p) >= 16 else 0
        ok = (f["ip_ok"] and f["icmp_ok"] and f["code"] == 0 and f["ttl"] == 64
              and not f["mf"] and f["offset"] == 0 and f["id"] != 0
              and seq64 != 0 and (seq64 & 0xFFFF) == f["seq"] and len(p) >= 32
              and p[16:32] != bytes(16))
        if f["family"] == 4:
            ok = ok and f["ihl"] == 20 and f["df"] and f["ident_ip"] == 0
        if not ok:
            layout_bad.append(f["len"])
    answered, wrong_source = [], 0
    for ts, f in reqs:
        match = [r for _, r in reps if r["id"] == f["id"] and r["seq"] == f["seq"]
                 and r["payload"] == f["payload"] and r["dst"] == f["src"]]
        if match:
            answered.append(f["len"])
            if any(r["src"] != target for r in match):
                wrong_source += 1
    lens = [f["len"] for _, f in reqs]
    return {"requests": len(reqs), "request_lens": sorted(set(lens)),
            "first_len": lens[0] if lens else None, "layout_ok": not layout_bad and bool(reqs),
            "layout_bad": layout_bad[:8], "answered": len(answered),
            "answered_lens": sorted(set(answered)), "max_answered_len": max(answered) if answered else 0,
            "reply_from_target": wrong_source == 0 and bool(answered)}


def mapping(ra_pkts, inner_lens, s4, a_port=WG_A):
    """The outer datagrams A sent carrying echo requests: every inner length
    L the oracle saw must appear as A->B U = L + 32 + S4 (sealed exactly)."""
    us = {p.get("u") for p in ra_pkts if p.get("sport") == a_port and p.get("u")}
    missing = [l for l in inner_lens if l + 32 + s4 not in us]
    return {"mapped": not missing and bool(inner_lens), "unmapped_lens": missing[:8]}


# ---------------------------------------------------------------- cells


class Cell7I(task6_lab.Cell):
    """A -- R -- B with an inner segment X -- S behind B."""

    def __init__(self, lab, name, k):
        super().__init__(lab, name, k)
        t = "%s%d" % (lab.tag, k)
        self.ns.update({"x": t + "-x", "s": t + "-s"})
        self.seg = {"b": "10.252.%d.1" % k, "x": "10.252.%d.2" % k,
                    "xs": "10.253.%d.1" % k, "s": "10.253.%d.10" % k}
        self.segnet = "10.253.%d.0/24" % k

    def full_capture(self, side, dev, label):
        path = os.path.join(self.dir, label + ".pcap")
        p = subprocess.Popen(["ip", "netns", "exec", self.ns[side], "tcpdump", "-i", dev, "-n",
                              "-s", "0", "-U", "-w", path, "not arp"],
                             stdout=subprocess.DEVNULL, stderr=open(path + ".txt", "w"))
        self.procs.append(p)
        self.caps[label] = (p, path)
        time.sleep(1.0)
        return path

    def clamps(self, fwd_u=None, rev_u=None):
        """Namespace-local per-direction clamps on R: an IPv4 datagram of U
        above the clamp (or any fragment) vanishes silently in that
        direction."""
        rules = ["table inet t7i {", " chain clamp { type filter hook forward priority -10;"
                 " policy accept;", "  ip frag-off & 0x3fff != 0 drop"]
        if fwd_u:
            rules.append('  iifname "ra" oifname "rb" meta l4proto udp ip length > %d drop'
                         % (fwd_u + 28))
        if rev_u:
            rules.append('  iifname "rb" oifname "ra" meta l4proto udp ip length > %d drop'
                         % (rev_u + 28))
        rules += [" }", "}"]
        path = os.path.join(self.dir, "clamps.nft")
        with open(path, "w") as f:
            f.write("\n".join(rules) + "\n")
        self.ex("r", "nft", "-f", path)

    def segment(self):
        """X and S behind B: B forwards the segment, X has MTU 1000 toward S."""
        for s in "xs":
            task6_lab.sh(["ip", "netns", "add", self.ns[s]])
            self.lab.created(self.ns[s])
            self.ex(s, "ip", "link", "set", "lo", "up")
        task6_lab.sh(["ip", "link", "add", "bx", "netns", self.ns["b"], "type", "veth", "peer",
                      "name", "xb", "netns", self.ns["x"]])
        task6_lab.sh(["ip", "link", "add", "xs", "netns", self.ns["x"], "type", "veth", "peer",
                      "name", "eth0", "netns", self.ns["s"]])
        self.ex("b", "ip", "link", "set", "bx", "up")
        self.ex("b", "ip", "addr", "add", self.seg["b"] + "/30", "dev", "bx")
        self.ex("x", "ip", "link", "set", "xb", "up")
        self.ex("x", "ip", "addr", "add", self.seg["x"] + "/30", "dev", "xb")
        self.ex("x", "ip", "link", "set", "xs", "mtu", str(SEGMENT_MTU), "up")
        self.ex("x", "ip", "addr", "add", self.seg["xs"] + "/24", "dev", "xs")
        self.ex("s", "ip", "link", "set", "eth0", "mtu", str(SEGMENT_MTU), "up")
        self.ex("s", "ip", "addr", "add", self.seg["s"] + "/24", "dev", "eth0")
        self.ex("s", "ip", "route", "add", "default", "via", self.seg["xs"])
        self.ex("b", "ip", "route", "add", self.segnet, "via", self.seg["x"])
        self.ex("x", "ip", "route", "add", self.inner4["a"] + "/32", "via", self.seg["b"])
        for s in "bx":
            self.ex(s, "sysctl", "-q", "-w", "net.ipv4.ip_forward=1")

    def start_peer(self, binary, kind):
        if kind == "amneziawg-go":
            return self.start("b", binary, kind="amneziawg-go")
        return self.start("b", binary, kind="legacy")


class Lab7I(task6_lab.Lab):
    def __init__(self, ev, src, args):
        super().__init__(ev, src, args)
        self.observations = {}

    def next_cell(self, name):
        with self.lock:
            self.k += 1
            return Cell7I(self, name, self.k)

    def peers(self):
        """The unchanged peers' identities, recorded before use."""
        out = {}
        for key, label in (("old_boringtun", "old_boringtun"), ("awg_go", "awg_go"),
                           ("awg31_go", "awg31_go")):
            path = getattr(self.args, key, None)
            if not path or not os.path.isfile(path) or not os.access(path, os.X_OK):
                raise SetupError("missing prerequisite: %s is not an executable (%r)" % (label, path))
            with open(path, "rb") as f:
                out[label] = {"path": path, "sha256": hashlib.sha256(f.read()).hexdigest()}
        out["old_boringtun"]["revision"] = getattr(self.args, "old_revision", None)
        for key in ("awg_go", "awg31_go"):
            why = self.oracle_provenance(key)
            if why:
                raise SetupError(why)
            out[key]["go_version_m"] = self.meta.get(key, {}).get("go_version_m")
        self.meta["peers"] = out
        return out

    def build_candidate(self):
        work = getattr(self.args, "work_dir", None) or self.ev
        tgt = os.path.join(work, "target-cli")
        r = subprocess.run(["cargo", "+stable", "build", "--locked", "-p", "boringtun-cli"],
                           cwd=self.src, env=dict(os.environ, CARGO_TARGET_DIR=tgt),
                           stdout=open(os.path.join(self.ev, "build-cli.log"), "w"),
                           stderr=subprocess.STDOUT)
        if r.returncode != 0:
            raise SetupError("candidate CLI build failed")
        self.cli = os.path.join(tgt, "debug", "boringtun-cli")
        with open(self.cli, "rb") as f:
            self.meta["cli_sha256"] = hashlib.sha256(f.read()).hexdigest()

    # ------------------------------------------------------------ one cell

    def echo_cell(self, cid, fwd=1472, rev=1472, peer="old", target="tunnel",
                  scope="tunnel_host", block_echo=False, family=4, awg="", fallback=None,
                  until="window", goal=1200, limit=900, linger=60, ping=False,
                  observe_handshakes=0):
        c = self.next_cell(cid)
        obs = {"cell": cid, "fwd_u": fwd, "rev_u": rev}
        s4 = 64 if "s4=64" in awg else 0
        try:
            c.topology()
            c.clamps(fwd if fwd < 1472 else None, rev if rev < 1472 else None)
            c.segment()
            c.full_capture("r", "ra", "ra")
            c.full_capture("r", "rb", "rb")
            c.start("a", self.cli, connected=True)
            binary = {"old": self.args.old_boringtun, "awg": self.args.awg_go,
                      "awg31": self.args.awg31_go}[peer]
            c.start_peer(binary, "amneziawg-go" if peer.startswith("awg") else "legacy")
            c.full_capture("a", c.ifname["a"], "tun-a")
            c.full_capture("b", c.ifname["b"], "tun-b")
            if target == "tunnel":
                dst = c.inner4["b"] if family == 4 else c.inner6["b"]
            elif target == "beyond":
                dst = c.seg["s"]
            else:  # no responder: in B's tunnel prefix, assigned to nobody
                dst = "10.250.%d.77" % c.k
            source = c.inner4["a"] if family == 4 else c.inner6["a"]
            if block_echo:
                rules = ("table inet t7iblock {\n chain in { type filter hook input priority 0;"
                         " policy accept;\n  icmp type echo-request drop\n"
                         "  icmpv6 type echo-request drop\n }\n}\n")
                path = os.path.join(c.dir, "block.nft")
                with open(path, "w") as f:
                    f.write(rules)
                c.ex("b", "nft", "-f", path)
            extra_ips = "allowed_ip=%s\n" % c.segnet if target == "beyond" else ""
            if target == "none":
                extra_ips = "allowed_ip=%s/32\n" % dst
            if awg:
                # Device keys precede any peer section.
                for side in "ab":
                    reply = c.uapi(side, "set=1\n%s\n" % awg)
                    if "errno=0" not in reply:
                        raise SetupError("AWG device keys refused on %s: %r" % (side, reply))
            c.configure("b", 4)
            keys = ("pmtu_policy=endpoint_preferred\npmtu_activate=true\npmtu_secondary=echo\n"
                    "pmtu_secondary_target=%s\npmtu_secondary_scope=%s\n%s%s"
                    % (dst, scope, extra_ips,
                       "pmtu_fallback_u=%d\n" % fallback if fallback else ""))
            c.configure("a", 4, keys)
            if ping:
                # A user ping toward the target before E fails: delivered,
                # never claimed.
                r = c.ex("a", "ping", "-c", "3", "-i", "0.5", "-W", "3", "-s", "64", dst,
                         check=False, timeout=30)
                obs["user_ping_rc"] = r.returncode
                obs["user_ping_received"] = r.stdout.count("bytes from")
                st = summarize(c.status("a"))
                obs["claimed_after_ping"] = st["claims"]["claimed"]
            c.app_recv("b", 3600)
            c.app_send("a", 100, count=1800, interval=2.0, tag=1, wait=False)
            t0 = time.time()
            obs["observed"], st = self.observe(c, until, goal, limit, linger)
            obs["completed"] = obs["observed"]["condition_met"]
            obs["elapsed_ms"] = int((time.time() - t0) * 1000)
            obs["final"] = summarize(st)
            if observe_handshakes:
                c.ex("a", "pkill", "-f", "app-send", check=False)
                time.sleep(observe_handshakes)
                obs["final_after_idle"] = summarize(c.status("a"))
        finally:
            c.stop()
        obs["delivered_b"] = len(c.received("b"))
        ra, rb = c.pcap("ra"), c.pcap("rb")
        obs["icmp_on_r"] = sum(1 for p in ra + rb if p.get("icmp_type") is not None
                               and p["family"] == 4 and p["proto"] == 1)
        obs["outer_fragments"] = sum(1 for p in ra if p["fragment"])
        obs["max_u_rb"] = max([p.get("u") or 0 for p in rb if p.get("sport") == WG_A] or [0])
        obs["max_u_ra"] = max([p.get("u") or 0 for p in ra if p.get("sport") == WG_B] or [0])
        def form(addr):
            a = ipaddress.ip_address(addr)
            return a.packed.hex() if a.version == 6 else str(a)
        orc = oracle(c.caps["tun-b"][1], form(source), form(dst))
        obs["oracle"] = orc
        obs["mapping"] = mapping(ra, orc["request_lens"], s4)
        b_inits = [p for p in ra + rb if p.get("sport") == WG_B and p.get("first") == 1]
        obs["b_handshake_inits"] = len(b_inits)
        return cid, obs

    def observe(self, c, until, goal, limit, linger):
        """Sample A's status every second for at most `limit` seconds and
        summarize what tier I established. Under Branch R (D-SEL2
        unapproved) every rekey (about 120 s) restarts E, so a search is
        observed over a window rather than required to complete:
        `window` runs the whole window; `confirm` stops `linger` seconds
        after I has confirmed `goal` or more; `fallback` stops at the local
        fallback that follows an unreachable secondary (not the fallback A
        reports before its transport qualifies) and `ready` at secondary
        readiness."""
        trace, last = [], {}
        seen = {"i_confirmed_max": None, "scopes_seen": set(), "states_seen": set(),
                "secondary_ready_seen": False, "session_generations": set(),
                "operational_max": None}
        met, stop = False, None
        end = time.time() + limit
        while time.time() < end and (stop is None or time.time() < stop):
            try:
                raw = c.status("a")
                s = summarize(raw)
            except (OSError, SetupError):
                time.sleep(1)
                continue
            last = raw
            trace.append((round(time.time(), 1), s["state"], s["tier"], s["scope"],
                          s["confirmed_u"], s["operational_u"], s["secondary_state"]))
            seen["states_seen"].add(s["state"])
            seen["session_generations"].add(raw.get("pmtu_session_generation"))
            if s["secondary_state"] == "ready":
                seen["secondary_ready_seen"] = True
            if s["tier"] == "i" and s["confirmed_u"] is not None:
                cur = seen["i_confirmed_max"]
                seen["i_confirmed_max"] = max(cur or 0, s["confirmed_u"])
                seen["scopes_seen"].add(s["scope"])
            if s["operational_u"] is not None:
                seen["operational_max"] = max(seen["operational_max"] or 0, s["operational_u"])
            cond = {"window": seen["i_confirmed_max"] is not None,
                    "confirm": (seen["i_confirmed_max"] or 0) >= goal,
                    "fallback": (s["state"] == "local_fallback"
                                 and s["secondary_state"] == "unreachable"),
                    "ready": s["secondary_state"] == "ready"}[until]
            if cond and not met:
                met = True
                if until != "window":
                    stop = time.time() + (linger if until == "confirm" else 0)
            time.sleep(1)
        with open(os.path.join(c.dir, "status-trace.json"), "w") as f:
            json.dump({"trace": trace, "final": last}, f)
        seen["condition_met"] = met
        seen["scopes_seen"] = sorted(x for x in seen["scopes_seen"] if x)
        seen["states_seen"] = sorted(x for x in seen["states_seen"] if x)
        seen["session_generations"] = len([x for x in seen["session_generations"] if x])
        if not last:
            raise SetupError("no status was ever read from A")
        return seen, last

    CELLS = {
        "t7-i-tunnel-host-v4-asym-a": dict(fwd=1472, rev=1252),
        "t7-i-tunnel-host-v4-asym-b": dict(fwd=1252, rev=1472),
        "t7-i-echo-blocked": dict(block_echo=True, fallback=1300, until="fallback", limit=600),
        "t7-i-ptb-blocked-echo-allowed": dict(fwd=1392, rev=1392),
        "t7-i-beyond-peer-segment": dict(target="beyond", scope="beyond_peer"),
        "t7-i-no-responder": dict(target="none", scope="beyond_peer", fallback=1300,
                                  until="fallback", limit=600),
        "t7-i-user-ping-delivered": dict(ping=True, until="ready", limit=600),
        "t7-i-stock-wg-plain": dict(peer="awg", until="confirm", limit=600),
        "t7-i-awg-s4-64": dict(peer="awg31", awg="s4=64" + chr(10), until="confirm", limit=600),
        "t7-i-ipv6-inner": dict(family=6, until="confirm", limit=600),
        "t7-i-remote-handshake-observation": dict(until="ready", limit=600, observe_handshakes=200),
    }

    def run_cells(self, ids):
        out = {}
        try:
            self.peers()
            self.build_candidate()
        except SetupError as e:
            return {cid: {"cell": cid, "incomplete": "setup: %s" % e} for cid in ids}
        for cid in ids:
            spec = self.CELLS.get(cid)
            if spec is None:
                out[cid] = {"cell": cid, "incomplete": "unknown cell"}
                continue
            try:
                _, obs = self.echo_cell(cid, **spec)
            except (SetupError, task6_pcap.CaptureError, OSError, subprocess.SubprocessError,
                    ValueError) as e:
                obs = {"cell": cid, "incomplete": "setup: %s: %s" % (type(e).__name__, e)}
            out[cid] = obs
            print("%-40s %s" % (cid, json.dumps(obs, sort_keys=True)[:400]), flush=True)
        return out

    def cleanup(self):
        pass


def default(o):
    if isinstance(o, bytes):
        return o.hex()
    raise TypeError(type(o).__name__)
