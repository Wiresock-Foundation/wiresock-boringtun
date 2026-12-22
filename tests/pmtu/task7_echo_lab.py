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
product's claim), captures on both sides of R, on A's and B's tunnel
interfaces and, for a target beyond the peer, on S itself (decoded by
task6_pcap.py), and an independent stdlib oracle of the echo bytes on B's
tunnel and at S (request layout, the reply's source, checksum and
byte-identical payload) and of the outer mapping U = L + 32 + S4, each
request correlated with its own outer datagram. Setup problems raise and
leave a cell INCOMPLETE; they are never a verdict.

Every decisive observation is derived from the cell's own witness files
(`derive`): the status samples, the captures with tcpdump's final reports,
the application receiver and the ping record. A run records each cell's
files by role, path, size and digest (`inventory`); the offline evaluator
re-derives every observation from exactly those files, so a summary alone
never stands in for a missing or contradicting witness.
"""

import hashlib
import ipaddress
import json
import os
import re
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
# The stage's lab tag: cell k's namespaces and interfaces start with it.
LAB_TAG = "t7i"
SEGMENT_MTU = 1000
# An outer datagram reaches B's side of R at most this long before B's
# tunnel shows the inner packet it carries.
MAP_WINDOW_S = 0.5
# An inner packet B's tunnel shows again this soon is B's own copy (a
# hairpin toward an unassigned address), not a second transmission.
HAIRPIN_S = 1.0
WG_INITIATION_U = 148
WG_DATA = 4
# The application stream A sends to B in every cell (task6_lab app-send).
APP = {"len": 100, "tag": 1, "count": 1800, "interval": 2.0, "port": APP_PORT}
SHA256_HEX = re.compile(r"[0-9a-f]{64}\Z")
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


def summarize(st, unmatched=UNMATCHED):
    """The product's claim, parsed strictly; `unmatched` are the reasons the
    configured tier's counter line lists."""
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
                                    unmatched),
    }


class Fold:
    """What A's status showed over a window (Branch R: a search is observed,
    not required to complete). Fed sample by sample while a cell runs, and
    replayed from the recorded samples offline, so both give the same
    result. `until`: `window` is met once the tier (`tier`, I unless stage 7.R
    says R) confirmed anything; `confirm` once it confirmed `goal` or more; `fallback` at the local fallback that
    follows an unreachable secondary (not the fallback A reports before its
    transport qualifies); `ready` at secondary readiness."""

    def __init__(self, until, goal, tier="i", unmatched=UNMATCHED):
        self.until, self.goal, self.tier, self.unmatched = until, goal, tier, unmatched
        self.top = tier + "_confirmed_max"
        self.met = False
        self.seen = {self.top: None, "scopes_seen": set(), "states_seen": set(),
                     "secondary_ready_seen": False, "session_generations": set(),
                     "operational_max": None}

    def add(self, raw):
        """Fold one raw status sample; whether the stop condition holds now.
        Raises SetupError for a sample that does not parse."""
        s = summarize(raw, self.unmatched)
        seen = self.seen
        seen["states_seen"].add(s["state"])
        seen["session_generations"].add(raw.get("pmtu_session_generation"))
        if s["secondary_state"] == "ready":
            seen["secondary_ready_seen"] = True
        if s["tier"] == self.tier and s["confirmed_u"] is not None:
            seen[self.top] = max(seen[self.top] or 0, s["confirmed_u"])
            seen["scopes_seen"].add(s["scope"])
        if s["operational_u"] is not None:
            seen["operational_max"] = max(seen["operational_max"] or 0, s["operational_u"])
        cond = {"window": seen[self.top] is not None,
                "confirm": (seen[self.top] or 0) >= self.goal,
                "fallback": (s["state"] == "local_fallback"
                             and s["secondary_state"] == "unreachable"),
                "ready": s["secondary_state"] == "ready"}[self.until]
        self.met = self.met or cond
        return cond

    def result(self):
        seen = dict(self.seen)
        seen["condition_met"] = self.met
        seen["scopes_seen"] = sorted(x for x in seen["scopes_seen"] if x)
        seen["states_seen"] = sorted(x for x in seen["states_seen"] if x)
        seen["session_generations"] = len([x for x in seen["session_generations"] if x])
        return seen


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


def forwarding_digest(ip):
    """SHA-256 of an IP packet with the fields a forwarding hop rewrites
    zeroed -- IPv4 TTL and header checksum, IPv6 hop limit -- so a copy B
    forwards back out of its tunnel matches the packet it received."""
    b = bytearray(ip)
    if b and b[0] >> 4 == 4 and len(b) >= 20:
        b[8] = 0
        b[10:12] = bytes(2)
    elif b and b[0] >> 4 == 6 and len(b) >= 40:
        b[7] = 0
    return hashlib.sha256(bytes(b)).hexdigest()


def oracle(b_tun_path, source, target, requests_out=None):
    """The echo exchange as B's tunnel saw it: every request's layout
    (section 4.2/7.2) and, for each, a reply from the target carrying the
    identical payload (RFC 792 / RFC 4443 section 4.2). `requests_out`, a
    list, receives each request's (timestamp, inner length,
    `forwarding_digest` of the inner packet)."""
    raws = raw_ips(b_tun_path)
    pkts = [(ts, echo_fields(ip)) for ts, ip in raws]
    digests = [forwarding_digest(ip) for _, ip in raws]
    reqs = [(ts, f) for ts, f in pkts if f and f["type"] == "request"
            and f["src"] == source and f["dst"] == target]
    req_digests = [dg for (ts, f), dg in zip(pkts, digests) if f and f["type"] == "request"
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
    if requests_out is not None:
        requests_out.extend((ts, f["len"], dg) for (ts, f), dg in zip(reqs, req_digests))
    return {"requests": len(reqs), "request_lens": sorted(set(lens)),
            "first_len": lens[0] if lens else None, "layout_ok": not layout_bad and bool(reqs),
            "layout_bad": layout_bad[:8], "answered": len(answered),
            "answered_lens": sorted(set(answered)), "max_answered_len": max(answered) if answered else 0,
            "reply_from_target": wrong_source == 0 and bool(answered)}


def s_oracle(s_path, source, target, b_requests):
    """The echo exchange at the beyond-peer endpoint S itself: which
    requests reached it, and the replies it originated -- from the target,
    code 0, valid checksums, the request's exact length and payload. B
    observing a request is not S receiving it: `not_reached_lens` are the
    lengths B's tunnel showed that never arrived at S."""
    pkts = [echo_fields(ip) for _, ip in raw_ips(s_path)]
    reqs = [f for f in pkts if f and f["type"] == "request"
            and f["src"] == source and f["dst"] == target]
    reps = [f for f in pkts if f and f["type"] == "reply" and f["dst"] == source]
    answered, bad = [], 0
    for f in reqs:
        match = [r for r in reps if r["id"] == f["id"] and r["seq"] == f["seq"]
                 and r["payload"] == f["payload"]]
        if match:
            answered.append(f["len"])
            if any(not (r["src"] == target and r["ip_ok"] and r["icmp_ok"] and r["code"] == 0
                        and r["len"] == f["len"]) for r in match):
                bad += 1
    reached = {f["len"] for f in reqs}
    not_reached = sorted({r[1] for r in b_requests} - reached)
    return {"requests": len(reqs), "request_lens": sorted(reached),
            "max_request_len": max(reached, default=0), "answered": len(answered),
            "max_answered_len": max(answered, default=0),
            "replies_ok": bool(answered) and bad == 0, "seen_at_b": len(b_requests),
            "not_reached_lens": not_reached[:8], "not_reached_max": max(not_reached, default=0)}


def datagrams(path):
    """Every unfragmented UDP datagram of a complete full capture: its time,
    ports, payload size U, first payload byte and payload digest (the
    packet identity used to follow one datagram across interfaces)."""
    out = []
    for ts, ip in raw_ips(path):
        v = ip[0] >> 4
        if v == 4 and len(ip) >= 28 and ip[9] == 17:
            ihl = (ip[0] & 0x0F) * 4
            flags = struct.unpack("!H", ip[6:8])[0]
            if flags & 0x3FFF:
                continue
            total = struct.unpack("!H", ip[2:4])[0]
            udp = ip[ihl:total]
        elif v == 6 and len(ip) >= 48 and ip[6] == 17:
            udp = ip[40:40 + struct.unpack("!H", ip[4:6])[0]]
        else:
            continue
        if len(udp) < 8:
            continue
        sport, dport = struct.unpack("!HH", udp[:4])
        payload = bytes(udp[8:])
        if v == 4:
            src, dst = socket_ntoa(4, ip[12:16]), socket_ntoa(4, ip[16:20])
        else:
            src, dst = socket_ntoa(6, ip[8:24]), socket_ntoa(6, ip[24:40])
        out.append({"ts": ts, "src": src, "dst": dst, "sport": sport, "dport": dport,
                    "u": len(payload), "first": payload[0] if payload else None,
                    "head": payload[:80].hex(), "digest": hashlib.sha256(payload).hexdigest()})
    return out


def socket_ntoa(family, raw):
    return str(ipaddress.ip_address(bytes(raw)))


def inner_packets(path, sources):
    """Every packet from one of the inner addresses `sources` (in `_form`
    notation; the peer's every routed address, both families) on a
    complete tunnel capture: (timestamp, IP length, `forwarding_digest`)."""
    sources = {sources} if isinstance(sources, str) else set(sources)
    out = []
    for ts, ip in raw_ips(path):
        v = ip[0] >> 4
        if v == 4 and len(ip) >= 20:
            src = ".".join(map(str, ip[12:16]))
        elif v == 6 and len(ip) >= 40:
            src = ip[8:24].hex()
        else:
            continue
        if src in sources:
            out.append((ts, len(ip), forwarding_digest(ip)))
    return out


def inner_packets_to(path, dests):
    """Every packet to one of the inner addresses `dests` (in `_form`
    notation, both families) on a complete tunnel capture -- on B's tunnel,
    everything B's tunnel sends toward A, which only datagrams B -> A can
    carry, valid or not: (timestamp, IP length, SHA-256 of the whole
    captured IP packet). The digest is the raw one, nothing normalized: it
    tells a byte-identical copy of a reply from any other packet."""
    dests = {dests} if isinstance(dests, str) else set(dests)
    out = []
    for ts, ip in raw_ips(path):
        v = ip[0] >> 4
        if v == 4 and len(ip) >= 20:
            dst = ".".join(map(str, ip[16:20]))
        elif v == 6 and len(ip) >= 40:
            dst = ip[24:40].hex()
        else:
            continue
        if dst in dests:
            out.append((ts, len(ip), hashlib.sha256(ip).hexdigest()))
    return out


def _hops(ip):
    return ip[8] if ip[0] >> 4 == 4 else ip[7]


def forwarded_copies(path, source, target, b_addrs, window=HAIRPIN_S):
    """Echo requests that B's tunnel shows a second time because B forwarded
    them back out, established by the packets themselves: a request
    observation from `source` to `target`; a later observation within
    `window` equal to it but for the forwarding fields
    (`forwarding_digest`), with its TTL exactly one lower and a valid
    header checksum; and an ICMP redirect from one of B's inner addresses
    `b_addrs` to `source`, within `window` after the request, quoting that
    request's addresses, protocol, IP identification and first eight ICMP
    bytes. Anything less -- an identical repeat, a copy without the hop
    change, no redirect -- is not a copy. IPv6 has no such evidence here and
    is never discounted. Returns ({(time, digest) of each copy}, [pairs])."""
    reqs, redirects = [], []
    for ts, ip in raw_ips(path):
        if ip[0] >> 4 != 4 or len(ip) < 28:
            continue
        ihl = (ip[0] & 0x0F) * 4
        src, dst = ".".join(map(str, ip[12:16])), ".".join(map(str, ip[16:20]))
        if (ip[9] == 1 and ip[ihl] == 5 and src in b_addrs and dst == source
                and len(ip) >= ihl + 8 + 28):
            q = ip[ihl + 8:]
            qihl = (q[0] & 0x0F) * 4
            redirects.append((ts, (bytes(q[12:20]), bytes(q[4:6]), q[9],
                                   bytes(q[qihl:qihl + 8]))))
        f = echo_fields(ip)
        if f and f["type"] == "request" and f["src"] == source and f["dst"] == target:
            reqs.append((ts, ip))
    copies, pairs, taken = set(), [], set()
    for i, (t1, a) in enumerate(reqs):
        if i in taken:
            continue
        ihl = (a[0] & 0x0F) * 4
        quote = (bytes(a[12:20]), bytes(a[4:6]), a[9], bytes(a[ihl:ihl + 8]))
        if not any(0 <= tr - t1 <= window and q == quote for tr, q in redirects):
            continue
        for j in range(i + 1, len(reqs)):
            t2, b = reqs[j]
            if j in taken or t2 - t1 > window:
                continue
            if (forwarding_digest(b) == forwarding_digest(a) and _hops(b) == _hops(a) - 1
                    and csum(bytes(b[:ihl])) == 0):
                taken.update((i, j))
                copies.add((t2, forwarding_digest(b)))
                pairs.append({"t_in": round(t1, 6), "t_copy": round(t2, 6), "ttl_in": _hops(a),
                              "ttl_copy": _hops(b), "redirect_quotes_request": True})
                break
    return copies, pairs


def carrier_us(length, s4):
    """Every U a WireGuard data datagram carrying an inner packet of
    `length` bytes could have from any sender at any MTU: the exact seal
    the echo uses, the standard padding to a multiple of 16, or that padding
    capped at an MTU anywhere in between. Competing traffic is accounted
    over this whole range (conservative: it can only withhold a witness; stage 7.R passes a wider
    range where AmneziaWG padding leaves the size open);
    a return is attributed only at the one U its sender produces
    (`sender_return_us`)."""
    return set(range(length + 32 + s4, 32 + -(-length // 16) * 16 + s4 + 1))


# The unchanged peer each cell's `peer` names: its lab identity label and
# implementation. All three pad the plaintext they seal with wireguard-go's
# `calculatePaddingSize` when no AmneziaWG padding range is configured
# (`wg_padded`): amneziawg-go reads its TUN MTU per packet, the legacy
# BoringTun keeps a snapshot of it refreshed every second
# (`content_padding_mtu`).
SENDERS = {"old": ("old_boringtun", "legacy-boringtun"),
           "awg": ("awg_go", "amneziawg-go"),
           "awg31": ("awg31_go", "amneziawg-go")}
# The implementation behind each lab label: one binary is never two kinds.
PEER_KINDS = {label: kind for label, kind in SENDERS.values()}
# Device keys that leave that padding rule as it is: S4 moves the message
# behind its junk prefix but pads nothing. Any other key (a padding range,
# random trailers, header protection...) leaves the return size open, and
# the cell's returns are not attributed.
PADDING_NEUTRAL_KEYS = ("s4",)


def wg_padded(length, mtu):
    """The plaintext length a sender seals an inner packet of `length`
    bytes as, at TUN MTU `mtu` (wireguard-go `calculatePaddingSize`, which
    the legacy BoringTun's `content_padding` mirrors): rounded up to a
    multiple of 16, never past the MTU, measured on the last MTU unit."""
    last = length % mtu if mtu and length > mtu else length
    padded = -(-last // 16) * 16
    if mtu and padded > mtu:
        padded = mtu
    return length + padded - last


def _link(raw, ifname, when):
    """The (ifindex, MTU) of `ifname` from `ip -j -d link show dev` output
    `raw`; raises SetupError when it is not exactly that interface."""
    try:
        links = json.loads(raw)
    except (TypeError, ValueError):
        raise SetupError("sender.json: B's TUN %s is not a readable kernel record" % when)
    if (not isinstance(links, list) or len(links) != 1 or not isinstance(links[0], dict)
            or links[0].get("ifname") != ifname):
        raise SetupError("sender.json: B's TUN %s is not interface %s alone" % (when, ifname))
    index, mtu = links[0].get("ifindex"), links[0].get("mtu")
    if not all(isinstance(v, int) and not isinstance(v, bool) and v > 0 for v in (index, mtu)):
        raise SetupError("sender.json: B's TUN %s has no index and MTU" % when)
    return index, mtu


def sender_digest_error(label, digest, peers):
    """Why `digest` is not the binary the run recorded for peer `label`
    before use (`peers`: the run's `meta.lab.peers`, as `Lab7I.peers`
    hashed each executable), or None. Offline, from the record alone: a
    missing or malformed record, a digest the run also recorded for a peer
    of another implementation, or another binary than the label's."""
    if not isinstance(peers, dict):
        return "the run recorded no peer binaries (meta.lab.peers)"
    entry = peers.get(label)
    if not isinstance(entry, dict):
        return "the run recorded no peer %s" % label
    want = entry.get("sha256")
    if not isinstance(want, str) or not SHA256_HEX.match(want):
        return "the run recorded no sha256 for peer %s" % label
    for other in sorted(k for k in peers if k != label):
        rec = peers[other]
        if isinstance(rec, dict) and rec.get("sha256") == want and \
                PEER_KINDS.get(other) != PEER_KINDS.get(label):
            return "the run recorded one binary for peers %s and %s" % (label, other)
    if digest != want:
        return "sender.json binds binary %s, the run recorded %s for peer %s" \
            % (digest, want, label)
    return None


def sender_return_us(spec, cell, sender, tun_b_report, peers, neutral=PADDING_NEUTRAL_KEYS):
    """The returning datagram's U for an echo reply of `length` bytes, as
    a function of `length`: the one U the cell's actual sender seals it as
    (`wg_padded` at its TUN MTU, plus 32 and S4). Every input is in the
    cell's own witnesses: `sender` (sender.json: the peer's identity, the
    device keys it was given, and the kernel's record of B's TUN when the
    run began and when it stopped) and B's tunnel capture report, which
    names the interface it captured. The binary digest must be the one the
    run recorded for that peer (`peers`, `sender_digest_error`). Raises
    SetupError -- the cell is INCOMPLETE -- when a fact is missing,
    inconsistent or leaves the size open: another peer or binary, unknown
    device keys, an interface that is not the captured one, or an MTU that
    changed during the cell."""
    if not isinstance(sender, dict):
        raise SetupError("sender.json is not a record")
    peer = spec["peer"]
    if sender.get("peer") != peer or (sender.get("label"), sender.get("kind")) != \
            SENDERS.get(peer, (None, None)):
        raise SetupError("sender.json does not name cell peer %r (%s)" % (peer, SENDERS.get(peer)))
    if not isinstance(sender.get("binary_sha256"), str) or \
            not SHA256_HEX.match(sender["binary_sha256"]):
        raise SetupError("sender.json binds no peer binary digest")
    why = sender_digest_error(sender["label"], sender["binary_sha256"], peers)
    if why:
        raise SetupError(why)
    keys = sender.get("device_keys")
    if keys != spec["awg"]:
        raise SetupError("sender.json records device keys %r, not the cell's %r"
                         % (keys, spec["awg"]))
    s4 = 0
    for line in keys.split("\n"):
        if not line:
            continue
        k, _, v = line.partition("=")
        if k not in neutral:
            raise SetupError("device key %r leaves the sender's padding open" % k)
        if not v.isdigit():
            raise SetupError("device key %r has no numeric value" % k)
        s4 = int(v) if k == "s4" else s4
    if s4 != cell["s4"]:
        raise SetupError("sender.json gives S4 %d, the cell %r" % (s4, cell["s4"]))
    ifname = sender.get("ifname")
    if not isinstance(ifname, str) or not ifname:
        raise SetupError("sender.json names no TUN interface")
    if not re.search(r"listening on %s," % re.escape(ifname), tun_b_report):
        raise SetupError("B's tunnel capture is not of interface %s" % ifname)
    before = _link(sender.get("link_before"), ifname, "record at the start")
    after = _link(sender.get("link_after"), ifname, "record at the stop")
    if before[0] != after[0]:
        raise SetupError("B's TUN %s is not one interface from start to stop (index %d, %d)"
                         % (ifname, before[0], after[0]))
    if before[1] != after[1]:
        raise SetupError("B's TUN MTU changed during the cell (%d, %d): the sender's padding "
                         "is not determined" % (before[1], after[1]))
    mtu = before[1]
    return lambda length: {wg_padded(length, mtu) + 32 + s4}


def flow_times(packets, sport, dport, src=None, dst=None):
    """{payload digest: every time a capture's `packets` show it, in order}
    on one outer flow and direction: these ports and, when given, exactly
    these source and destination addresses. The same bytes on any other flow
    are no observation of the datagram, neither for nor against it."""
    seen = {}
    for d in packets:
        if (d["sport"], d["dport"]) == (sport, dport) and \
                (not src or (d.get("src"), d.get("dst")) == (src, dst)):
            seen.setdefault(d["digest"], []).append(d["ts"])
    return {digest: sorted(ts) for digest, ts in seen.items()}


def mapping(ra, rb, requests, inner, s4, type_known=True, a_port=WG_A, b_port=WG_B,
            a_addr=None, b_addr=None, window=MAP_WINDOW_S, copies=(), proven_out=None,
            carriers_of=carrier_us):
    """Which outer datagram carried each echo request B's tunnel showed.

    `requests` are (timestamp t, inner length L, packet digest); `inner` is
    every packet from any inner address the peer routes to B, both
    families, on B's tunnel, the same way. An
    outer payload digest identifies one datagram across R, but nothing in it
    names the inner packet inside, so a carrier is accepted only under
    verified isolation:

    - candidates: A -> B datagrams on R's B side (`rb`) of U = L + 32 + S4,
      in [t - window, t], whose bytes R received from A (`ra`) no later --
      on both sides by ports and, when given, outer addresses
      (`flow_times`) --, and -- when the profile
      leaves the header readable (`type_known`: no header protection or
      custom H4) -- a WireGuard data message at offset S4;
    - competitors: any other inner packet from the peer on B's tunnel
      within [t - window, t + window] that a datagram of that U could carry
      (`carrier_us`), in either family, another echo request or an
      identical repeat included.

    A candidate is an outer payload identity -- the SHA-256 of the whole
    datagram payload -- not a capture row: rows carrying the same bytes are
    one datagram seen again, and one datagram carries one request. Requests
    are taken in time order; an identity an earlier request's carrier
    already is cannot carry another. An identity crossed R when the whole
    captures first show it, whether or not any request was credited with
    it: one R's B side showed before t - window, or R received from A more
    than `window` before that first crossing, is a repeat of an earlier
    datagram and no candidate.

    Exactly one candidate identity, unused by another request, whose first
    crossing R's two sides show in order, and no competitor: proven, and the
    carrier is named by that first crossing. No candidate row at all: the
    request did not travel sealed as U -- a measured failure (`mapped`
    false). Otherwise (several identities, only identities another request
    already used (`reused_outer`) or that crossed earlier (`earlier_outer`)
    -- a repeated payload cannot stand in for a missing carrier --, one
    R's B side showed before R received it (`out_of_order`), or competing
    inner traffic of that size) the carrier is unproven: `mapped` is
    withheld, so a check on it is incomplete, never a pass. `copies` are the
    observations `forwarded_copies` established as B forwarding a request
    back out (keys (time, digest)); they are reported apart and need no
    carrier. Nothing else is discounted. `proven_out`, a set, receives the
    (time, digest) of every request whose carrier is proven."""
    at_a = flow_times(ra, a_port, b_port, a_addr, b_addr)
    at_b = flow_times(rb, a_port, b_port, a_addr, b_addr)

    def forward(d):
        if d["sport"] != a_port or d["dport"] != b_port:
            return False
        if a_addr and (d.get("src"), d.get("dst")) != (a_addr, b_addr):
            return False
        if type_known:
            head = bytes.fromhex(d.get("head", ""))
            if len(head) <= s4 or head[s4] != WG_DATA:
                return False
        return d["digest"] in at_a and at_a[d["digest"]][0] <= d["ts"]
    cands = [d for d in rb if forward(d)]
    copy_keys = set(copies)
    real = [r for r in sorted(requests) if (r[0], r[2]) not in copy_keys]
    used, missing, unproven, carriers = set(), [], [], []
    for ts, length, digest in real:
        u = length + 32 + s4
        rows = [d for d in cands if d["u"] == u and ts - window <= d["ts"] <= ts]
        ids = {d["digest"] for d in rows}
        earlier = {x for x in ids if at_b[x][0] < ts - window or at_a[x][0] < at_b[x][0] - window}
        free = sorted(ids - used - earlier)
        reused, repeated = len(ids & used), len(earlier - used)
        disordered = len([x for x in free if at_a[x][0] > at_b[x][0]])
        rivals = [x for x in inner
                  if abs(x[0] - ts) <= window and (x[0], x[2]) != (ts, digest)
                  and (x[0], x[2]) not in copy_keys and u in carriers_of(x[1], s4)]
        if not rows:
            missing.append(length)
        elif len(free) != 1 or rivals or disordered:
            why = {"len": length, "candidates": len(free), "competing_inner": len(rivals)}
            for key, n in (("reused_outer", reused), ("earlier_outer", repeated),
                           ("out_of_order", disordered)):
                if n:
                    why[key] = n
            unproven.append(why)
        else:
            used.add(free[0])
            if proven_out is not None:
                proven_out.add((ts, digest))
            carriers.append({"len": length, "dt_ms": round((ts - at_b[free[0]][0]) * 1000, 3),
                             "outer_sha256_prefix": free[0][:12]})
    out = {"observed": len(requests), "requests": len(real), "proven": len(carriers),
           "unmapped_lens": sorted(set(missing))[:8], "unproven": unproven[:8],
           "unproven_count": len(unproven), "hairpin_copies": len(requests) - len(real),
           "window_s": window, "type_checked": type_known, "carriers": carriers}
    if missing or not real:
        out["mapped"] = False
    elif not unproven:
        out["mapped"] = True
    return out


def exact_reply(req, rep):
    """Whether echo fields `rep` are the target's exact reply to request
    `req` (RFC 792 / RFC 4443 section 4.2): its identifier, sequence and
    whole returned payload, the request's length, code 0, valid checksums,
    unfragmented."""
    return (rep["id"] == req["id"] and rep["seq"] == req["seq"]
            and rep["payload"] == req["payload"] and rep["len"] == req["len"]
            and rep["code"] == 0 and rep["ip_ok"] and rep["icmp_ok"]
            and not rep["mf"] and rep["offset"] == 0)


def exchanges(path, source, target):
    """Every distinct echo request from `source` to `target` a complete
    capture shows -- a byte-identical repeat or a forwarded copy of one
    request is the same request, keyed by identifier, sequence and payload
    -- with the time of the first exact reply from `target` that follows
    it (None when there is none) and that reply's whole captured IP packet
    digest (`reply_sha256`, raw: only a byte-identical copy shares it), in
    request order. A request's `digest` is its `forwarding_digest`, the key
    the forward mapping names it by."""
    reqs, reps = [], []
    for ts, ip in raw_ips(path):
        f = echo_fields(ip)
        if not f:
            continue
        if f["type"] == "request" and f["src"] == source and f["dst"] == target:
            reqs.append((ts, f, forwarding_digest(ip)))
        elif f["type"] == "reply" and f["src"] == target and f["dst"] == source:
            reps.append((ts, f, hashlib.sha256(ip).hexdigest()))
    out, seen = [], set()
    for ts, f, digest in reqs:
        key = (f["id"], f["seq"], f["payload"])
        if key in seen:
            continue
        seen.add(key)
        reply = next(((tr, rd) for tr, r, rd in reps if tr >= ts and exact_reply(f, r)),
                     (None, None))
        out.append({"t_request": ts, "len": f["len"], "digest": digest, "key": key,
                    "id": f["id"], "seq": f["seq"], "t_reply": reply[0],
                    "reply_sha256": reply[1]})
    return out


def returning(ra, rb, t_reply, length, s4, type_known, used, *, sent_us, a_port=WG_A,
              b_port=WG_B, a_addr=None, b_addr=None, window=MAP_WINDOW_S, reverse=(),
              reply_sha256=None, carriers_of=carrier_us):
    """The B -> A datagram that carried a reply B's tunnel showed at
    `t_reply` back across R, under the isolation rule `mapping` applies to a
    forward carrier. An outer payload digest identifies one datagram across
    R, but nothing in it names the inner packet inside, so:

    - candidates: B -> A datagrams on R's B side (`rb`) within `window`
      after `t_reply`, of the U the sender seals a reply of `length` bytes
      as (`sent_us`, from `sender_return_us`), a WireGuard data message when
      the header is readable, whose bytes R's A side (`ra`) shows within
      `window` after -- on both sides by ports and, when given, outer
      addresses (`flow_times`). A candidate is an outer payload identity -- the
      SHA-256 of the whole datagram payload -- not a capture row: rows
      carrying the same bytes are one datagram seen again, and an identity
      already taken for another reply (`used`, payload digests) carries no
      other. Nor does one either side of R showed before `t_reply`: the
      whole captures decide when a datagram first crossed, credited to a
      reply or not, and one that existed before this reply cannot hold it;
    - competitors: any other packet B's tunnel sends toward A (`reverse`,
      from `inner_packets_to`: every packet to A's routed addresses, a
      packet no exact reply included), in either family, that a candidate
      could carry: of a size whose `carrier_us` include the candidate's U,
      read no later than the candidate crossed R's B side and at most
      `window` before it (the delay a candidate may have after the reply
      itself). Only a byte-identical copy of this reply (`reply_sha256`,
      the SHA-256 of its whole captured IP packet) is the same reply and
      competes with nothing; a packet differing in any byte -- TTL or hop
      limit, a header checksum -- is another packet.

    Exactly one candidate identity and no competitor: (rb time, ra time) of
    its first crossing, and the identity is taken (`used`). No candidate
    row: None. Only identities another reply already took: "reused"; only
    such and ones that crossed before the reply: "earlier" -- a repeated
    payload cannot stand in for a missing return. Several identities, or a
    competing inner packet: "ambiguous". A first crossing R's two sides do
    not show in order within `window`: "disordered". Each way the return is
    not attributed, so the exchange is no witness."""
    us = set(sent_us)
    at_a = flow_times(ra, b_port, a_port, b_addr, a_addr)
    at_b = flow_times(rb, b_port, a_port, b_addr, a_addr)
    found = []
    for d in rb:
        if d["sport"] != b_port or d["dport"] != a_port:
            continue
        if a_addr and (d.get("src"), d.get("dst")) != (b_addr, a_addr):
            continue
        if d["u"] not in us or not t_reply <= d["ts"] <= t_reply + window:
            continue
        if type_known:
            head = bytes.fromhex(d.get("head", ""))
            if len(head) <= s4 or head[s4] != WG_DATA:
                continue
        if any(d["ts"] <= t <= d["ts"] + window for t in at_a.get(d["digest"], ())):
            found.append((d["digest"], d["u"], d["ts"]))
    if not found:
        return None
    unused = [f for f in found if f[0] not in used]
    if not unused:
        return "reused"
    free = [f for f in unused if min(at_b[f[0]][0], at_a[f[0]][0]) >= t_reply]
    if not free:
        return "earlier"
    rivals = [x for x in reverse if x[2] != reply_sha256
              and any(x[0] <= t <= x[0] + window and u in carriers_of(x[1], s4)
                      for _, u, t in free)]
    if len({f[0] for f in free}) != 1 or rivals:
        return "ambiguous"
    digest = free[0][0]
    t_rb, t_ra = at_b[digest][0], at_a[digest][0]
    if not t_rb <= t_ra <= t_rb + window:
        return "disordered"
    used.add(digest)
    return t_rb, t_ra


# Why an exchange whose return `returning` did not attribute is no witness.
UNATTRIBUTED = {
    "reused": "every candidate repeats the outer payload of another reply's return",
    "earlier": "every candidate repeats an outer payload that crossed R before the reply "
               "or in another reply's return",
    "ambiguous": "several candidates or competing reverse inner traffic",
    "disordered": "R's two sides do not show the candidate's first crossing in order",
}


def s_order(e, s, back, t_app):
    """Why the exchange S's own capture shows (`s`, from `exchanges`) cannot
    be the exchange B's tunnel shows (`e`, the same identifier, sequence and
    payload): B's tunnel sends the request, S receives it and replies, and
    only then does B's tunnel deliver the reply, which R returns (`back`, the
    (R's B side, R's A side) times of `returning`). Original capture
    timestamps, one host clock: equal timestamps are allowed where the clock
    cannot resolve the order, nothing earlier or later. None when it holds."""
    at = lambda t: "%+.6f s" % (t - t_app)  # noqa: E731
    if s["t_request"] < e["t_request"]:
        return "S's request at %s precedes B's request at %s" % (
            at(s["t_request"]), at(e["t_request"]))
    if s["t_reply"] > e["t_reply"]:
        why = "S's reply at %s follows B's reply at %s" % (at(s["t_reply"]), at(e["t_reply"]))
        if back:
            why += " and the router return at %s" % at(back[1])
        return why
    return None


def session_of(raw):
    """The session generation a status sample belongs to."""
    return raw.get("pmtu_session_generation")


def confirmations(samples, exch, s4, t_app, beyond=False, tier="i", unmatched=UNMATCHED,
                  generation=session_of):
    """Whether every confirmation of `tier` A's status shows rests on a
    witnessed exchange of its own size, and A's verified-claim count on
    witnessed exact replies.

    `exch` are `exchanges` on B's tunnel, each already marked: `missing`
    (why it is not a witnessed exchange: no exact reply, no proven forward
    carrier, for a target beyond the peer no exchange at S or one out of
    order with B's (`s_order`), no returning datagram at R's A side) or
    `t_returned` (when R's A side showed the reply's datagram; beyond the
    peer also `s_request` and `s_reply`, S's own times).

    A confirmation is the first sample of a session generation
    (`generation`, a function of the sample) that shows `tier` confirmed at U; later samples of that generation showing the same
    U are the same standing confirmation (a rekey restarts E, Branch R, and
    every generation confirms anew). It needs a witnessed exchange of
    L = U - 32 - S4 whose request came after the last sample of the previous
    generation and whose reply returned no later than the sample that first
    shows it; one exchange supports one confirmation. At every sample the
    verified-claim count may not exceed the witnessed exchanges returned by
    then (readiness included; a repeat, a forwarded copy, a fragment or a
    duplicate reply adds none). Beyond the peer, S's request and reply lie
    between B's request and B's reply, so inside the same interval. Each
    supported confirmation carries its `timeline` at capture precision.
    `supported` is present (true) only when both hold; otherwise
    `unsupported` names each confirmation or sample and the missing
    witness."""
    rel = lambda t: None if t is None else round(t - t_app, 3)  # noqa: E731
    fine = lambda t: round(t - t_app, 6)  # noqa: E731
    witnessed = sorted(e["t_returned"] for e in exch if not e.get("missing"))
    episodes, seen = [], set()
    gen, lower, last, worst = object(), None, None, None
    for t, raw in samples:
        s = summarize(raw, unmatched)
        g = generation(raw)
        if g != gen:
            lower = last
            gen = g
        last = t
        if s["tier"] == tier and s["confirmed_u"] is not None and (g, s["confirmed_u"]) not in seen:
            seen.add((g, s["confirmed_u"]))
            u = s["confirmed_u"]
            episodes.append({"generation": g, "u": u, "l": u - 32 - s4, "scope": s["scope"],
                             "t": t, "after": lower})
        n = len([x for x in witnessed if x <= t])
        if s["claims"]["verified"] > n and worst is None:
            worst = (t, s["claims"]["verified"], n)
    unsupported, taken, out = [], set(), []
    for ep in episodes:
        fits = [i for i, e in enumerate(exch)
                if e["len"] == ep["l"] and (ep["after"] is None or e["t_request"] > ep["after"])
                and e["t_request"] <= ep["t"]]
        good = [i for i in fits if not exch[i].get("missing") and i not in taken
                and exch[i]["t_returned"] <= ep["t"]]
        row = {"generation": ep["generation"], "u": ep["u"], "l": ep["l"], "scope": ep["scope"],
               "shown_s": rel(ep["t"]), "after_s": rel(ep["after"])}
        if good:
            e = exch[good[-1]]
            taken.add(good[-1])
            row.update(id=e["id"], seq=e["seq"], request_s=rel(e["t_request"]),
                       reply_s=rel(e["t_reply"]), returned_s=rel(e["t_returned"]))
            line = [("b_request", e["t_request"])]
            if beyond:
                row.update(s_request_s=rel(e["s_request"]), s_reply_s=rel(e["s_reply"]))
                line += [("s_request", e["s_request"]), ("s_reply", e["s_reply"])]
            line += [("b_reply", e["t_reply"]), ("r_b_side", e["t_returned_rb"]),
                     ("r_a_side", e["t_returned"]), ("shown", ep["t"])]
            row["timeline"] = {k: fine(v) for k, v in line}
        else:
            if not fits:
                why = "no request of L %d from the source to the target on B's tunnel" % ep["l"]
                later = [e for e in exch if e["len"] == ep["l"] and e["t_request"] > ep["t"]]
                if later:
                    why += " (the first later one, at %+.3f s, cannot support it)" % rel(
                        later[0]["t_request"])
            else:
                e = exch[fits[-1]]
                if e.get("missing"):
                    why = "exchange seq %d: %s" % (e["seq"], e["missing"])
                elif e["t_returned"] > ep["t"]:
                    why = "exchange seq %d returned only at %+.3f s" % (
                        e["seq"], rel(e["t_returned"]))
                else:
                    why = "exchange seq %d already supports another confirmation" % e["seq"]
            row["missing"] = why
            unsupported.append("U%d (generation %s, shown at %+.3f s, after %s): %s" % (
                ep["u"], ep["generation"], rel(ep["t"]),
                "the start" if ep["after"] is None else "%+.3f s" % rel(ep["after"]), why))
        out.append(row)
    if worst:
        unsupported.append("verified %d at %+.3f s, but only %d witnessed exact replies had "
                           "returned by then" % (worst[1], rel(worst[0]), worst[2]))
    res = {"confirmations": len(episodes), "exchanges": len(exch), "witnessed": len(witnessed),
           "verified_max": max([summarize(raw, unmatched)["claims"]["verified"]
                                for _, raw in samples] or [0]),
           "episodes": out, "unsupported": unsupported[:8],
           "unwitnessed": [{"seq": e["seq"], "len": e["len"], "missing": e["missing"]}
                           for e in exch if e.get("missing")][:8]}
    if not unsupported:
        res["supported"] = True
    return res


def handshake_inits(ra, b_port=WG_B, a_port=WG_A):
    """B's handshake initiations as R's A side saw them: one observation
    point, each datagram once (by payload digest), in time order."""
    out, seen = [], set()
    for d in sorted(ra, key=lambda d: d["ts"]):
        if (d["sport"] == b_port and d["dport"] == a_port and d["first"] == 1
                and d["u"] == WG_INITIATION_U and d["digest"] not in seen):
            seen.add(d["digest"])
            out.append(d)
    return out


def handshake_phases(inits, phases):
    """Initiations per recorded phase: `observe` [t_app, t_observe_end],
    `idle` [t_idle_start, t_idle_end] (A's sender stopped), `other`."""
    counts = {"observe": 0, "idle": 0, "other": 0}
    for d in inits:
        if phases["t_app"] <= d["ts"] <= phases["t_observe_end"]:
            counts["observe"] += 1
        elif (phases.get("t_idle_start") is not None
              and phases["t_idle_start"] <= d["ts"] <= phases["t_idle_end"]):
            counts["idle"] += 1
        else:
            counts["other"] += 1
    return counts


# ---------------------------------------------------------------- witnesses

DEFAULTS = dict(fwd=1472, rev=1472, peer="old", target="tunnel", scope="tunnel_host",
                block_echo=False, family=4, awg="", fallback=None, until="window", goal=1200,
                limit=900, linger=60, ping=False, observe_handshakes=0)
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
# Each witness role's file in the cell's directory.
ROLE_FILES = {
    "cell": "cell.json", "phases": "phases.json", "status": "status-trace.json",
    "app-b": "recv-b.jsonl", "ra": "ra.pcap", "ra-report": "ra.pcap.txt", "rb": "rb.pcap",
    "rb-report": "rb.pcap.txt", "tun-a": "tun-a.pcap", "tun-a-report": "tun-a.pcap.txt",
    "tun-b": "tun-b.pcap", "tun-b-report": "tun-b.pcap.txt", "s": "s.pcap",
    "s-report": "s.pcap.txt", "ping": "ping-a.json", "idle-status": "status-after-idle.json",
    "sender": "sender.json",
}
BASE_ROLES = ("cell", "phases", "status", "app-b", "ra", "ra-report", "rb", "rb-report",
              "tun-a", "tun-a-report", "tun-b", "tun-b-report", "sender")


def spec_of(cid):
    """A cell's parameters, every default resolved."""
    return dict(DEFAULTS, **CELLS[cid])


def roles_for(cid):
    """The witness roles cell `cid` requires."""
    spec = spec_of(cid)
    roles = list(BASE_ROLES)
    if spec["target"] == "beyond":
        roles += ["s", "s-report"]
    if spec["ping"]:
        roles.append("ping")
    if spec["observe_handshakes"]:
        roles.append("idle-status")
    return tuple(roles)


def role_path(cid, role):
    """A witness's path relative to the evidence directory."""
    return "lab/%s/%s" % (cid, ROLE_FILES[role])


def _abs(ev, rel):
    return os.path.join(ev, *rel.split("/"))


def norm(obj):
    """`obj` as its JSON form reads back (bytes as hex)."""
    return json.loads(json.dumps(obj, sort_keys=True, default=default))


def inventory(ev, cid, roles_of=roles_for, path_of=role_path):
    """Cell `cid`'s witnesses in `ev`: every required file by role, path,
    size and SHA-256. Raises SetupError when one is missing."""
    out = []
    for role in roles_of(cid):
        rel = path_of(cid, role)
        try:
            with open(_abs(ev, rel), "rb") as f:
                data = f.read()
        except OSError:
            raise SetupError("witness %s (%s) is missing" % (role, rel))
        out.append({"role": role, "path": rel, "bytes": len(data),
                    "sha256": hashlib.sha256(data).hexdigest()})
    return out


def witness_errors(ev, cid, entries, roles_of=roles_for, path_of=role_path):
    """Why `entries` is not the exact, intact witness inventory of cell
    `cid` in `ev`; None when it is."""
    if not isinstance(entries, list) or not all(isinstance(e, dict) for e in entries):
        return "no witness inventory for the cell"
    roles = [e.get("role") for e in entries]
    want = roles_of(cid)
    if sorted(map(str, roles)) != sorted(want):
        return "the inventory binds roles %s, not %s" % (sorted(map(str, roles)), sorted(want))
    for e in entries:
        rel = path_of(cid, e["role"])
        if e.get("path") != rel:
            return "%s is bound as %r, not %s" % (e["role"], e.get("path"), rel)
        try:
            with open(_abs(ev, rel), "rb") as f:
                data = f.read()
        except OSError:
            return "%s (%s) is missing or unreadable" % (e["role"], rel)
        if len(data) != e.get("bytes") or hashlib.sha256(data).hexdigest() != e.get("sha256"):
            return "%s (%s) is not the file the run bound" % (e["role"], rel)
    return None


def _load(path):
    with open(path) as f:
        return json.load(f)


def app_deliveries(recv_path, tun_b_path, source, dest, phases, app=APP):
    """B's application deliveries of the configured stream (`app`: the
    task6_lab app-send A runs toward `dest`), from its receiver record,
    each corroborated by the inner datagram on B's tunnel.

    Every record must be a complete line holding exactly {t, len, tag, seq,
    sha} with the right types; a record of another stream or length, an
    unknown sequence, a digest that is not task6_lab.payload's for its
    sequence, a time before the sender started, or no inner UDP datagram
    from `source` to `dest`:port with those very payload bytes on B's tunnel
    at most one second before it, makes the evidence unusable (SetupError).
    Records after the capture's horizon -- the earlier of the recorded stop
    (`t_stop`) and the last packet B's tunnel capture wrote (tcpdump may
    still hold the final packets when it is interrupted) -- cannot be
    corroborated and are reported apart, never counted. A valid empty
    record is zero deliveries."""
    expected = {seq: hashlib.sha256(task6_lab.payload(app["tag"], seq, app["len"])).hexdigest()
                for seq in range(app["count"])}
    with open(recv_path, "rb") as f:
        raw = f.read()
    if raw and not raw.endswith(b"\n"):
        raise SetupError("the receiver record ends in a partial line")
    records = []
    for n, line in enumerate(raw.decode("utf-8").split("\n")[:-1] if raw else [], 1):
        try:
            r = json.loads(line)
        except ValueError:
            raise SetupError("receiver record %d is not JSON" % n)
        ok = (isinstance(r, dict) and set(r) == {"t", "len", "tag", "seq", "sha"}
              and isinstance(r["t"], (int, float)) and not isinstance(r["t"], bool)
              and all(isinstance(r[k], int) and not isinstance(r[k], bool)
                      for k in ("len", "tag", "seq"))
              and isinstance(r["sha"], str) and SHA256_HEX.match(r["sha"]))
        if not ok:
            raise SetupError("receiver record %d is not a {t, len, tag, seq, sha} record" % n)
        records.append(r)
    wire, last = [], None
    for ts, ip in raw_ips(tun_b_path):
        last = ts if last is None else max(last, ts)
        if ip[0] >> 4 != 4 or len(ip) < 28 or ip[9] != 17:
            continue
        ihl = (ip[0] & 0x0F) * 4
        total = struct.unpack("!H", ip[2:4])[0]
        sport, dport = struct.unpack("!HH", ip[ihl:ihl + 4])
        if (".".join(map(str, ip[12:16])), ".".join(map(str, ip[16:20])), dport) == \
                (source, dest, app["port"]):
            wire.append((ts, hashlib.sha256(bytes(ip[ihl + 8:total])).hexdigest()))
    start = phases["t_send"]
    stop = phases["t_stop"] if last is None else min(phases["t_stop"], last)
    delivered, after = set(), 0
    for n, r in enumerate(records, 1):
        if r["t"] > stop:
            after += 1
            continue
        if r["t"] < start:
            raise SetupError("receiver record %d precedes the sender's start" % n)
        if r["tag"] != app["tag"] or r["len"] != app["len"] or r["seq"] not in expected:
            raise SetupError("receiver record %d (tag %d, len %d, seq %d) is not the configured "
                             "stream" % (n, r["tag"], r["len"], r["seq"]))
        if r["sha"] != expected[r["seq"]]:
            raise SetupError("receiver record %d: its digest is not sequence %d's payload"
                             % (n, r["seq"]))
        if not any(sha == r["sha"] and 0 <= r["t"] - ts <= 1.0 for ts, sha in wire):
            raise SetupError("receiver record %d (seq %d) has no matching inner datagram on "
                             "B's tunnel" % (n, r["seq"]))
        delivered.add(r["seq"])
    return {"delivered": len(delivered), "records": len(records), "after_horizon": after,
            "horizon_before_stop_s": round(phases["t_stop"] - stop, 3),
            "on_tunnel": len([1 for ts, _ in wire if start <= ts <= stop])}


def _form(addr):
    a = ipaddress.ip_address(addr)
    return a.packed.hex() if a.version == 6 else str(a)


def lab_endpoints(k):
    """A's and B's outer IPv4 address in lab cell `k`, whatever the inner
    family: `task6_lab.Cell`'s own `addr4` (which exists only for a live
    cell, with its keys and directory)."""
    return "10.240.%d.1" % k, "10.241.%d.2" % k


def outer_endpoints(cell, tun_a_report, tag=LAB_TAG):
    """(A's, B's) outer address of the flow cell record `cell` was captured
    on. A request's carrier and a reply's return are attributed on exactly
    this flow, so both fields are required: each an IPv4 address string, and
    the one the lab gives cell `k`, where `k` is the index in the name of
    the interface A's tunnel capture report (`tun_a_report`) says it
    listened on. Anything else raises SetupError -- the cell is INCOMPLETE;
    an address is never defaulted or read off the captures."""
    shown = lambda key: ascii(cell[key])[:60] if key in cell else "absent"  # noqa: E731
    for key in ("outer_a", "outer_b"):
        try:
            if not isinstance(cell.get(key), str):
                raise ValueError
            ipaddress.IPv4Address(cell[key])
        except ValueError:
            raise SetupError("cell.json: outer endpoint %s is not an IPv4 address (%s)"
                             % (key, shown(key)))
    k = cell.get("k")
    if not isinstance(k, int) or isinstance(k, bool) or not 1 <= k <= 255:
        raise SetupError("cell.json: lab cell index k is not usable (%s)" % shown("k"))
    if "listening on %s%da," % (tag, k) not in tun_a_report:
        raise SetupError("cell.json: lab cell index k is %d, but A's tunnel capture is not of "
                         "interface %s%da" % (k, tag, k))
    for key, want in zip(("outer_a", "outer_b"), lab_endpoints(k)):
        if cell[key] != want:
            raise SetupError("cell.json: outer endpoint %s is %s, not lab cell %d's %s"
                             % (key, cell[key], k, want))
    return cell["outer_a"], cell["outer_b"]


def derive(ev, cid, peers):
    """Every decisive observation of cell `cid`, recomputed from its own
    witness files in `ev` -- status samples, captures with tcpdump's final
    reports, the application receiver, the ping and idle records, the
    sender's identity and the kernel's record of B's TUN -- never
    from a summary; `peers` is the run's record of the peer binaries
    (`meta.lab.peers`) the sender's digest must match. Raises (SetupError, task6_pcap.CaptureError, OSError,
    ValueError, KeyError, TypeError) when a witness is missing, unreadable
    or not this cell's, the cell's outer endpoints (`outer_endpoints`)
    included: nothing is attributed without them."""
    spec = spec_of(cid)
    path = lambda role: _abs(ev, role_path(cid, role))  # noqa: E731
    cell = _load(path("cell"))
    if not isinstance(cell, dict) or cell.get("cell") != cid or cell.get("spec") != norm(spec):
        raise SetupError("cell.json is not cell %s's record" % cid)
    if cell.get("app") != norm(APP):
        raise SetupError("cell.json does not record the configured application stream")
    with open(path("tun-a-report")) as f:
        outer_a, outer_b = outer_endpoints(cell, f.read())
    phases = _load(path("phases"))
    samples = _load(path("status"))["samples"]
    if not samples:
        raise SetupError("no status sample was recorded")
    fold = Fold(spec["until"], spec["goal"])
    for _, raw in samples:
        fold.add(raw)
    observed = fold.result()
    obs = {"cell": cid, "fwd_u": spec["fwd"], "rev_u": spec["rev"], "observed": observed,
           "completed": observed["condition_met"],
           "elapsed_ms": int((phases["t_observe_end"] - phases["t_app"]) * 1000),
           "final": summarize(samples[-1][1])}
    if spec["ping"]:
        ping = _load(path("ping"))
        obs["user_ping_rc"] = ping["rc"]
        obs["user_ping_received"] = ping["stdout"].count("bytes from")
        obs["claimed_after_ping"] = summarize(ping["status"])["claims"]["claimed"]
    if spec["observe_handshakes"]:
        obs["final_after_idle"] = summarize(_load(path("idle-status")))
    app = app_deliveries(path("app-b"), path("tun-b"), cell["app_source"], cell["app_dest"],
                         phases)
    obs["delivered_b"] = app["delivered"]
    obs["app_b"] = app
    task6_pcap.evidence(path("tun-a"), full=True)
    ra, rb = task6_pcap.packets(path("ra"), True), task6_pcap.packets(path("rb"), True)
    obs["icmp_on_r"] = sum(1 for p in ra + rb if p.get("icmp_type") is not None
                           and p["family"] == 4 and p["proto"] == 1)
    obs["outer_fragments"] = sum(1 for p in ra if p["fragment"])
    obs["max_u_rb"] = max([p.get("u") or 0 for p in rb if p.get("sport") == WG_A] or [0])
    obs["max_u_ra"] = max([p.get("u") or 0 for p in ra if p.get("sport") == WG_B] or [0])
    source, target = _form(cell["source"]), _form(cell["target"])
    reqs = []
    obs["oracle"] = oracle(path("tun-b"), source, target, reqs)
    ra_d, rb_d = datagrams(path("ra")), datagrams(path("rb"))
    awg = spec["awg"]
    type_known = not any(k in awg for k in ("h4=", "hp=", "header_protection"))
    copies, pairs = set(), []
    if spec["target"] == "none":
        # Only toward an address in B's tunnel prefix that nobody holds does
        # B forward a request back out; elsewhere every observation counts.
        copies, pairs = forwarded_copies(path("tun-b"), source, target,
                                         {_form(a) for a in cell["b_routed"]})
    proven = set()
    obs["mapping"] = mapping(ra_d, rb_d, reqs,
                             inner_packets(path("tun-b"), {_form(a) for a in cell["a_routed"]}),
                             cell["s4"], type_known, a_addr=outer_a, b_addr=outer_b,
                             copies=copies, proven_out=proven)
    obs["mapping"]["forwarding_evidence"] = pairs
    beyond = spec["target"] == "beyond"
    at_s = {}
    if beyond:
        obs["s_oracle"] = s_oracle(path("s"), source, target, reqs)
        at_s = {e["key"]: e for e in exchanges(path("s"), source, target)
                if e["t_reply"] is not None}
    with open(path("tun-b-report")) as f:
        reply_us = sender_return_us(spec, cell, _load(path("sender")), f.read(), peers)
    exch, used = exchanges(path("tun-b"), source, target), set()
    reverse = inner_packets_to(path("tun-b"), {_form(a) for a in cell["a_routed"]})
    for e in sorted(exch, key=lambda e: e["t_reply"] or 0):
        if e["t_reply"] is None:
            e["missing"] = "no exact reply from the target on B's tunnel"
        elif (e["t_request"], e["digest"]) not in proven:
            e["missing"] = "its forward carrier is not proven"
        elif beyond and e["key"] not in at_s:
            e["missing"] = "S's capture does not show the exchange"
        else:
            # A returning datagram is taken only for a witnessed exchange: an
            # exchange S's capture does not order is none.
            trial = set(used)
            back = returning(ra_d, rb_d, e["t_reply"], e["len"], cell["s4"], type_known, trial,
                             sent_us=reply_us(e["len"]), a_addr=outer_a, b_addr=outer_b,
                             reverse=reverse, reply_sha256=e["reply_sha256"])
            if back in UNATTRIBUTED:
                e["missing"] = ("its returning datagram at R is not attributable: "
                                + UNATTRIBUTED[back])
                continue
            s = at_s.get(e["key"])
            if s:
                e["s_request"], e["s_reply"] = s["t_request"], s["t_reply"]
            late = s and s_order(e, s, back, phases["t_app"])
            if late:
                e["missing"] = late
            elif back is None:
                e["missing"] = ("no returning datagram at R's A side (U %d, the sender's seal)"
                                % min(reply_us(e["len"])))
            else:
                used |= trial
                e["t_returned_rb"], e["t_returned"] = back
    obs["confirmations"] = confirmations(samples, exch, cell["s4"], phases["t_app"], beyond)
    inits = handshake_inits(ra_d)
    obs["b_handshake_inits"] = len(inits)
    if spec["observe_handshakes"]:
        obs["b_handshake_phases"] = handshake_phases(inits, phases)
        start = min(d["ts"] for d in ra_d) if ra_d else 0.0
        obs["b_handshake_initiations"] = [
            {"t_from_capture_start": round(d["ts"] - start, 3),
             "t_from_app_start": round(d["ts"] - phases["t_app"], 3),
             "sha256_prefix": d["digest"][:12]} for d in inits]
        obs["phases_s"] = {k: (None if v is None else round(v - phases["t_app"], 3))
                           for k, v in sorted(phases.items())}
    return norm(obs)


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
        # Each finished cell's witness inventory (`inventory`).
        self.witnesses = {}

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

    def echo_cell(self, cid):
        """Run cell `cid`, keep its witness files, and derive its
        observation from them (the same derivation the offline evaluator
        repeats)."""
        spec = spec_of(cid)
        c = self.next_cell(cid)
        s4 = 64 if "s4=64" in spec["awg"] else 0
        family = spec["family"]
        phases = {"t_send": None, "t_app": None, "t_observe_end": None, "t_idle_start": None,
                  "t_idle_end": None, "t_stop": None}
        samples = []
        sender = None
        try:
            c.topology()
            c.clamps(spec["fwd"] if spec["fwd"] < 1472 else None,
                     spec["rev"] if spec["rev"] < 1472 else None)
            c.segment()
            if spec["target"] == "tunnel":
                dst = c.inner4["b"] if family == 4 else c.inner6["b"]
            elif spec["target"] == "beyond":
                dst = c.seg["s"]
            else:  # no responder: in B's tunnel prefix, assigned to nobody
                dst = "10.250.%d.77" % c.k
            source = c.inner4["a"] if family == 4 else c.inner6["a"]
            with open(os.path.join(c.dir, ROLE_FILES["cell"]), "w") as f:
                json.dump({"cell": cid, "spec": spec, "k": c.k, "source": source,
                           "target": dst, "family": family, "s4": s4, "app": APP,
                           "app_source": c.inner4["a"], "app_dest": c.inner4["b"],
                           "outer_a": c.addr4["a"], "outer_b": c.addr4["b"],
                           "a_routed": [c.inner4["a"], c.inner6["a"]],
                           "b_routed": [c.inner4["b"], c.inner6["b"]]}, f, indent=1,
                          sort_keys=True)
            c.full_capture("r", "ra", "ra")
            c.full_capture("r", "rb", "rb")
            if spec["target"] == "beyond":
                c.full_capture("s", "eth0", "s")
            c.start("a", self.cli, connected=True)
            peer = spec["peer"]
            binary = {"old": self.args.old_boringtun, "awg": self.args.awg_go,
                      "awg31": self.args.awg31_go}[peer]
            c.start_peer(binary, "amneziawg-go" if peer.startswith("awg") else "legacy")
            c.full_capture("a", c.ifname["a"], "tun-a")
            c.full_capture("b", c.ifname["b"], "tun-b")
            if spec["block_echo"]:
                rules = ("table inet t7iblock {\n chain in { type filter hook input priority 0;"
                         " policy accept;\n  icmp type echo-request drop\n"
                         "  icmpv6 type echo-request drop\n }\n}\n")
                path = os.path.join(c.dir, "block.nft")
                with open(path, "w") as f:
                    f.write(rules)
                c.ex("b", "nft", "-f", path)
            extra_ips = "allowed_ip=%s\n" % c.segnet if spec["target"] == "beyond" else ""
            if spec["target"] == "none":
                extra_ips = "allowed_ip=%s/32\n" % dst
            if spec["awg"]:
                # Device keys precede any peer section.
                for side in "ab":
                    reply = c.uapi(side, "set=1\n%s\n" % spec["awg"])
                    if "errno=0" not in reply:
                        raise SetupError("AWG device keys refused on %s: %r" % (side, reply))
            c.configure("b", 4)
            fallback = spec["fallback"]
            keys = ("pmtu_policy=endpoint_preferred\npmtu_activate=true\npmtu_secondary=echo\n"
                    "pmtu_secondary_target=%s\npmtu_secondary_scope=%s\n%s%s"
                    % (dst, spec["scope"], extra_ips,
                       "pmtu_fallback_u=%d\n" % fallback if fallback else ""))
            c.configure("a", 4, keys)
            # The sender's facts, read from the kernel once B is configured
            # and again before it stops (`sender_return_us`).
            sender = self.sender_record(c, spec)
            sender["link_before"] = self.link_record(c)
            if spec["ping"]:
                # A user ping toward the target before E fails: delivered,
                # never claimed.
                r = c.ex("a", "ping", "-c", "3", "-i", "0.5", "-W", "3", "-s", "64", dst,
                         check=False, timeout=30)
                with open(os.path.join(c.dir, ROLE_FILES["ping"]), "w") as f:
                    json.dump({"rc": r.returncode, "stdout": r.stdout, "status": c.status("a")},
                              f, indent=1, sort_keys=True)
            c.app_recv("b", 3600)
            c.wait_listening("b", APP["port"])
            phases["t_send"] = time.time()
            c.app_send("a", APP["len"], count=APP["count"], interval=APP["interval"],
                       tag=APP["tag"], wait=False)
            phases["t_app"] = time.time()
            self.observe(c, spec, samples)
            phases["t_observe_end"] = time.time()
            if spec["observe_handshakes"]:
                c.ex("a", "pkill", "-f", "app-send", check=False)
                phases["t_idle_start"] = time.time()
                time.sleep(spec["observe_handshakes"])
                phases["t_idle_end"] = time.time()
                with open(os.path.join(c.dir, ROLE_FILES["idle-status"]), "w") as f:
                    json.dump(c.status("a"), f, indent=1, sort_keys=True)
        finally:
            phases["t_stop"] = time.time()
            if sender is not None:
                sender["link_after"] = self.link_record(c)
                with open(os.path.join(c.dir, ROLE_FILES["sender"]), "w") as f:
                    json.dump(sender, f, indent=1, sort_keys=True)
            c.stop()
            with open(os.path.join(c.dir, ROLE_FILES["status"]), "w") as f:
                json.dump({"samples": samples}, f)
            with open(os.path.join(c.dir, ROLE_FILES["phases"]), "w") as f:
                json.dump(phases, f, indent=1, sort_keys=True)
        obs = derive(self.ev, cid, self.meta.get("peers"))
        self.witnesses[cid] = inventory(self.ev, cid)
        return cid, obs

    def sender_record(self, c, spec):
        """B's sender identity for sender.json: the peer the cell names, the
        digest of the very binary run (checked against the one recorded
        before use), and the device keys B was given."""
        label, kind = SENDERS[spec["peer"]]
        peer = self.meta["peers"][label]
        with open(peer["path"], "rb") as f:
            digest = hashlib.sha256(f.read()).hexdigest()
        if digest != peer["sha256"]:
            raise SetupError("peer %s is not the binary recorded before use" % label)
        return {"peer": spec["peer"], "label": label, "kind": kind, "binary_sha256": digest,
                "device_keys": spec["awg"], "ifname": c.ifname["b"], "link_before": None,
                "link_after": None}

    @staticmethod
    def link_record(c):
        """The kernel's record of B's TUN (`ip -j -d link show`), verbatim;
        None when it cannot be read."""
        r = c.ex("b", "ip", "-j", "-d", "link", "show", "dev", c.ifname["b"], check=False)
        return r.stdout if r.returncode == 0 else None

    def fold(self, spec):
        """What `observe` folds the samples with."""
        return Fold(spec["until"], spec["goal"])

    def observe(self, c, spec, samples):
        """Sample A's status every second for at most the cell's `limit`
        seconds, appending each parsed sample to `samples`, and stop as the
        cell's `until` says (see `Fold`): `confirm` keeps `linger` more
        seconds after its goal; `window` runs the whole window."""
        fold = self.fold(spec)
        stop = None
        end = time.time() + spec["limit"]
        while time.time() < end and (stop is None or time.time() < stop):
            try:
                raw = c.status("a")
                cond = fold.add(raw)
            except (OSError, SetupError):
                time.sleep(1)
                continue
            samples.append((round(time.time(), 3), raw))
            if cond and stop is None and spec["until"] != "window":
                stop = time.time() + (spec["linger"] if spec["until"] == "confirm" else 0)
            time.sleep(1)
        if not samples:
            raise SetupError("no status was ever read from A")

    CELLS = CELLS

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
                _, obs = self.echo_cell(cid)
            except (SetupError, task6_pcap.CaptureError, OSError, subprocess.SubprocessError,
                    ValueError, KeyError, TypeError) as e:
                self.witnesses.pop(cid, None)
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
