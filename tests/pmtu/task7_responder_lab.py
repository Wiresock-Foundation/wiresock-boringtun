#!/usr/bin/env python3
# Copyright (c) 2026 Vadim Smirnov (doing business as WireSock). All rights reserved.
# SPDX-License-Identifier: BSD-3-Clause
"""Real-kernel DPLPMTUD stage 7.R lab driver: the configured BTPR1 responder
(root, disposable namespaces only). Driven by task7_responder_stage.py; never
run on a live network.

The topology, clamps, captures and attribution rules are stage 7.I's
(task7_echo_lab.py): A -- R -- B with X -- S behind B, every outer ICMP error
dropped on R, one namespace set per cell. A runs the candidate with
`pmtu_secondary=responder`; B is an unchanged, pinned amneziawg-go, so E
stays silent and fails terminally before R may start. The TEST-ONLY service
(task7_responder.py) listens on B's tunnel address 10.77.0.1:4797, or on
S's 10.78.0.10:4797 behind the MTU-1000 segment.

Three separate statements are kept apart and joined, never substituted:

- the product's claim: A's UAPI status samples;
- the service's record: what it received, accepted and answered;
- the wire: complete captures on both sides of R, on A's and B's tunnels and
  at S, decoded by task6_pcap.py and by the stdlib BTPR1 codec of
  task7_vectors.py, which shares no code with the product or the service.

A confirmation of U counts only with its own exchange on the wire: an
authentic request of L = U - 32 - S4 on B's tunnel, carried by one attributed
outer datagram of exactly U; its one authentic 144-byte ACK; and the one
returning datagram R's A side shows for it before the status shows the
confirmation. A service record of an accepted request is not such evidence:
`t7-r-tunnel-host` ends with the ACKs blocked on R, where the service goes on
accepting and the client must confirm nothing.

Credentials are disposable and derived here from the cell's name
(`credential`), so the offline evaluator can verify every tag without any
file of the run holding a secret. The service reads them from a private file
outside the evidence directory; `exposed` searches every witness of the cell
for them.
"""

import hashlib
import json
import math
import os
import re
import signal
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import task6_pcap  # noqa: E402
import task7_echo_lab as base  # noqa: E402
import task7_vectors as codec  # noqa: E402

from task6_lab import APP_PORT, WG_A, WG_B, SetupError, payload  # noqa: E402
from task7_echo_lab import norm, summarize  # noqa: E402

LAB_TAG = "t7r"
SERVICE = "task7_responder.py"
PORT = 4797
KEY, NEW_KEY = 7, 8
# The section-6 addresses: A's and B's tunnels, B -- X -- S.
INNER4 = {"a": "10.77.0.2", "b": "10.77.0.1"}
INNER6 = {"a": "fd00:77::2", "b": "fd00:77::1"}
SEGMENT = {"b": "10.78.1.2", "x": "10.78.1.1", "xs": "10.78.0.1", "s": "10.78.0.10"}
SEGMENT_NET = "10.78.0.0/24"
ACK_L = 172
# The inner length of a readiness request, the smallest one of the tier.
READY_L = 176
# A clamp that passes keepalives and handshakes and drops every ACK (U 208).
ACK_BLOCK_U = 200
GARBAGE = {"len": 200, "tag": 9}
# What B sends A while the ACKs are blocked (U 128). Without it the blocked
# ACKs are all B has to send -- each also replaces the keepalive B owes --
# and A renews its silent session, restarting E, before R fails three times.
REVERSE = {"len": 64, "tag": 3, "interval": 2.0, "count": 300, "port": APP_PORT}
# The four capture points of a cell on the way from B's tunnel to A's, and how
# long before their common end a packet must be sent to be judged there.
CAPTURES = ("tun-b", "rb", "ra", "tun-a")
EDGE_S = 1.0
# The WireGuard messages besides transport data, by type: their exact sizes.
WG_CONTROL = {1: 148, 2: 92, 3: 64}
UNMATCHED = ("fragment", "header", "ip_checksum", "length", "source", "identifier", "sequence",
             "payload", "nonce", "stale_session", "inexact", "late", "stale_path", "duplicate",
             "previous_epoch", "udp", "key_id", "epoch", "mapping", "received_length",
             "request_tag", "ack_tag")
MANDATORY = (
    "t7-r-tunnel-host",
    "t7-r-beyond-peer",
    "t7-r-no-service",
    "t7-r-wrong-credential",
    "t7-r-rotation",
    "t7-r-awg31-envelope",
)
# `service`: the credential it holds (`right`, `wrong`, or None: no service).
# `then`: what follows the first observation (`ack_block`, `rotate`).
# `window`: how close in time two capture points show one datagram; tight
# where random trailers leave a datagram's size open.
DEFAULTS = dict(fwd=1472, rev=1472, peer="awg", target="tunnel", scope="tunnel_host", awg="",
                fallback=None, until="confirm", goal=1200, limit=600, linger=60,
                service="right", then=None, interval=2.0, window=base.MAP_WINDOW_S)
CELLS = {
    "t7-r-tunnel-host": dict(rev=1252, goal=1300, linger=10, fallback=1300, then="ack_block"),
    "t7-r-beyond-peer": dict(target="beyond", scope="beyond_peer", goal=548),
    "t7-r-no-service": dict(service=None, fallback=1300, until="fallback"),
    "t7-r-wrong-credential": dict(service="wrong", fallback=1300, until="fallback"),
    "t7-r-rotation": dict(linger=10, then="rotate"),
    "t7-r-awg31-envelope": dict(peer="awg31", awg="s4=64\nrandom_trailers=1\n", fwd=1392,
                                goal=1300, interval=8.7, window=0.02),
}
# Device keys that leave a sealed size open (padding up to the UDP window).
OPEN_KEYS = ("random_trailers",)
ROLE_FILES = dict(base.ROLE_FILES, service="service.jsonl", **{
    "service-err": "service.err", "a-log": "a-candidate.log"})
BASE_ROLES = base.BASE_ROLES + ("a-log",)


def credential(cid, key_id, wrong=False):
    """The disposable TEST-ONLY secret of key `key_id` in cell `cid`."""
    label = "BTPMTUR1 TEST-ONLY lab credential|%s|%d|%s" % (cid, key_id, "wrong" if wrong else "")
    return hashlib.sha256(label.encode()).digest()


def spec_of(cid):
    """A cell's parameters, every default resolved."""
    return dict(DEFAULTS, **CELLS[cid])


def app_of(spec):
    """The application stream A sends to B: 7.I's, at the cell's interval."""
    return dict(base.APP, interval=spec["interval"])


def roles_for(cid):
    spec = spec_of(cid)
    roles = list(BASE_ROLES)
    if spec["target"] == "beyond":
        roles += ["s", "s-report"]
    if spec["service"]:
        roles += ["service", "service-err"]
    return tuple(roles)


def role_path(cid, role):
    return "lab/%s/%s" % (cid, ROLE_FILES[role])


def inventory(ev, cid):
    return base.inventory(ev, cid, roles_for, role_path)


def witness_errors(ev, cid, entries):
    return base.witness_errors(ev, cid, entries, roles_for, role_path)


def is_open(spec):
    return any(line.partition("=")[0] in OPEN_KEYS for line in spec["awg"].split("\n"))


def open_carriers(length, s4):
    """Every U a sender with random trailers may seal `length` bytes as."""
    return range(length + 32 + s4, 65508)


# ---------------------------------------------------------------- the wire


def rows(path, src, dst, sport=None, dport=None, local=False):
    """The UDP datagrams src -> dst a complete capture shows, decoded
    independently of the product: each with its inner packet's length and
    digests and, when it is one, its BTPR1 fields. A datagram on those ports
    that does not decode (options, fragment, bad checksum) raises: nothing
    in this lab sends one. `local`: `src`'s host (or the segment it sends
    on) is where the capture was taken, before a device completes the UDP
    checksum, so the pseudo-header's sum alone passes too; only the
    service's ACKs are read so, and their tag and log bind every byte."""
    out = []
    for ts, ip in base.raw_ips(path):
        if ip[0] >> 4 != 4 or len(ip) < 28 or ip[9] != 17:
            continue
        ends = tuple(".".join(map(str, ip[a:a + 4])) for a in (12, 16))
        if ends != (src, dst):
            continue
        parts = codec.udp_parts(ip, offload=local)
        if parts is None:
            raise SetupError("%s: an undecodable UDP packet %s -> %s" % (
                os.path.basename(path), src, dst))
        if (sport or parts["sport"]) != parts["sport"] or (dport or parts["dport"]) != parts["dport"]:
            continue
        payload = parts["payload"]
        out.append({"ts": ts, "ip": ip, "len": len(ip), "sport": parts["sport"],
                    "dport": parts["dport"], "payload": payload, "f": codec.r_fields(payload),
                    "sha": hashlib.sha256(payload).hexdigest()})
    return out


def udp_bounds(path):
    """Refuse a complete capture (SetupError) holding a UDP datagram whose
    own length field is not its IP packet's whole payload. Nothing in this
    lab sends one, and the bytes past a shorter UDP length are no part of
    the datagram: no size, header or identity may be read from them. The IP
    header's own length and total length bound the payload, so options are
    respected and link padding is not counted. A fragment is not judged."""
    for ts, ip in base.raw_ips(path):
        if ip[0] >> 4 == 4:
            start, end = (ip[0] & 0x0F) * 4, int.from_bytes(ip[2:4], "big")
            if ip[9] != 17 or int.from_bytes(ip[6:8], "big") & 0x3FFF:
                continue
        else:
            start, end = 40, 40 + int.from_bytes(ip[4:6], "big")
            if ip[6] != 17:
                continue
        said = int.from_bytes(ip[start + 4:start + 6], "big")
        if end - start < 8 or said != end - start:
            raise SetupError("%s: a UDP datagram at %.6f declares %d bytes, its IP packet "
                             "carries %d" % (os.path.basename(path), ts, said, end - start))


def wg_type(d, at):
    """The little-endian 32-bit message type at offset `at` of outer
    datagram `d`'s payload, None when it does not hold all four bytes."""
    field = bytes.fromhex(d["head"])[at:at + 4]
    return int.from_bytes(field, "little") if len(field) == 4 else None


def transport(path, s4, outer, trailers=False):
    """The WireGuard transport data messages among the outer datagrams of one
    of R's captures, whatever flow they are on: the whole 32-bit type (these
    cells leave H4 at its default, 4) behind the S4 bytes of junk, and room
    for a message. This stage reads every carrier from here, so the shared
    attribution rules never see another datagram; and since one payload has
    one type, no earlier or misplaced observation of a carrier is lost.

    On the tunnel's own flow, in either direction, every other datagram must
    be a handshake or cookie message of its exact size (`trailers`: or
    longer); the cells prefix those with nothing. One that is neither means
    the capture is not of this tunnel: SetupError, never a missing carrier
    or a drop."""
    flows = ((outer[0], outer[1], WG_A, WG_B), (outer[1], outer[0], WG_B, WG_A))
    out = []
    for d in base.datagrams(path):
        if wg_type(d, s4) == base.WG_DATA and d["u"] >= 32 + s4:
            out.append(d)
        elif (d["src"], d["dst"], d["sport"], d["dport"]) in flows:
            size = WG_CONTROL.get(wg_type(d, 0))
            if size is None or d["u"] < size or (d["u"] > size and not trailers):
                raise SetupError("%s: a datagram of U %d at %.6f on the tunnel's flow is no "
                                 "WireGuard message (type %s at offset %d)" % (
                                     os.path.basename(path), d["u"], d["ts"], wg_type(d, s4), s4))
    return out


def requests_of(packets):
    return [r for r in packets if r["f"] and r["f"]["kind"] == 1]


def exchanges(path, source, target, client_keys):
    """Every distinct request a complete capture shows, in order, with its
    first authentic ACK (section 8.6, judged with the client's own key) that
    follows it. A byte-identical repeat is the same request."""
    reqs = requests_of(rows(path, source, target, dport=PORT))
    acks = rows(path, target, source, sport=PORT, local=True)
    out, seen = [], set()
    for r in reqs:
        if r["sha"] in seen:
            continue
        seen.add(r["sha"])
        k_ack = client_keys.get(r["f"]["key_id"], (None, None))[1]
        back = next((a for a in acks if k_ack and a["ts"] >= r["ts"] and a["dport"] == r["sport"]
                     and codec.r_ack_error(a["payload"], r["payload"], k_ack) is None), None)
        out.append({"t_request": r["ts"], "len": r["len"], "key": r["sha"], "id": r["sport"],
                    "seq": r["f"]["seq"], "digest": base.forwarding_digest(r["ip"]),
                    "key_id": r["f"]["key_id"], "epoch": r["f"]["epoch"].hex(),
                    "t_reply": back and back["ts"],
                    "reply_sha256": back and hashlib.sha256(back["ip"]).hexdigest()})
    return out


def oracle(path, source, target, client_keys, s4):
    """What B's tunnel shows of the client's half: every request's inner
    header, layout, exact lengths and tag; per epoch one source port, one
    key, increasing sequences, nonces never reused; and the replies."""
    reqs = requests_of(rows(path, source, target, dport=PORT))
    bad, epochs, nonces = [], {}, set()
    for r in reqs:
        f, ip = r["f"], r["ip"]
        why = codec.r_request_error(r["payload"], client_keys.get(f["key_id"], (b"", b""))[0],
                                    r["len"] + 32 + s4, r["len"])
        if why is None and not (ip[4:8] == b"\0\0\x40\0" and ip[8] == 64):
            why = "ip header"
        if why is None and not 49152 <= r["sport"] <= 65535:
            why = "source port"
        e = epochs.setdefault(f["epoch"], {"sport": r["sport"], "key_id": f["key_id"], "seq": 0})
        if why is None and (e["sport"], e["key_id"]) != (r["sport"], f["key_id"]):
            why = "epoch identity"
        if why is None and f["seq"] <= e["seq"]:
            why = "sequence"
        if why is None and f["nonce"] in nonces:
            why = "nonce"
        e["seq"] = max(e["seq"], f["seq"])
        nonces.add(f["nonce"])
        if why:
            bad.append("L%d: %s" % (r["len"], why))
    lens = [r["len"] for r in reqs]
    answered = [e["len"] for e in exchanges(path, source, target, client_keys)
                if e["t_reply"] is not None]
    acks = rows(path, target, source, sport=PORT, local=True)
    return {"requests": len(reqs), "request_lens": sorted(set(lens)),
            "first_len": lens[0] if lens else None, "layout_ok": bool(reqs) and not bad,
            "layout_bad": bad[:8], "epochs": len(epochs),
            "answered": len(answered), "max_answered_len": max(answered, default=0),
            "acks": len(acks), "ack_lens": sorted({a["len"] for a in acks})}


def service_record(path):
    """The service's log: a `start`, its events in time order, a `stop`.
    Returns the events and the datagram records, each with `held`: the key
    identifiers the service had loaded when it judged that datagram."""
    with open(path, "rb") as f:
        raw = f.read()
    if not raw.endswith(b"\n"):
        raise SetupError("the service log is empty or ends in a partial line")
    events = [json.loads(line) for line in raw.decode("utf-8").split("\n")[:-1]]
    if [e["event"] for e in events].count("start") != 1 or events[0]["event"] != "start":
        raise SetupError("the service log does not begin with its one start")
    if events[-1]["event"] != "stop" or [e["event"] for e in events].count("stop") != 1:
        raise SetupError("the service log has no final stop: it did not end in order")
    data = [e for e in events if e["event"] == "datagram"]
    if any(b["t"] < a["t"] for a, b in zip(events, events[1:])) \
            or any(e["t_in"] > e["t"] for e in data):
        raise SetupError("the service log is not in time order")
    counts, held = {}, ()
    for e in events:
        if e["event"] in ("start", "reload"):
            held = tuple(e["keys"])
        elif e["event"] == "datagram":
            e["held"] = held
            counts[e["verdict"]] = counts.get(e["verdict"], 0) + 1
    if counts != events[-1]["counts"]:
        raise SetupError("the service log's records are not what its stop record counts")
    return events, data


def request_verdict(payload, keys, header=28):
    """What section 8.5 gives for a datagram's bytes alone, in its order, when
    the service holds `keys` ({key_id: (K_req, K_ack)}): the first failing
    step's name, or None for an authentic request, which only the replay and
    rate steps can still refuse."""
    q, f = len(payload), codec.r_fields(payload)
    if q < 144:
        return "length"
    if f is None or (f["version"], f["kind"], f["header_len"]) != (1, 1, 80):
        return "header"
    if f["key_id"] not in keys:
        return "key_id"
    if f["payload_len"] != q:
        return "payload_len"
    if f["inner_len"] != q + header:
        return "inner_len"
    why = codec.r_request_error(payload, keys[f["key_id"]][0], f["request_u"], q + header)
    return why if why in (None, "tag") else "fields"


def described(payload):
    """The request fields a log record of `payload` names, read from the bytes."""
    if len(payload) < 64 or payload[:8] != codec.R_MAGIC:
        return {}
    return {"kind": payload[9], "key_id": int.from_bytes(payload[12:16], "little"),
            "epoch": payload[16:32].hex(), "seq": int.from_bytes(payload[48:56], "little")}


def service_join(log_path, wire_path, source, target, service_keys, t_stop):
    """The service's record against its own segment's capture. Every
    datagram it logged arrived there and every one that arrived is logged, in
    order; each verdict is the one its bytes give (`request_verdict`) under
    the keys the service held then, where `replay` needs an earlier
    acceptance it could repeat and `rate` one that could have used the
    allowance; every other field of a record is its datagram's own; each
    acceptance has exactly one ACK on the wire, the logged one, authentic for
    that request; no other datagram leaves the service. Anything that does
    not join makes the evidence unusable (SetupError): a log is not a witness
    by itself."""
    events, data = service_record(log_path)
    if (events[0]["bind"], events[0]["port"]) != (target, PORT):
        raise SetupError("the service log is of %s:%s" % (events[0]["bind"], events[0]["port"]))
    came = rows(wire_path, source, target, dport=PORT)
    went = rows(wire_path, target, source, sport=PORT, local=True)
    # Only the last instants may differ: whatever crossed while both ended.
    while len(came) > len(data) and came[-1]["ts"] > t_stop - 1:
        came.pop()
    while len(data) > len(came) and data[-1]["t_in"] > t_stop - 1:
        data.pop()
    if [r["sha"] for r in came] != [e["sha256"] for e in data]:
        raise SetupError("the service log and its capture show different datagrams (%d, %d)"
                         % (len(data), len(came)))
    left, counts, accepted, high = list(went), {}, [], {}
    for r, e in zip(came, data):
        if abs(e["t_in"] - r["ts"]) > 1:
            raise SetupError("a service record is not of its datagram's time")
        verdict = e["verdict"]
        counts[verdict] = counts.get(verdict, 0) + 1
        why = request_verdict(r["payload"], {k: service_keys[k] for k in e["held"]})
        if verdict != (why or verdict) or why is None and verdict not in (
                "accepted", "replay", "rate"):
            raise SetupError("the service's verdict %r is not what the datagram's bytes give (%s)"
                             % (verdict, why or "authentic"))
        epoch = r["f"] and (r["f"]["key_id"], r["f"]["epoch"])
        if verdict == "replay" and r["f"]["seq"] > high.get(epoch, 0):
            raise SetupError("the service called a new sequence number a replay")
        # Ten a second, burst ten: a refusal needs ten acceptances of its key
        # in the last second.
        if verdict == "rate" and sum(1 for t, k, _ in accepted if k == r["f"]["key_id"]
                                     and r["ts"] - t < 1.1) < 10:
            raise SetupError("the service refused a request for a rate that was not used")
        says = dict(dict.fromkeys(("kind", "key_id", "epoch", "seq")), **described(r["payload"]))
        says.update(src=source, sport=r["sport"], len=len(r["payload"]),
                    ack_len=codec.R_ACK_LEN if verdict == "accepted" else None)
        if {k: e.get(k) for k in says} != says \
                or (e.get("ack_sha256") is not None) != (verdict == "accepted"):
            raise SetupError("a service record contradicts its datagram")
        if verdict == "accepted":
            acks = [a for a in left if a["sha"] == e["ack_sha256"]]
            if len(acks) != 1 or not r["ts"] <= acks[0]["ts"] <= r["ts"] + 1 \
                    or acks[0]["dport"] != r["sport"]:
                raise SetupError("an accepted request (seq %d) has %d ACKs on the wire"
                                 % (e["seq"], len(acks)))
            left.remove(acks[0])
            if codec.r_ack_error(acks[0]["payload"], r["payload"],
                                 service_keys[r["f"]["key_id"]][1]) is not None:
                raise SetupError("the ACK of seq %d is not authentic" % e["seq"])
            accepted.append((r["ts"], r["f"]["key_id"], r["sha"]))
            high[epoch] = max(high.get(epoch, 0), r["f"]["seq"])
    if left:
        raise SetupError("%d datagrams left the service without an accepted request" % len(left))
    return events, accepted, {
        "datagrams": len(data), "accepted": counts.get("accepted", 0),
        "rejected": sum(n for v, n in counts.items() if v != "accepted"),
        "header": counts.get("header", 0), "tag": counts.get("tag", 0), "verdicts": counts,
        "max_accepted_len": max([r["len"] for r, e in zip(came, data)
                                 if e["verdict"] == "accepted"] or [0]),
        "reloads": [e["keys"] for e in events if e["event"] == "reload"]}


def exposed(ev, cid):
    """The witnesses of cell `cid` that show one of its secrets or derived
    keys, raw or in hex."""
    needles = []
    for key_id in (KEY, NEW_KEY):
        for wrong in (False, True):
            secret = credential(cid, key_id, wrong)
            for n in (secret,) + codec.r_keys(secret, key_id):
                needles += [n, n.hex().encode()]
    out = []
    for role in roles_for(cid):
        with open(base._abs(ev, role_path(cid, role)), "rb") as f:
            data = f.read()
        low = data.lower()
        if any(n in data or n in low for n in needles):
            out.append(role)
    return out


# ---------------------------------------------------------------- verdict inputs


# What tier R's evidence is bound to, in `standing`'s order.
BINDING = (("session", "pmtu_session_generation"), ("key", "pmtu_secondary_key_id"),
           ("path", "pmtu_path_generation"), ("profile", "pmtu_profile_generation"),
           ("evidence", "pmtu_evidence_generation"))


def binding(raw):
    """The live binding a status sample names, as {field: number}. A field
    that is absent or no number stands for nothing: SetupError."""
    out = {}
    for name, field in BINDING:
        v = raw.get(field)
        if not isinstance(v, str) or not re.fullmatch("0|[1-9][0-9]*", v):
            raise SetupError("%s is %s" % (field, "absent" if v is None else "no number: %r" % v))
        out[name] = int(v)
    return out


def standing(raw):
    """What a standing confirmation belongs to: session, credential, path,
    profile and evidence generation. The controller clears readiness and
    confirmation when any of the first four changes, and every reset raises
    the last, so a change of any one starts over from nothing."""
    return "/".join(str(n) for n in binding(raw).values())


def lifetime(raw):
    """The session and credential alone."""
    b = binding(raw)
    return b["session"], b["key"]


def r_active(raw):
    """Whether a raw status sample shows tier R selected."""
    return raw.get("pmtu_tier") == "r" or raw.get("pmtu_state") == "readiness" \
        or raw.get("pmtu_secondary_state") in ("pending", "ready")


def admitted(samples):
    """The recorded status trace as evidence, or SetupError. Every reading of
    it below trusts what is established here, for every cell.

    Its clock: each sample has a finite time, and none is before the one
    recorded ahead of it. Equal times are samples of one recorded instant. A
    trace that runs back is refused and never sorted: which of its times is
    wrong is unknown, so it orders nothing and times nothing.

    Its selections: the controller enters tier R from tier E alone, and raises
    the evidence generation first (contract 9.4). A generation E was seen in
    is therefore over once tier R is at work, in whatever state R is first
    sampled and whatever polls lie between. This needs a sample of E: a trace
    that starts in tier R proves no transition, and leaving R proves none."""
    last, primary = None, None
    for i, row in enumerate(samples):
        if not isinstance(row, (list, tuple)) or len(row) != 2 or not isinstance(row[1], dict):
            raise SetupError("status sample %d is no time and status" % i)
        t, raw = row
        try:
            timed = not isinstance(t, bool) and isinstance(t, (int, float)) and math.isfinite(t)
        except OverflowError:
            timed = False
        if not timed:
            raise SetupError("status sample %d has no finite time" % i)
        if last is not None and t < last:
            raise SetupError("the status clock runs back at sample %d, by %.6f s" % (i, last - t))
        last, evidence = t, binding(raw)["evidence"]
        if r_active(raw):
            if primary is not None and evidence <= primary:
                raise SetupError(
                    "status sample %d shows tier R in evidence generation %d, but E was seen in "
                    "%d: its selection needs a higher one" % (i, evidence, primary))
        elif raw.get("pmtu_tier") == "e":
            primary = max(primary or 0, evidence)
    return samples


def unbound(samples):
    """What the samples' own bindings contradict: a generation that runs
    back, a change of anything else without a higher evidence generation
    (only the first session needs none), and tier R at work without a live
    binding."""
    bad, top = [], 0
    for i, (at, b, s) in enumerate(samples):
        if (s["tier"] == "r" or s["secondary_state"] == "ready") and not all(
                n for k, n in b.items() if k != "key"):
            bad.append("tier R shown at %s without a live binding" % at)
        if i:
            a = samples[i - 1][1]
            back = [k for k in ("path", "profile", "evidence") if b[k] < a[k]]
            back += ["session"] if 0 < b["session"] < top else []
            other = [k for k in b if k != "evidence" and b[k] != a[k]
                     and not (k == "session" and top == 0)]
            if back:
                bad.append("the %s generation ran back at %s" % (" and ".join(back), at))
            elif other and b["evidence"] <= a["evidence"]:
                bad.append("the %s changed at %s without a new evidence generation" % (
                    " and ".join(other), at))
        top = max(top, b["session"])
    return bad


def fold_of(spec, until=None, goal=None):
    return base.Fold(until or spec["until"], goal or spec["goal"], "r", UNMATCHED)


def folded(spec, samples, until=None):
    fold = fold_of(spec, until)
    for _, raw in samples:
        fold.add(raw)
    return fold.result()


def enters_r(before, after):
    """Whether two consecutive samples (`verification`'s) show E handing over
    to tier R in one binding: the evidence generation alone rose."""
    (_, _, a, e), (_, _, b, _) = before, after
    return all(a[k] == b[k] for k in a if k != "evidence") and b["evidence"] > a["evidence"] \
        and e["tier"] == "e" and e["secondary_state"] == "configured"


def verification(samples, exch, s4, t_app):
    """Whether everything tier R shows rests on ACKs the client itself
    verified: `pmtu_secondary_claims` must grow for it, in time.

    `confirmations` joins a shown size to its exchange and bounds the
    verified count from above; what a capture shows returning at R is still
    no proof that the client verified it. Here each readiness (every change
    to `ready`, and the one any confirmation implies) and each newly shown U
    of a run of samples with one `standing` needs an increment of its own,
    seen after its ACK returned at R's A side and no later than the sample
    that first shows the claim. Its ACK is a witnessed exchange of its size
    under the run's own key and epoch, requested after the previous run's
    last sample (a readiness: after the last sample that was `ready` before).

    A run is one binding (`standing`), and nothing crosses its edge: no
    readiness, no size, no ACK and no increment. The request's epoch is what
    names the binding on the wire: it is one for the whole run and first
    used in it. Polls only bound a request's time. A sample is recorded
    after its status was read and to the millisecond, so tier R's first
    request may precede the last recorded sample of E; at that edge alone,
    where E has asked nothing of the responder, the sample before it is the
    bound. `unbound` says which bindings no controller could show.

    An increment seen at a sample happened since the one before it, so one
    sample may carry several, and a gap between samples hides none. Those
    another run's exchange may explain are not counted here, one increment
    supports one claim, and a later one never helps an earlier claim: each
    claim is judged by what was counted when it was shown, not by the final
    count. The counters never run back, and a run adds no more than the
    witnessed ACKs that returned during it. `supported` is present (true)
    only when all of this holds; `unsupported` says what does not."""
    seen = [(t, standing(raw), binding(raw), summarize(raw, UNMATCHED)) for t, raw in samples]
    count = [s["claims"]["verified"] for _, _, _, s in seen]
    good = [e for e in exch if not e.get("missing")]
    at = lambda t: "%+.3f s" % (t - t_app)  # noqa: E731
    bad, claims, first = unbound([(at(t), b, s) for t, _, b, s in seen]), [], 0
    begun = {}
    for e in exch:
        begun[e["epoch"]] = min(e["t_request"], begun.get(e["epoch"], e["t_request"]))
    for (t0, _, _, a), (t, _, _, b) in zip(seen, seen[1:]):
        less = sorted(k for k in a["claims"] if b["claims"][k] < a["claims"][k])
        if less:
            bad.append("%s ran back at %s" % (", ".join(less), at(t)))
    while first < len(seen):
        end = first
        while end < len(seen) and seen[end][1] == seen[first][1]:
            end += 1
        since = edge = seen[first - 1][0] if first else None
        if first and enters_r(seen[first - 1], seen[first]):
            since = seen[first - 2][0] if first > 1 else None
        own = [e for e in good if e["key_id"] == seen[first][2]["key"]
               and (since is None or begun[e["epoch"]] > since)]
        # What this run may count, by the sample that first shows it.
        credit, start, over = {}, count[first - 1] if first else 0, None
        for j in range(first, end):
            t, before = seen[j][0], seen[j - 1][0] if j else float("-inf")
            others = sum(1 for e in good if e not in own and before < e["t_returned"] <= t)
            credit[j] = max(0, count[j] - (count[j - 1] if j else 0) - others)
            came = sum(1 for e in good if e["t_returned"] <= t and (
                edge is None or e["t_returned"] > edge - base.MAP_WINDOW_S))
            if count[j] - start > came and over is None:
                over = "verified rose by %d by %s, but only %d witnessed ACKs had returned in " \
                    "that time" % (count[j] - start, at(t), came)
        bad += [over] if over else []
        # What it claims, each with the exchange that must carry it.
        mine, ready, last_ready, shown, taken = [], False, since, set(), []
        epoch = None
        for j in range(first, end):
            t, _, _, s = seen[j]
            wants, u = [], s["confirmed_u"] if s["tier"] == "r" else None
            now_ready = s["secondary_state"] == "ready" or u is not None
            if now_ready and not ready:
                wants.append(("readiness", READY_L, last_ready))
            if u is not None and u not in shown:
                shown.add(u)
                wants.append(("U%d" % u, u - 32 - s4, since))
            for what, length, after in wants:
                fits = [e for e in own if e["len"] == length and e["t_returned"] <= t
                        and (after is None or e["t_request"] > after) and e not in taken
                        and epoch in (None, e["epoch"])]
                row = {"claim": what, "standing": seen[j][1], "shown_s": round(t - t_app, 3),
                       "verified": count[j]}
                claims.append(row)
                if not fits:
                    bad.append("%s shown at %s (%s): no ACK of its own had returned" % (
                        what, at(t), seen[j][1]))
                    continue
                e = min(fits, key=lambda e: e["t_returned"])
                taken.append(e)
                epoch = e["epoch"]
                row.update(seq=e["seq"], returned_s=round(e["t_returned"] - t_app, 3))
                mine.append([j, e["t_returned"], row])
            ready = now_ready
            last_ready = t if now_ready else last_ready
        # One increment each, the most urgent claim first.
        for j in range(first, end):
            for _ in range(credit[j]):
                due = [m for m in mine if m[1] <= seen[j][0] and j <= m[0]]
                if due:
                    m = min(due, key=lambda m: m[0])
                    m[2]["counted_s"] = round(seen[j][0] - t_app, 3)
                    mine.remove(m)
        bad += ["%s shown at %s (%s): verified stood at %d, with no increment of its own since "
                "its ACK returned at %+.3f s" % (m[2]["claim"], at(seen[m[0]][0]), m[2]["standing"],
                                                 m[2]["verified"], m[2]["returned_s"])
                for m in mine]
        first = end
    res = {"claims": claims[:40], "unsupported": bad[:8]}
    if not bad:
        res["supported"] = True
    return res


def attribute(cell, spec, exch, at_s, proven, ra_d, rb_d, tun_b, reply_us, t_app, outer):
    """Mark each exchange as witnessed (`t_returned`) or say what is
    `missing`: its ACK, its forward carrier, for a target beyond the peer S's
    own order of events, or its one returning datagram (7.I's `returning`).
    `u_returned` is that datagram's real outer size."""
    beyond, s4 = spec["target"] == "beyond", cell["s4"]
    reverse = base.inner_packets_to(tun_b, {base._form(a) for a in cell["a_routed"]})
    sizes = {}
    for d in rb_d:
        if (d["sport"], d["dport"]) == (WG_B, WG_A):
            sizes.setdefault(d["ts"], set()).add(d["u"])
    used = set()
    for e in sorted(exch, key=lambda e: e["t_reply"] or 0):
        if e["t_reply"] is None:
            e["missing"] = "no authentic ACK from the target on B's tunnel"
        elif (e["t_request"], e["digest"]) not in proven:
            e["missing"] = "its forward carrier is not proven"
        elif beyond and e["key"] not in at_s:
            e["missing"] = "S's capture does not show the exchange"
        else:
            trial = set(used)
            back = base.returning(
                ra_d, rb_d, e["t_reply"], ACK_L, s4, True, trial, sent_us=reply_us,
                a_addr=outer[0], b_addr=outer[1], window=spec["window"], reverse=reverse,
                reply_sha256=e["reply_sha256"],
                carriers_of=open_carriers if is_open(spec) else base.carrier_us)
            if back in base.UNATTRIBUTED:
                e["missing"] = ("its returning datagram at R is not attributable: "
                                + base.UNATTRIBUTED[back])
                continue
            s = at_s.get(e["key"])
            if s:
                e["s_request"], e["s_reply"] = s["t_request"], s["t_reply"]
            late = s and base.s_order(e, s, back, t_app)
            if late:
                e["missing"] = late
            elif back is None:
                e["missing"] = "no returning datagram at R's A side"
            else:
                used |= trial
                e["t_returned_rb"], e["t_returned"] = back
                if len(sizes[back[0]]) == 1:
                    e["u_returned"] = min(sizes[back[0]])


def sent_by_b(path, target, source, dests, exch):
    """Everything B's tunnel sends toward A, in order, each with its time,
    IP length, digest of the whole packet and what it is: an exchange's
    `ack`, a datagram of B's own `stream` (`REVERSE`: its tag, the exact
    bytes of its sequence number, one source port, rising sequence numbers),
    or None. `key` is the packet's bytes without the UDP checksum, which B's
    host leaves to the device: what A's tunnel must deliver."""
    out = [{"t": t, "len": n, "sha": sha, "ack": None, "stream": None}
           for t, n, sha in base.inner_packets_to(path, dests)]
    acks = {(e["t_reply"], e["reply_sha256"]): e for e in exch if e["t_reply"] is not None}
    stream = {(r["ts"], hashlib.sha256(r["ip"]).hexdigest()): r
              for r in rows(path, target, source, dport=REVERSE["port"], local=True)}
    sport, last = None, -1
    for p in out:
        p["ack"] = acks.pop((p["t"], p["sha"]), None)
        r = stream.pop((p["t"], p["sha"]), None)
        seq = r and stream_seq(r["payload"])
        if seq is not None and r["sport"] == (sport or r["sport"]) and seq > last:
            p["stream"], p["key"] = seq, uncompleted(r["ip"])
            sport, last = r["sport"], seq
    return out


def stream_seq(data):
    """The sequence number of a datagram of B's stream, None for any other."""
    seq = int.from_bytes(data[4:8], "big")
    return seq if data == payload(REVERSE["tag"], seq, REVERSE["len"]) else None


def uncompleted(ip):
    """An option-less UDP packet's bytes without its UDP checksum."""
    return ip[:26] + ip[28:]


def reverse_fates(sent, ra_d, rb_d, s4, sealed, outer, window):
    """What became of each packet `sent` by B's tunnel at R, under the
    isolation rule of 7.I's `returning`, for datagrams that may not cross.

    Its carrier is a B -> A transport datagram on R's B side on the tunnel's
    own flow (both addresses, both ports), of the one U the sender seals the
    packet as, within `window` after it. An identity is the digest of a whole
    outer payload, and the whole captures say when it first appeared, on
    whichever flow: one either side of R showed before the packet, or one
    that already carries another packet, cannot be its carrier. Exactly one
    such identity, and no other packet B sent that it could carry: `t_rb`,
    `u`, `outer`, and `fate`:

    - `crossed`: R's A side first shows it on the same flow, no earlier than
      R's B side and at most `window` later (`t_ra`);
    - `dropped`: R's A side shows those bytes on no flow at all.

    Anything else is `unproven`, with its reason: never a drop, never a
    crossing. Returns the identities taken."""
    first_a, first_b = {}, {}
    for d in ra_d:
        first_a[d["digest"]] = min(d["ts"], first_a.get(d["digest"], d["ts"]))
    for d in rb_d:
        first_b[d["digest"]] = min(d["ts"], first_b.get(d["digest"], d["ts"]))
    at_a = base.flow_times(ra_d, WG_B, WG_A, outer[1], outer[0])
    data = [d for d in rb_d if on_flow(d, s4, outer)]
    taken = {}
    for p in sent:
        t, us = p["t"], sealed(p["len"])
        near = [d for d in data if d["u"] in us and t <= d["ts"] <= t + window]
        free = {d["digest"]: d for d in reversed(near) if d["digest"] not in taken
                and min(first_b[d["digest"]], first_a.get(d["digest"], t)) >= t}
        if not near:
            p["unproven"] = "no datagram of its size on the tunnel's flow at R's B side"
        elif not free:
            p["unproven"] = "every candidate repeats an outer payload seen earlier"
        elif len(free) > 1 or any(
                x is not p and x["t"] <= d["ts"] <= x["t"] + window
                and d["u"] in base.carrier_us(x["len"], s4) for d in free.values() for x in sent):
            p["unproven"] = "several candidates or competing inner traffic"
        else:
            (digest, d), = free.items()
            taken[digest] = p
            p.update(t_rb=d["ts"], u=d["u"], outer=digest)
            back = first_a.get(digest)
            if back is None:
                p["fate"] = "dropped"
            elif at_a.get(digest, [None])[0] == back and d["ts"] <= back <= d["ts"] + window:
                p["fate"], p["t_ra"] = "crossed", back
            else:
                p["unproven"] = "R's A side shows its bytes on another flow or out of order"
    return taken


def on_flow(d, s4, outer):
    """Whether transport data message `d` (`transport`) is the tunnel's, from
    B to A, and no keepalive."""
    return ((d["src"], d["dst"], d["sport"], d["dport"]) == (outer[1], outer[0], WG_B, WG_A)
            and d["u"] > 32 + s4)


def after_ack_block(samples, phases, ra_d, rb_d, exch, accepted, final, tun_a, sent, proven, s4,
                    sealed, outer, window, ends):
    """The tunnel-host cell's second half: R drops every datagram large
    enough to carry an ACK, and nothing else: B's own stream goes on
    (`tun_a`: what A's tunnel shows of it). The service goes on accepting;
    the client gains no evidence and ends unconfirmed.

    Nothing is counted by size or by row; each claim is one packet followed
    by its own identity (`reverse_fates`):

    - a dropped ACK (`dropped`) is the ACK of a distinct authentic request
      whose forward carrier is proven and which the service's joined log
      accepted, carried by its own datagram to R's B side and no further;
    - a delivered stream datagram (`reverse_delivered`) is one B's tunnel
      sent, that crossed R in its own datagram, and whose exact bytes A's
      tunnel then showed, in that order, each hop within `window`.
      `reverse_gap_max_s` is the longest pause between those deliveries.

    What does not join -- a packet with no attributable carrier, a delivery
    without its own crossing, a data datagram on the flow that no packet
    explains -- is `unproven` and withholds the counts of its half: a check on
    them is INCOMPLETE. The captures end a moment before they are stopped
    (`ends`: each one's last packet), so what B sent in the last `EDGE_S` they
    all cover is reported apart (`at_edge`) and never counted; `cutoff_s` is
    how long before the end of the phase the counting therefore stops. The
    longest gap between deliveries keeps the captures' own precision, a
    microsecond, for the check that compares it.
    Captures that end much earlier than the phase are unusable."""
    t0 = phases["t_then"]
    horizon = min([phases["t_then_end"]] + list(ends))
    if phases["t_then_end"] - horizon > 3 * REVERSE["interval"]:
        raise SetupError("a capture ends %.1f s before the blocked phase does"
                         % (phases["t_then_end"] - horizon))
    horizon -= EDGE_S
    late = [(t, summarize(raw, UNMATCHED), lifetime(raw)) for t, raw in samples if t >= t0]
    if not late:
        raise SetupError("no status sample after the ACKs were blocked")
    first = late[0]
    taken = reverse_fates(sent, ra_d, rb_d, s4, sealed, outer, window)
    known = {sha for t, _, sha in accepted if t > t0}
    acks, stream, waiting, bad = [], [], list(tun_a), {"ack": [], "stream": []}
    for p in sent:
        if p["stream"] is not None and p.get("fate") == "crossed":
            # Its delivery, one row for one packet.
            row = next((r for r in waiting if uncompleted(r["ip"]) == p["key"]
                        and p["t_ra"] <= r["ts"] <= p["t_ra"] + window), None)
            if row:
                waiting.remove(row)
                p["t_a"] = row["ts"]
        if not t0 < p["t"] <= horizon:
            continue
        e = p["ack"]
        if e and e["t_request"] <= t0:
            continue  # asked before the block: the first half's exchange
        if e:
            if e["key"] not in known:
                p["unproven"] = "the service did not accept its request in this phase"
            elif (e["t_request"], e["digest"]) not in proven:
                p["unproven"] = "its request's forward carrier is not proven"
            acks.append(p)
        elif p["stream"] is not None:
            stream.append(p)
        if "unproven" in p and (e or p["stream"] is not None):
            bad["ack" if e else "stream"].append("%s seq %d: %s" % (
                "ACK" if e else "stream", e["seq"] if e else p["stream"], p["unproven"]))
    bad["stream"] += ["A's tunnel shows a delivery at +%.3f s that no crossing explains"
                      % (r["ts"] - t0) for r in waiting if t0 < r["ts"] <= horizon]
    ack_us, seen = sealed(ACK_L), {}
    for d in sorted((d for d in ra_d + rb_d if on_flow(d, s4, outer)), key=lambda d: d["ts"]):
        seen.setdefault(d["digest"], d)
    for digest, d in seen.items():
        if digest not in taken and t0 < d["ts"] <= horizon:
            bad["ack" if d["u"] in ack_us else "stream"].append(
                "a datagram of U %d at +%.3f s that no packet of B's tunnel explains"
                % (d["u"], d["ts"] - t0))
    asked = [e for e in exch if e["t_request"] > t0]
    came = sorted(p["t_a"] for p in stream if "t_a" in p)
    edges = [t0] + came + [phases["t_then_end"]]
    fate = lambda ps, f: sorted({p["u"] for p in ps if p.get("fate") == f})  # noqa: E731
    out = {"accepted_by_service": len(known),
           "acks_on_b_tunnel": sum(1 for e in asked if e["t_reply"] is not None),
           "acks_credited": sum(1 for e in asked if e.get("t_returned") is not None),
           "ack_sized_at_ra": sum(1 for d in ra_d if d["ts"] > t0 and d["sport"] == WG_B
                                  and d["u"] >= ACK_L + 32),
           "at_edge": sum(1 for p in sent if horizon < p["t"] <= phases["t_then_end"]),
           "cutoff_s": round(phases["t_then_end"] - horizon, 3),
           "stream_sent": len(stream),
           "fates": [{"seq": p["ack"]["seq"], "fate": p.get("fate"), "u": p.get("u"),
                      "to_rb_ms": round((p["t_rb"] - p["t"]) * 1000, 3) if "t_rb" in p else None,
                      "outer_sha256_prefix": p.get("outer", "")[:12]} for p in acks],
           "unproven": {k: len(v) for k, v in bad.items()},
           "unproven_why": {k: v[:8] for k, v in bad.items()},
           "verified_gain": late[-1][1]["claims"]["verified"] - first[1]["claims"]["verified"],
           "new_confirmations": len({(g, s["confirmed_u"]) for _, s, g in late
                                     if s["tier"] == "r" and s["confirmed_u"] is not None
                                     and g != first[2]}),
           "final_state": final["state"], "final_secondary": final["secondary_state"],
           "final_confirmed_u": final["confirmed_u"]}
    if not bad["ack"]:
        out.update(dropped=sum(1 for p in acks if p["fate"] == "dropped"),
                   dropped_us=fate(acks + stream, "dropped"))
    if not bad["stream"]:
        out.update(reverse_delivered=len(came), crossed_us=fate(acks + stream, "crossed"),
                   reverse_gap_max_s=round(max(b - a for a, b in zip(edges, edges[1:])), 6),
                   reverse_hops_max_ms=[round(max([1000 * (p[b] - p[a]) for p in stream
                                                   if "t_a" in p] or [0]), 3)
                                        for a, b in (("t", "t_rb"), ("t_rb", "t_ra"),
                                                     ("t_ra", "t_a"))])
    return out


def after_rotation(spec, samples, phases, exch, events):
    """The rotation cell's second half: the client switched to a new
    credential for the same target while the service holds both, then the old
    key was removed. Nothing of the old key counts again, E runs first, and
    the operational size does not rise until new evidence confirms it.

    E first is seen, not inferred from a wait: `primary_first` is present
    (true) only when a sample shows the new key at E's unconfirmed capability
    with the responder not yet selected, before any sample shows tier R at
    work and before the first request of the new key. Without that sample the
    order is unknown (`primary_missing` says why) and the cell INCOMPLETE.
    `first_r_after_s` is the first sign of tier R of either kind; one that
    comes sooner than E can fail is a measured violation. The delays a check
    compares keep the captures' own precision, a microsecond: 9.9996 s is not
    10 s."""
    t0, t1 = phases["t_then"], phases["t_switched"]
    old = [(t, summarize(raw, UNMATCHED)) for t, raw in samples if t < t0]
    new = [(t, summarize(raw, UNMATCHED), raw) for t, raw in samples if t >= t1]
    if not old or not new:
        raise SetupError("no status sample on one side of the rotation")
    before = old[-1][1]
    until_new = []
    for t, s, raw in new:
        if s["tier"] == "r" and s["confirmed_u"] is not None:
            break
        until_new.append((t, s))
    fresh = [e for e in exch if e["key_id"] == NEW_KEY]
    primary = [t for t, s, raw in new if raw.get("pmtu_secondary_key_id") == str(NEW_KEY)
               and (s["state"], s["tier"], s["confirmed_u"], s["secondary_state"])
               == ("capability", "e", None, "configured")]
    shown = [t for t, s, _ in new if s["tier"] == "r" or s["state"] == "readiness"
             or s["secondary_state"] in ("pending", "ready", "unreachable")]
    asked = min([e["t_request"] for e in fresh], default=None)
    signs = shown[:1] + ([] if asked is None else [asked])
    order = {name: round(ts[0] - t1, 6) if ts else None for name, ts in (
        ("first_r_after_s", sorted(signs)), ("first_r_shown_after_s", shown),
        ("first_new_request_after_s", [] if asked is None else [asked]))}
    if not primary:
        order["primary_missing"] = "no sample shows the new key at E's unconfirmed capability"
    elif signs and primary[0] >= min(signs):
        order["primary_missing"] = "the first such sample, %.3f s after the switch, is not " \
            "before the first sign of tier R" % (primary[0] - t1)
    else:
        order.update(primary_first=True, primary_after_s=round(primary[0] - t1, 3))
    return dict(order, **{
        "confirmed_before": before["confirmed_u"], "operational_before": before["operational_u"],
        "first_after": {k: new[0][1][k] for k in ("state", "tier", "confirmed_u",
                                                  "secondary_state")},
        "key_ids_shown": sorted({raw.get("pmtu_secondary_key_id") for _, _, raw in new}),
        "tiers_until_new_evidence": sorted({s["tier"] for _, s in until_new if s["tier"]}),
        "operational_max_until_new_evidence": max([s["operational_u"] or 0
                                                   for _, s in until_new] or [0]),
        "operational_raised": max([s["operational_u"] or 0 for _, s in until_new] or [0])
        > (before["operational_u"] or 0),
        "old_key_requests_after": sum(1 for e in exch if e["key_id"] == KEY
                                      and e["t_request"] > t1),
        "new_key_requests_before": sum(1 for e in fresh if e["t_request"] < t0),
        "new_key_requests": len(fresh),
        "epochs_shared": len({e["epoch"] for e in fresh}
                             & {e["epoch"] for e in exch if e["key_id"] == KEY}),
        "confirmed_after": folded(spec, [(t, raw) for t, _, raw in new])["r_confirmed_max"],
        "service_keys": [e["keys"] for e in events if e["event"] in ("start", "reload")]})


def derive(ev, cid, peers):
    """Every decisive observation of cell `cid`, recomputed from its own
    witness files (task7_echo_lab.derive's rules); raises when one is
    missing, unreadable, contradictory or not this cell's."""
    spec = spec_of(cid)
    path = lambda role: base._abs(ev, role_path(cid, role))  # noqa: E731
    cell = base._load(path("cell"))
    if not isinstance(cell, dict) or cell.get("cell") != cid or cell.get("spec") != norm(spec):
        raise SetupError("cell.json is not cell %s's record" % cid)
    if cell.get("app") != norm(app_of(spec)):
        raise SetupError("cell.json does not record the configured application stream")
    target = SEGMENT["s"] if spec["target"] == "beyond" else INNER4["b"]
    if (cell.get("source"), cell.get("target"), cell.get("port")) != (INNER4["a"], target, PORT):
        raise SetupError("cell.json does not record the cell's service endpoint")
    if spec["service"] and cell.get("service_sha256") != service_digest():
        raise SetupError("cell.json does not bind this candidate's test service")
    with open(path("tun-a-report")) as f:
        outer = base.outer_endpoints(cell, f.read(), LAB_TAG)
    source, s4 = cell["source"], cell["s4"]
    for role in CAPTURES + (("s",) if spec["target"] == "beyond" else ()):
        udp_bounds(path(role))
    phases = base._load(path("phases"))
    samples = admitted(base._load(path("status"))["samples"])
    if not samples:
        raise SetupError("no status sample was recorded")
    client = {k: codec.r_keys(credential(cid, k), k) for k in (KEY, NEW_KEY)}
    observed = folded(spec, [s for s in samples if s[0] < (phases["t_then"] or float("inf"))])
    final = summarize(samples[-1][1], UNMATCHED)
    obs = {"cell": cid, "fwd_u": spec["fwd"], "rev_u": spec["rev"], "observed": observed,
           "completed": observed["condition_met"], "final": final,
           "elapsed_ms": int((phases["t_observe_end"] - phases["t_app"]) * 1000)}
    app = base.app_deliveries(path("app-b"), path("tun-b"), cell["app_source"], cell["app_dest"],
                              phases, app_of(spec))
    obs["delivered_b"], obs["app_b"] = app["delivered"], app
    # What A's own tunnel shows: neither half of the protocol reaches it.
    task6_pcap.evidence(path("tun-a"), full=True)
    obs["protocol_on_a_tun"] = sum(
        1 for r in rows(path("tun-a"), source, target, dport=PORT)
        + rows(path("tun-a"), target, source, sport=PORT) if r["f"])
    ra, rb = task6_pcap.packets(path("ra"), True), task6_pcap.packets(path("rb"), True)
    obs["icmp_on_r"] = sum(1 for p in ra + rb if p.get("icmp_type") is not None
                           and p["family"] == 4 and p["proto"] == 1)
    obs["outer_fragments"] = sum(1 for p in ra if p["fragment"])
    obs["max_u_rb"] = max([p.get("u") or 0 for p in rb if p.get("sport") == WG_A] or [0])
    obs["max_u_ra"] = max([p.get("u") or 0 for p in ra if p.get("sport") == WG_B] or [0])
    obs["oracle"] = oracle(path("tun-b"), source, target, client, s4)
    exch = exchanges(path("tun-b"), source, target, client)
    reqs = [(r["ts"], r["len"], base.forwarding_digest(r["ip"]))
            for r in requests_of(rows(path("tun-b"), source, target, dport=PORT))]
    ra_d, rb_d = (transport(path(side), s4, outer, is_open(spec)) for side in ("ra", "rb"))
    proven = set()
    obs["mapping"] = base.mapping(
        ra_d, rb_d, reqs, base.inner_packets(path("tun-b"),
                                             {base._form(a) for a in cell["a_routed"]}),
        s4, True, a_addr=outer[0], b_addr=outer[1], window=spec["window"], proven_out=proven,
        carriers_of=open_carriers if is_open(spec) else base.carrier_us)
    # Every request that has no datagram of exactly its U is a measured fault.
    obs["mapping"]["without_carrier"] = len(obs["mapping"]["unmapped_lens"])
    beyond, at_s, service_side = spec["target"] == "beyond", {}, path("tun-b")
    if beyond:
        service_side = path("s")
        there = exchanges(path("s"), source, target, client)
        at_s = {e["key"]: e for e in there if e["t_reply"] is not None}
        reached = {e["len"] for e in there}
        lost = sorted({r[1] for r in reqs} - reached)
        obs["at_s"] = {"requests": len(there), "answered": len(at_s),
                       "max_request_len": max(reached, default=0),
                       "max_answered_len": max([e["len"] for e in at_s.values()] or [0]),
                       "not_reached_max": max(lost, default=0), "not_reached_lens": lost[:8]}
    events, accepted = [], []
    if spec["service"]:
        held = {k: codec.r_keys(credential(cid, k, spec["service"] == "wrong"), k)
                for k in (KEY, NEW_KEY)}
        events, accepted, obs["service"] = service_join(
            path("service"), service_side, source, target, held, phases["t_stop"])
        # The service's own events against the run's: up before the traffic
        # starts, down after the observation, reloaded around the switch.
        at = {n: [e["t"] for e in events if e["event"] == n] for n in ("start", "reload", "stop")}
        edges = at["start"] + [phases["t_send"], phases["t_stop"]] + at["stop"]
        if spec["then"] == "rotate" and len(at["reload"]) == 2:
            edges[2:2] = [at["reload"][0], phases["t_then"], phases["t_switched"],
                          at["reload"][1]]
        elif at["reload"]:
            raise SetupError("the service reloaded %d times" % len(at["reload"]))
        if edges != sorted(edges):
            raise SetupError("the service's log is not of this run's times")
        if os.path.getsize(path("service-err")):
            raise SetupError("the service wrote to its error stream")
    with open(path("tun-b-report")) as f:
        sealed = base.sender_return_us(spec, cell, base._load(path("sender")), f.read(), peers,
                                       base.PADDING_NEUTRAL_KEYS + OPEN_KEYS)
    reply_us = set(open_carriers(ACK_L, s4)) if is_open(spec) else sealed(ACK_L)
    attribute(cell, spec, exch, at_s, proven, ra_d, rb_d, path("tun-b"), reply_us,
              phases["t_app"], outer)
    obs["confirmations"] = base.confirmations(samples, exch, s4, phases["t_app"], beyond, "r",
                                              UNMATCHED, standing)
    obs["verification"] = verification(samples, exch, s4, phases["t_app"])
    back = [e for e in exch if e.get("u_returned")]
    us = [e["u_returned"] for e in back]
    obs["envelope"] = {"acks": len(us), "min_u": min(us, default=0), "max_u": max(us, default=0),
                       "distinct": len(set(us)), "smallest_possible": ACK_L + 4 + 32 + s4,
                       "requests_and_acks": [[e["len"] + 32 + s4, e["u_returned"]]
                                             for e in back][:40]}
    rr = [summarize(raw, UNMATCHED)["rr_upper_u"] for _, raw in samples]
    obs["rr_upper_seen"] = sorted({u for u in rr if u is not None})
    if spec["then"] == "ack_block":
        obs["ack_block"] = after_ack_block(
            samples, phases, ra_d, rb_d, exch, accepted, final,
            rows(path("tun-a"), target, source, dport=REVERSE["port"]),
            sent_by_b(path("tun-b"), target, source, {base._form(a) for a in cell["a_routed"]},
                      exch),
            proven, s4, sealed, outer, spec["window"],
            [max([t for t, _ in base.raw_ips(path(n))] or [0]) for n in CAPTURES])
        obs["ack_block"]["fallback_met"] = folded(
            spec, [s for s in samples if s[0] >= phases["t_then"]], "fallback")["condition_met"]
    if spec["then"] == "rotate":
        obs["rotation"] = after_rotation(spec, samples, phases, exch, events)
    obs["exposed"] = exposed(ev, cid)
    return norm(obs)


def service_digest():
    with open(os.path.join(HERE, SERVICE), "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


# ---------------------------------------------------------------- cells


class Cell7R(base.Cell7I):
    """7.I's topology with the section-6 tunnel, segment and service
    addresses; the outer addresses keep the lab's per-cell scheme."""

    def __init__(self, lab, name, k):
        super().__init__(lab, name, k)
        self.inner4, self.inner6 = dict(INNER4), dict(INNER6)
        self.seg, self.segnet = dict(SEGMENT), SEGMENT_NET


class Lab7R(base.Lab7I):
    CELLS = CELLS

    def next_cell(self, name):
        with self.lock:
            self.k += 1
            return Cell7R(self, name, self.k)

    def peers(self):
        """The unchanged peers' identities, recorded before use."""
        out = {}
        for key in ("awg_go", "awg31_go"):
            path = getattr(self.args, key, None)
            if not path or not os.path.isfile(path) or not os.access(path, os.X_OK):
                raise SetupError("missing prerequisite: %s is not an executable (%r)" % (key, path))
            why = self.oracle_provenance(key)
            if why:
                raise SetupError(why)
            with open(path, "rb") as f:
                out[key] = {"path": path, "sha256": hashlib.sha256(f.read()).hexdigest(),
                            "go_version_m": self.meta.get(key, {}).get("go_version_m")}
        self.meta["peers"] = out
        self.meta["service_sha256"] = service_digest()
        return out

    def fold(self, spec):
        return fold_of(spec)

    # ------------------------------------------------------------ the service

    def provision(self, cid, wrong, *key_ids):
        """The service's credential file: private, outside the evidence
        directory, replaced whole."""
        path = os.path.join(self.args.work_dir, "credentials-%s.json" % cid)
        keys = [{"key_id": k, "secret_hex": credential(cid, k, wrong).hex()} for k in key_ids]
        tmp = path + ".tmp"
        with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
            json.dump({"keys": keys}, f)
        os.replace(tmp, path)
        return path

    @staticmethod
    def responder_keys(cid, key_id):
        """A's UAPI lines for the credential. Sent over the socket only."""
        return "pmtu_secondary_key_id=%d\npmtu_secondary_secret=%s\n" % (
            key_id, credential(cid, key_id).hex())

    def reload(self, c, service, count):
        """SIGHUP the service and wait for its `count`-th reload record."""
        service.send_signal(signal.SIGHUP)
        path = os.path.join(c.dir, ROLE_FILES["service"])
        for _ in range(100):
            with open(path) as f:
                if f.read().count('"event": "reload"') >= count:
                    return
            time.sleep(0.05)
        raise SetupError("the service did not reload its credentials")

    # ------------------------------------------------------------ one cell

    def echo_cell(self, cid):
        """Run cell `cid`, keep its witness files and derive its observation
        from them (the same derivation the offline evaluator repeats)."""
        spec, c = spec_of(cid), self.next_cell(cid)
        s4 = 64 if "s4=64" in spec["awg"] else 0
        phases = dict.fromkeys(("t_send", "t_app", "t_observe_end", "t_then", "t_switched",
                                "t_then_end", "t_stop"))
        samples, sender, creds, service = [], None, None, None
        app, beyond = app_of(spec), spec["target"] == "beyond"
        try:
            c.topology()
            c.clamps(spec["fwd"] if spec["fwd"] < 1472 else None,
                     spec["rev"] if spec["rev"] < 1472 else None)
            c.segment()
            dst, side = (c.seg["s"], "s") if beyond else (c.inner4["b"], "b")
            with open(os.path.join(c.dir, ROLE_FILES["cell"]), "w") as f:
                json.dump({"cell": cid, "spec": spec, "k": c.k, "source": c.inner4["a"],
                           "target": dst, "port": PORT, "family": 4, "s4": s4, "app": app,
                           "app_source": c.inner4["a"], "app_dest": c.inner4["b"],
                           "outer_a": c.addr4["a"], "outer_b": c.addr4["b"],
                           "a_routed": [c.inner4["a"], c.inner6["a"]],
                           "b_routed": [c.inner4["b"], c.inner6["b"]],
                           "service_sha256": service_digest() if spec["service"] else None},
                          f, indent=1, sort_keys=True)
            c.full_capture("r", "ra", "ra")
            c.full_capture("r", "rb", "rb")
            if beyond:
                c.full_capture("s", "eth0", "s")
            c.start("a", self.cli, connected=True)
            c.start_peer(getattr(self.args, base.SENDERS[spec["peer"]][0]), "amneziawg-go")
            c.full_capture("a", c.ifname["a"], "tun-a")
            c.full_capture("b", c.ifname["b"], "tun-b")
            if spec["awg"]:
                for end in "ab":  # device keys precede any peer section
                    reply = c.uapi(end, "set=1\n%s\n" % spec["awg"])
                    if "errno=0" not in reply:
                        raise SetupError("AWG device keys refused on %s: %r" % (end, reply))
            c.configure("b", 4)
            if spec["service"]:
                creds = self.provision(cid, spec["service"] == "wrong", KEY)
                service = c.bg(side, ["python3", "-I", os.path.join(HERE, SERVICE), "--bind", dst,
                                      "--port", str(PORT), "--credentials", creds, "--log",
                                      os.path.join(c.dir, ROLE_FILES["service"])],
                               os.path.join(c.dir, ROLE_FILES["service-err"]))
                c.wait_listening(side, PORT)
            c.configure("a", 4, (
                "pmtu_policy=endpoint_preferred\npmtu_activate=true\npmtu_secondary=responder\n"
                "pmtu_secondary_target=%s\npmtu_secondary_port=%d\npmtu_secondary_scope=%s\n%s%s%s"
                % (dst, PORT, spec["scope"], self.responder_keys(cid, KEY),
                   "allowed_ip=%s\n" % c.segnet if beyond else "",
                   "pmtu_fallback_u=%d\n" % spec["fallback"] if spec["fallback"] else "")))
            sender = self.sender_record(c, spec)
            sender["link_before"] = self.link_record(c)
            c.app_recv("b", 3600)
            c.wait_listening("b", app["port"])
            phases["t_send"] = time.time()
            c.app_send("a", app["len"], count=app["count"], interval=app["interval"],
                       tag=app["tag"], wait=False)
            phases["t_app"] = time.time()
            self.observe(c, spec, samples)
            phases["t_observe_end"] = time.time()
            if spec["then"]:
                getattr(self, spec["then"])(c, cid, spec, samples, phases, service)
                phases["t_then_end"] = time.time()
        finally:
            phases["t_stop"] = time.time()
            if sender is not None:
                sender["link_after"] = self.link_record(c)
                with open(os.path.join(c.dir, ROLE_FILES["sender"]), "w") as f:
                    json.dump(sender, f, indent=1, sort_keys=True)
            c.stop()
            if creds:
                os.unlink(creds)
            with open(os.path.join(c.dir, ROLE_FILES["status"]), "w") as f:
                json.dump({"samples": samples}, f)
            with open(os.path.join(c.dir, ROLE_FILES["phases"]), "w") as f:
                json.dump(phases, f, indent=1, sort_keys=True)
        obs = derive(self.ev, cid, self.meta.get("peers"))
        self.witnesses[cid] = inventory(self.ev, cid)
        return cid, obs

    def ack_block(self, c, cid, spec, samples, phases, service):
        """One datagram that is no request (the service must stay silent),
        then every ACK dropped on R until the client gives up on R, while
        B's own small stream keeps the tunnel's reverse direction alive."""
        c.app_send("a", GARBAGE["len"], tag=GARBAGE["tag"], port=PORT)
        path = os.path.join(c.dir, "ack-block.nft")
        with open(path, "w") as f:
            f.write("table inet t7rblock {\n chain c { type filter hook forward priority -20;"
                    " policy accept;\n  iifname \"rb\" oifname \"ra\" meta l4proto udp ip length"
                    " > %d drop\n }\n}\n" % (ACK_BLOCK_U + 28))
        c.ex("r", "nft", "-f", path)
        c.app_recv("a", 3600)
        c.wait_listening("a", REVERSE["port"])
        c.app_send("b", REVERSE["len"], count=REVERSE["count"], interval=REVERSE["interval"],
                   tag=REVERSE["tag"], wait=False)
        # An ACK that crossed just before counts for the client.
        time.sleep(1)
        phases["t_then"] = time.time()
        self.observe(c, dict(spec, until="fallback", limit=420), samples)

    def rotate(self, c, cid, spec, samples, phases, service):
        """Section 8.7: the new key at the service, the client's switch, the
        old key's removal."""
        self.provision(cid, False, KEY, NEW_KEY)
        self.reload(c, service, 1)
        phases["t_then"] = time.time()
        reply = c.uapi_set("a", "update_only=true\n" + self.responder_keys(cid, NEW_KEY))
        phases["t_switched"] = time.time()
        if "errno=0" not in reply:
            raise SetupError("the credential change was refused: %r" % reply.strip())
        self.provision(cid, False, NEW_KEY)
        self.reload(c, service, 2)
        self.observe(c, spec, samples)


default = base.default
