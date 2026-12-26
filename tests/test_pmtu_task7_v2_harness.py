# Copyright (c) 2026 Vadim Smirnov (doing business as WireSock). All rights reserved.
# SPDX-License-Identifier: BSD-3-Clause
"""Unit tests for the version 2 C-host evaluator (stage 7.F).

A model writes a complete evidence directory by hand -- the driver's log,
full captures, the service's and the peers' records -- as the contract says a
conforming run looks. The evaluator must pass it whole, and each test then
breaks one observation and says what the verdict has to become. No product
code runs here. One class compiles the driver against a scripted library, to
show the order of its own calls.
"""

import concurrent.futures
import contextlib
import copy
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import types
import unittest
import unittest.mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "pmtu"))

import task7_ffi_v2_conformance as conf  # noqa: E402
import task7_responder as service  # noqa: E402
import task7_vectors as codec  # noqa: E402

SCENARIOS = os.path.join(HERE, "pmtu", "task7_ffi_v2_scenarios.json")
MANIFEST = conf.load(SCENARIOS)
WALL = 1_790_000_000_000_000
OUTER_A, OUTER_B = ("10.240.1.1", 51820), ("10.241.1.2", 51821)
SOURCE, TARGET, NEW_TARGET, BEYOND = "10.77.0.2", "10.77.0.1", "10.77.0.3", "10.78.0.10"
LIBRARY = "/lab/target/debug/libboringtun.so"
SENTINEL, NULL = "0x00007ffc00001230", "0x0000000000000000"
KEY, NEW_KEY = 7, 8
ROUTER = "10.240.1.2"
# The approved amneziawg-go build, by its bytes and its source revision.
AWG_GO_SHA256 = "b36fcc9a5fba12595f1a7e3142e0fbd075409ff978b7b6062a1c222e1bd6906d"
AWG_GO_REVISION = "b5928efb6ca19f0153958460c3d141f04abc5c2e"
HOST_ELF, LIBRARY_ELF, PEER_ELF = b"the driver", b"the library", b"the version 1 host"


def ip4(text):
    return bytes(map(int, text.split(".")))


def addr16(text):
    return text if isinstance(text, bytes) else ip4(text) + bytes(12)


def config(tier=0, policy=1, target=TARGET, scope=1, **kw):
    v = dict(policy=policy, family=4, base_u=1200, floor_u=548, maximum_u=1472, fallback_u=1300,
             bootstrap_u=548, receive_max_u=1472, host_features=15 if tier else 7, profile_id=1)
    if tier:
        v.update(tier=tier, scope=scope, inner_family=4, port=4797 if tier == 2 else 0,
                 target=addr16(target), source=addr16(SOURCE))
    v.update(kw)
    return conf.pack("config2", **v)


def config1():
    """The version 1 configuration of the driver's old contexts."""
    return struct.pack("<16I", 64, 1, 0, 0, 1, 4, 1200, 548, 1472, 1300, 548, 1472, 7, 1, 0, 0)


def path(token=1, **kw):
    return conf.pack("path1", **dict(dict(path=token, profile=1, hard_u=1472, ip_header=20,
                                          qualification=31, family=4), **kw))


def secondary(mask, tier=0, target=None, **kw):
    v = dict(mask=mask)
    if tier and mask & 1:
        v.update(tier=tier, scope=1, inner_family=4, port=4797 if tier == 2 else 0,
                 target=addr16(target), source=addr16(SOURCE))
    v.update(kw)
    return conf.pack("secondary2", **v)


def cred(key_id=KEY, **kw):
    return dict(dict(declared=64, backing=64, version=2, align=0, key_id=key_id,
                     secret_zero=False, clean=True, unchanged=True), **kw)


def rec(name, raw, tail=0, **kw):
    b = raw + bytes(tail)
    declared = struct.unpack("<I", b[:4])[0]
    return dict(dict(name=name, view="slot", align=0, declared=declared, before=b.hex(),
                     after=b.hex(), unchanged=True), **kw)


LIMITS = rec("limits", conf.pack("limits1", transport_u=65507, control_u=65507,
                                 candidate_u=65507))
PACKET = {"len": 84, "bytes": "45" + "00" * 83}


def inner(flags=1):
    return rec("inner", conf.pack("inner1", ipv4=ip4(SOURCE), address_flags=flags))


def rx(u, token=1, profile=1):
    """The facts of one received datagram, as the driver gives them."""
    host, port = OUTER_B
    return (struct.pack("<IIII", 104, 1, 0, 0) + path(token, profile=profile)
            + struct.pack("<II", 4, port) + addr16(host) + struct.pack("<II", u, 0))


def prefill(record, declared=None):
    size = conf.RECORDS[record]["size"]
    n = declared or size
    head = struct.pack("<IIII", n, int(record[-1]), 0, 0)
    return head + b"\xa5" * (size - 16) + bytes(max(0, n - size))


def publish(before, record, body):
    size = conf.RECORDS[record]["size"]
    return before[:16] + body[16:] + before[size:]


def slot(before, after):
    return {"view": "slot", "sentinel": SENTINEL, "before": before, "after": after}


class Host:
    """The records one conforming driver process writes."""

    def __init__(self, name, tier="none", **cell):
        self.name, self.records, self.t, self.next = name, [], 1000, 100
        self.wire, self.tun_b, self.tun_a = {"ra": [], "rb": []}, [], []
        self.files, self.attempts, self.key = {}, 0, ("setup", name, tier, "default")
        self.attempt, self.control, self.tokens, self.ctx = "setup", False, 0, None
        self.state, self.counter = {}, 0
        self.cell = dict(dict(program=name, tier=tier, source=SOURCE, target=TARGET,
                              new_target=NEW_TARGET, port=4797, outer_a="%s:%d" % OUTER_A,
                              outer_b="%s:%d" % OUTER_B, key_id=KEY, new_key_id=NEW_KEY), **cell)
        self.emit("start", program=name, abi="v2", slack_ms=50, sentinel=SENTINEL,
                  library=LIBRARY)

    def emit(self, record, **kw):
        r = {"suite": "v2", "run_id": "model", "process_id": self.name + ":1", "role": "driver",
             "seq": len(self.records), "t": self.t, "wall": WALL + self.t * 1000,
             "case": self.key[0], "subcase": self.key[1], "tier": self.key[2],
             "fixture": self.key[3], "attempt_id": self.attempt, "control": self.control,
             "record": record}
        r.update(kw)
        self.records.append(r)
        return r

    @contextlib.contextmanager
    def clause(self, case, sub, tier="none", fixture="default"):
        saved = self.key, self.attempt, self.control
        self.attempts += 1
        self.key, self.attempt = (case, sub, tier, fixture), "a%d" % self.attempts
        self.control = (case, sub) in conf.CONTROLS
        yield
        self.key, self.attempt, self.control = saved

    def end(self):
        self.emit("end", exit=0)
        return self

    # -- calls ---------------------------------------------------------

    def base_status(self):
        return dict(state=1, tier=1, capability=1, path=1, session=1, profile=1, evidence=1,
                    operational_u=548, configured_u=1472, value_flags=161, deadline=self.t + 16000,
                    **{})

    def status_body(self, record="status2", **over):
        v = dict(self.base_status(), **self.state)
        v.update(over)
        if record == "status1":
            v = {k: x for k, x in v.items() if k in conf.RECORDS["status1"]["fields"]}
        return conf.pack(record, **v)

    def create(self, cfg, pth=None, credential=None, ret=0, out=None, version=2, s4=0, **kw):
        pth = pth or path()
        api = conf.API % ("create", version)
        inputs = [rec("config", cfg) if isinstance(cfg, bytes) else cfg,
                  rec("path", pth) if isinstance(pth, bytes) else pth]
        r = dict(api=api, api_version=version, now=self.t, inputs=inputs, credential=credential,
                 s4=s4, attached=False, live=[], subject="none", subject_created_by="none",
                 probe=None)
        r["return"] = ret
        if ret == 0:
            self.tokens += 1
            pointer = "0x000055550000%04x" % (self.tokens * 16)
            r["out"] = out or slot(SENTINEL, pointer)
            name = "status%d" % version
            before = prefill(name)
            after = publish(before, name, self.status_body(name))
            r["probe"] = {"api": conf.API % ("status", version), "return": 0, "now": self.t,
                          "pointer": pointer, "out": self.out(name, before, after)}
            self.ctx = r["subject"] = "ctx-%d" % self.tokens
            r["subject_created_by"] = "create_v%d" % version
            self.by = r["subject_created_by"]
        else:
            r["out"] = out or slot(SENTINEL, NULL)
        r.update(kw)
        return self.emit("create", **r)

    def out(self, name, before, after, view="slot", **kw):
        return dict(dict(name=name, view=view, align=0,
                         declared=struct.unpack("<I", before[:4])[0], before=before.hex(),
                         after=after.hex()), **kw)

    def call(self, op, version=2, ret=0, inputs=(), out=None, **kw):
        r = dict(api=conf.API % (op, version), api_version=version, subject=self.ctx,
                 subject_created_by=self.by, now=self.t, inputs=list(inputs), out=out, **kw)
        r["return"] = ret
        return self.emit("call", **copy.deepcopy(r))

    def status(self, version=2, declared=None, ret=0, **over):
        name = "status%d" % version
        before = prefill(name, declared)
        after = publish(before, name, self.status_body(name, **over)) if ret == 0 else before
        return self.call("status", version, ret, out=self.out(name, before, after))

    def result(self, op, ret, version=2, declared=None, output=b"", dst=None, inputs=None,
               untouched=False, **fields):
        name = "result%d" % version
        before = prefill(name, declared)
        v = dict(self.bound(), session=1, evidence=1,
                 deadline=self.t + 16000)
        v.update(fields)
        after = before if untouched else publish(before, name, conf.pack(name, **v))
        if inputs is None:
            inputs = {"write": [inner()], "read": [rec("rx", rx(84))], "poll": []}[op] + [LIMITS]
        d = dst or {"len": 65536, "output": output.hex(), "clean": True}
        src = {} if op == "poll" else {"src": PACKET}
        return self.call(op, version, ret, inputs, self.out(name, before, after), dst=d, **src)

    def bound(self):
        return {k: self.state.get(k, 1) for k in ("path", "profile")}

    def idle(self, **kw):
        return self.result("poll", 1, reason=0, **kw)

    def event(self, kind, out, ret=0, actual=0, code=0, accepted=0):
        raw = conf.pack("event1", kind=kind, code=code, handle=out["handle"], accepted=accepted,
                        actual_u=actual, **self.bound())
        return self.call("event", 1, ret, [rec("event", raw)])

    def datagram(self, u, response=False):
        self.counter += 1
        head = struct.pack("<IIQ", 4, 5, self.counter)
        fill = hashlib.sha512(b"%s %d %d" % (self.name.encode(), self.counter, response)).digest()
        return (head + fill * (u // 64 + 1))[:u]

    def cross(self, raw, outward=True, only=("ra", "rb"), at=None):
        """`raw` seen on the links at `at` ms: a reply just before now."""
        at = self.t - (0 if outward else 1) if at is None else at
        a, b = (OUTER_A, OUTER_B) if outward else (OUTER_B, OUTER_A)
        pkt = codec.udp_packet(ip4(a[0]), ip4(b[0]), a[1], b[1], raw)
        for side in only:
            self.wire.setdefault(side, []).append((at, pkt))

    def output(self, u, flags, op="poll", raw=None, inputs=None, **fields):
        raw = raw or self.datagram(u)
        self.next += 1
        d = self.t + (16000 if not flags & 128 else 2000)
        self.result(op, 0, output=raw, inputs=inputs, kind=1, handle=self.next, output_len=len(raw),
                    event_flags=32 | flags, deadline=fields.pop("deadline", d), **fields)
        return {"handle": self.next, "raw": raw, "deadline": d}

    def send(self, out, actual=None, ret=0, only=("ra", "rb")):
        n = len(out["raw"])
        self.emit("send", handle=out["handle"], len=n, n=n, errno=0, accepted=self.t,
                  bytes=out["raw"].hex())
        self.cross(out["raw"], only=only)
        return self.event(conf.SENT, out, ret, actual or n, accepted=self.t)

    def receive(self, u, inner=b"", ret=1, raw=None, only=("ra", "rb"), **fields):
        raw = raw or self.datagram(u, True)
        self.cross(raw, False, only)
        self.emit("recv", len=len(raw), truncated=False, bytes=raw.hex(),
                  **{"from": "%s:%d" % OUTER_B})
        src = {"len": len(raw), "bytes": raw.hex()}
        fields.setdefault("consumed", 1)
        fields.setdefault("inputs", [rec("rx", rx(len(raw), *self.bound().values())), LIMITS])
        r = self.result("read", ret, output=inner, output_len=len(inner), **fields)
        r["src"] = src
        if inner:
            self.emit("tun", dir="write", bytes=inner.hex())
        return raw

    def write(self, dst=None, ret=0, **fields):
        if ret == 0:
            return self.output(116, 256, "write", consumed=1, **fields)
        return self.result("write", ret, dst=dst, **fields)

    def update(self, raw, credential=None, ret=0, now=None, **kw):
        r = self.call("secondary", 2, ret, [rec("update", raw)], credential=credential, **kw)
        r["now"] = self.t if now is None else now
        return r

    def wait(self, ms):
        """The driver sleeps until its next advertised deadline."""
        self.t += ms


def pcap(path_, packets):
    with open(path_, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 101))
        for t, raw in packets:
            us = WALL + t * 1000 + 200
            f.write(struct.pack("<IIII", us // 10**6, us % 10**6, len(raw), len(raw)) + raw)
    with open(path_ + ".txt", "w") as f:
        f.write("%d packets captured\n%d packets received by filter\n0 packets dropped by kernel\n"
                % (len(packets), len(packets)))


# ---------------------------------------------------------------- the programs


def silent_e(h):
    """Three capability requests nobody answers, 16 s apart."""
    for _ in range(3):
        h.status()
        h.send(h.output(192, 128))
        h.wait(16000)
        h.idle()


def request(h, tier, u, key_id, target, seq):
    """The inner packet of one secondary request of size `u`."""
    n = u - 32
    if tier == "I":
        body = (b"BTPMTUI1" + struct.pack("!Q", seq) + bytes(n))[:n - 28]
        icmp = struct.pack("!BBHHH", 8, 0, 0, 77, seq) + body
        icmp = icmp[:2] + struct.pack("!H", codec.csum(icmp)) + icmp[4:]
        head = struct.pack("!BBHHHBBH4s4s", 0x45, 0, n, 0, 0x4000, 64, 1, 0, ip4(SOURCE),
                           ip4(target))
        return head[:10] + struct.pack("!H", codec.csum(head)) + head[12:] + icmp
    k_req, _ = codec.r_keys(conf.credential(h.name, key_id), key_id)
    p = codec.r_request(n - 28, u, n, k_req, key_id=key_id, epoch=bytes([key_id]) * 16,
                        nonce=struct.pack("<QQ", seq, 1), seq=seq)
    return codec.udp_packet(ip4(SOURCE), ip4(target), 50000, 4797, p)


def answer(h, tier, req, key_id):
    if tier == "I":
        return codec.reply(req)
    p = codec.udp_parts(req)
    _, k_ack = codec.r_keys(conf.credential(h.name, key_id), key_id)
    return codec.udp_packet(p["dst"], p["src"], 4797, p["sport"], codec.r_ack(p["payload"], k_ack))


def ask(h, tier, u, key_id=KEY, target=None, log="service", seq=1, answered=True, **fields):
    """One secondary request, sent; its ACK's arrival at B's tunnel."""
    first = u == {"I": 96, "R": 208}[tier]
    out = h.output(u, conf.EV_SECONDARY | (conf.EV_CONTROL if first else conf.EV_PROBE), **fields)
    h.send(out)
    h.idle()
    h.state.update(tier=conf.TIER_CODE[tier], pending=1, outstanding=1)
    if first:
        h.state.update(outcome=1)
    h.status()
    req = request(h, tier, u, key_id, target or h.cell["target"], seq)
    h.tun_b.append((h.t + 5, req))
    ack = answer(h, tier, req, key_id) if answered else None
    if ack:
        h.tun_b.append((h.t + 10, ack))
    if tier == "R" and answered:
        p, a = codec.udp_parts(req)["payload"], codec.udp_parts(ack)["payload"]
        at = (WALL + (h.t + 7) * 1000) / 1e6
        h.files.setdefault(log, []).append(dict(
            service.described(p), event="datagram", t=at + 1e-4, t_in=at, src=SOURCE,
            sport=50000, len=len(p), verdict="accepted", sha256=hashlib.sha256(p).hexdigest(),
            ack_sha256=hashlib.sha256(a).hexdigest(), ack_len=len(a)))
    return req, ack


def got(h, tier, ack, disposition):
    h.state.update(pending=0, outstanding=0)
    h.receive(len(ack) + -len(ack) % 16 + 32, event_flags=3 | conf.EV_CONSUMED,
              disposition=disposition)


def bring_up(h, tier, scope_asserted=1, target=TARGET):
    code = conf.TIER_CODE[tier]
    h.create(config(code, scope=scope_asserted, target=target),
             credential=cred() if tier == "R" else None)
    h.state.update(scope_asserted=scope_asserted, outcome=0)
    silent_e(h)


def ready(h, tier, key_id=KEY, target=None, seq=1, log="service"):
    u = {"I": 96, "R": 208}[tier]
    _, ack = ask(h, tier, u, key_id, target, log, seq)
    h.wait(40)
    got(h, tier, ack, 2)
    h.state.update(outcome=2, state=2, tier=conf.TIER_CODE[tier])
    h.status()


def base(h, tier, scope, key_id=KEY, seq=2, log="service"):
    h.wait(1000)
    _, ack = ask(h, tier, 1200, key_id, None, log, seq)
    h.wait(45)
    got(h, tier, ack, 1)
    h.state.update(state=3, confirmed_u=1200, operational_u=1200, value_flags=161 | 4,
                   scope=scope)
    h.status()


def positive(name, tier, scope, asserted=1, target=TARGET):
    h = Host(name, tier, target=target)
    bring_up(h, tier, asserted, target)
    ready(h, tier)
    base(h, tier, scope)
    return h.end()


def restarted(h, key_id, target, log, tier):
    """After an accepted update: E again, then readiness to the new identity."""
    silent_e(h)
    ready(h, tier, key_id, target, 9, log)


def retarget(name, tier):
    h = Host(name, tier)
    bring_up(h, tier)
    key = conf.key_of(next(i for i in MANIFEST["instances"] if i["program"] == name))
    with h.clause(*key):
        held = h.output({"I": 96, "R": 208}[tier], conf.EV_SECONDARY | conf.EV_CONTROL)
        h.state.update(state=8, tier=conf.TIER_CODE[tier], outcome=1, outstanding=1, pending=1)
        h.status()
        mask, new = (1, None) if tier == "I" else (3, cred(NEW_KEY))
        h.update(secondary(mask, conf.TIER_CODE[tier], NEW_TARGET), new)
        h.state.update(state=1, tier=1, outcome=0, reason=23, secondary_generation=1, evidence=2,
                       outstanding=0, pending=0)
        h.status()
        h.write(ret=2, dst={"len": 65536, "output": "", "clean": True})
        h.result("poll", 0, kind=6, handle=held["handle"], reason=23, evidence=2)
        h.event(conf.SENT, held, -7, len(held["raw"]), accepted=h.t)
    restarted(h, NEW_KEY if tier == "R" else KEY, NEW_TARGET, "service-new", tier)
    return h.end()


def recredential():
    h = Host("recredential-R", "R")
    bring_up(h, "R")
    ready(h, "R")
    with h.clause("V2-08", "S4", "R"):
        h.status()
        h.update(secondary(1, 2, NEW_TARGET), None, -3, now=h.t + 1)
        h.status()
    with h.clause("V2-08", "S3", "R"):
        h.status()
        h.update(secondary(2), cred(NEW_KEY))
        h.state.update(state=1, tier=1, outcome=0, reason=24, secondary_generation=1, evidence=2)
        h.status()
    restarted(h, NEW_KEY, TARGET, "service", "R")
    return h.end()


def rotate():
    h = Host("rotate-R", "R")
    bring_up(h, "R")
    ready(h, "R")
    base(h, "R", 2)
    h.wait(1000)
    _, late = ask(h, "R", 1336, KEY, None, "service", 3)
    h.wait(300)
    with h.clause("V2-12", "S1", "R"):
        h.status()
        h.update(secondary(2), cred(NEW_KEY))
        h.state.update(state=1, tier=1, outcome=0, reason=24, secondary_generation=1, evidence=2,
                       confirmed_u=0, scope=0, value_flags=161, pending=0, outstanding=0)
        h.status()
        got(h, "R", late, 4)
        h.status()
    restarted(h, NEW_KEY, TARGET, "service", "R")
    return h.end()


def ping(h, seq):
    """An application echo from A's TUN to B's and back."""
    body = struct.pack("!BBHHH", 8, 0, 0, 1, seq) + b"app" + bytes(53)
    body = body[:2] + struct.pack("!H", codec.csum(body)) + body[4:]
    head = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 84, seq, 0, 64, 1, 0, ip4(SOURCE), ip4(TARGET))
    req = head[:10] + struct.pack("!H", codec.csum(head)) + head[12:] + body
    h.tun_a.append((h.t, req))
    h.emit("tun", dir="read", bytes=req.hex())
    out = h.write()
    h.send(out)
    h.tun_b.append((h.t + 2, req))
    rep = codec.reply(req)
    h.tun_b.append((h.t + 3, rep))
    h.wait(5)
    h.receive(116, rep, 0, kind=2, event_flags=3)
    h.tun_a.append((h.t, rep))


def confirmed_e(h, u=1200, state=4):
    h.state.update(state=state, tier=1, capability=2, confirmed_u=u, operational_u=u, scope=1,
                   value_flags=161 | 4)
    h.status()


def converge(h, create=True):
    """The authenticated endpoint tier against a peer that answers it."""
    h.send(h.output(192, 128))
    h.wait(20)
    h.receive(192, event_flags=3)
    h.state.update(capability=2, state=2)
    h.status()
    h.wait(1000)
    h.send(h.output(1200, 64))
    h.wait(20)
    h.receive(192, event_flags=3)
    confirmed_e(h, 1200, 3)


def held_status(h, held):
    h.state.update(outstanding=held)
    h.status()


def lifecycle():
    h = Host("lifecycle", peer_log=True)
    h.create(config())
    h.files["peer"] = [{"t": 1, "create": 0, "ctx": 1},
                       {"t": 2, "status": {"ret": 0, "tier": 1, "confirmed": 1200}}]
    converge(h)
    ping(h, 1)
    h.idle()
    h.emit("wake", reason="deadline", until=h.t + 16000, advertised=h.t + 16000,
           at=h.t + 16001, slept=16001)
    h.wait(16001)
    h.idle()
    confirmed_e(h, 1472)
    with h.clause("V2-01", "S2"):
        held_status(h, 0)
        o = h.write()
        held_status(h, 1)
        h.event(conf.WOULD_BLOCK, o)
        held_status(h, 1)
        h.event(conf.WRITABLE, o)
        held_status(h, 1)
        h.send(o)
        held_status(h, 0)
    with h.clause("V2-13", "S1"):
        held_status(h, 0)
        dst = {"len": 32, "before": "cc" * 32, "after": "cc" * 32}
        h.write(dst, -8, code=8, required_len=116, allowed_len=1472)
        held_status(h, 0)
        o = h.write()
        held_status(h, 1)
        h.send(o)
        held_status(h, 0)
    with h.clause("V2-13", "S2"):
        o = h.write()
        held_status(h, 1)
        h.wait(300)
        h.send(o)
        held_status(h, 0)
    with h.clause("V2-13", "S3"):
        o = h.write()
        held_status(h, 1)
        h.event(conf.SENT, o, -14, 115, accepted=h.t)
        held_status(h, 0)
        h.event(conf.SENT, o, -7, 116, accepted=h.t)
        held_status(h, 0)
    with h.clause("V2-13", "S4"):
        o = h.write()
        held_status(h, 1)
        h.wait(16000)
        h.idle()
        held_status(h, 0)
        h.event(conf.SENT, o, -7, 116, accepted=o["deadline"] - 1)
        held_status(h, 0)
    return h.end()


def cross():
    h = Host("cross")
    h.create(config1(), version=1)
    converge(h)
    h.result("poll", 1, 1)  # the setup ends with nothing left to do
    with h.clause("V2-03", "S1"):
        for v in (1, 2):
            o = h.output(116, 256, "write", consumed=1) if v == 2 else None
            if v == 1:
                raw = h.datagram(116)
                h.next += 1
                h.result("write", 0, 1, output=raw, kind=1, handle=h.next, output_len=116,
                         event_flags=32 | 256, consumed=1)
                o = {"handle": h.next, "raw": raw, "deadline": h.t + 16000}
            h.send(o)
            plain = b"\x45" + bytes(83)
            raw = h.datagram(116, True)
            h.cross(raw, False)
            h.emit("recv", len=116, truncated=False, bytes=raw.hex(),
                   **{"from": "%s:%d" % OUTER_B})
            r = h.result("read", 0, v, output=plain, output_len=84, kind=2, consumed=1,
                         event_flags=3, inputs=[rec("rx", rx(116)), LIMITS])
            r["src"] = {"len": 116, "bytes": raw.hex()}
            h.result("poll", 1, v)
            h.status(v)
    return h.end()


def held_trace(name, tier, sub):
    """V2-11.S4 and S5.clock: a held ordinary output and one refused update."""
    h = Host(name, tier)
    code = conf.TIER_CODE[tier]
    h.create(config(code), credential=cred() if tier == "R" else None)
    converge(h)
    with h.clause("V2-11", sub, tier):
        o = h.write()
        h.t = o["deadline"] - 1
        h.state.update(outstanding=1, deadline=o["deadline"])
        t = h.t
        h.status()
        if sub == "S4":
            bad = secondary(1, 3, "239.1.2.3") if tier == "I" else secondary(1, 2, NEW_TARGET)
            h.update(bad, None, -3, now=t + 1)
            h.status()
            h.t = t + 1
            dst = {"len": 32, "before": "cc" * 32, "after": "cc" * 32}
            h.write(dst, -8, code=8, required_len=116, allowed_len=1472)
            h.event(conf.SENT, o, -7, 116, accepted=t)
            h.t = t
            h.status(ret=-3)
            h.t = t + 1
        else:
            mask, new = (1, None) if tier == "I" else (3, cred(NEW_KEY))
            h.update(secondary(mask, code, NEW_TARGET), new, -3, now=t - 1)
            h.status()
    return h.end()


def too_big(raw, mtu):
    """The router's own report on the datagram `raw` from A."""
    pkt = codec.udp_packet(ip4(OUTER_A[0]), ip4(OUTER_B[0]), OUTER_A[1], OUTER_B[1], raw)
    icmp = struct.pack("!BBHHH", 3, 4, 0, 0, mtu) + pkt[:548]
    icmp = icmp[:2] + struct.pack("!H", codec.csum(icmp)) + icmp[4:]
    head = struct.pack("!BBHHHBBH4s4s", 0x45, 0xC0, 576, 0, 0, 64, 1, 0, ip4(ROUTER),
                       ip4(OUTER_A[0]))
    return head[:10] + struct.pack("!H", codec.csum(head)) + head[12:] + icmp


def hint_program(name, report, hold=80):
    """One reported (or not) search request whose answer is held `hold` ms."""
    h = Host(name, mtu=1400)
    h.create(config(hint_features=1))
    h.files["peer"] = [{"t": 1, "create": 0}]
    h.files["branch"] = [{"event": "start", "pid": 4}]
    converge(h)
    fixture = "report" if report else "no-hint-control"
    h.wait(1000)
    with h.clause("V2-09", "S1", "none", fixture):
        o = h.output(1472, 64, deadline=h.t + 2000)
        h.state.update(state=3, outstanding=1, pending=1, evidence_expiry=900000,
                       confirmation_due=600000, secondary_generation=0)
        h.status()
        h.send(o, only=("ra", "alt"))
        accepted = h.t
        sha = hashlib.sha256(o["raw"]).hexdigest()
        h.files["branch"].append({"event": "forwarded", "sha256": sha,
                                  "t": (WALL + h.t * 1000 + 900) / 1e6, "len": 1472})
        ack = h.datagram(136, True)
        h.files["peer"] += [
            {"t": h.t + 2, "recv": 1472, "from": "%s:%d" % OUTER_A, "truncated": 0, "token": 1},
            {"t": h.t + 2, "call": "read", "ret": 1, "kind": 0, "handle": 0, "len": 0,
             "consumed": 1},
            {"t": h.t + 2, "call": "poll", "ret": 0, "kind": 1, "handle": 9, "len": 136,
             "consumed": 0},
            {"t": h.t + 2, "send": 9, "len": 136, "result": "sent", "path": 1}]
        h.wire["ra"].append((h.t + 1, too_big(o["raw"], 1400)))
        h.status()
        h.wait(30)
        h.emit("errqueue", errno=90, origin=2, type=3, code=4, info=1400,
               quote=o["raw"][:520].hex(), **{"from": ROUTER, "to": "%s:%d" % OUTER_B})
        raw = conf.pack("hint2", origin=2, icmp_type=3, icmp_code=4, kind=1, mtu=1400, path=1,
                        received_at=h.t, dst_family=4, dst_port=OUTER_B[1],
                        dst_address=addr16(OUTER_B[0]), quote_flags=1)
        quote = {"len": 520, "bytes": o["raw"][:520].hex()}
        if report:
            h.call("hint", 2, 0, [rec("hint", raw)], quote=quote)
            h.state.update(pending=0, outstanding=0, hints_applied=1, os_hint_u=1372,
                           os_hint_grade=1, value_flags2=4 | 8 | 32, search_bound_u=1368)
            h.status()
        h.cross(ack, False, ("rb",), h.t + 40)
        h.cross(ack, False, ("ra",), h.t + hold - 30)
        for event, at in (("held", 41), ("released", hold - 29)):
            h.files["branch"].append({"event": event, "t": (WALL + (h.t + at) * 1000) / 1e6,
                                      "sha256": hashlib.sha256(ack).hexdigest(), "len": 136})
        h.wait(10)
        h.receive(1372, event_flags=19)  # the peer's own search goes on meanwhile
        h.status()
        h.wait(hold - 10)
        h.receive(136, raw=ack, only=(), event_flags=3)
        if not report:
            h.state.update(confirmed_u=1472, operational_u=1472, pending=0, outstanding=0)
        h.status()
        if report:
            h.event(conf.SENT, o, -7, 1472, accepted=accepted)
    if report:
        with h.clause("V2-10", "S1"):
            h.status()
            h.call("hint", 2, 1, [rec("hint", raw)], quote=quote)
            h.state.update(hints_ignored=1)
            h.status()
        h.send(h.output(136, 128))  # the setup's own traffic, inside the attempt
        h.send(h.write())
        h.status()
        h.wait(1000)
        with h.clause("V2-09", "S1", "none", fixture):
            more = h.output(1336, 64)
            h.state.update(pending=1, outstanding=1)
            h.status()
            h.send(more)
    if report:
        # The replacement belongs to the report's own attempt.
        first = next(r["attempt_id"] for r in h.records if r["case"] == "V2-09")
        for r in h.records:
            if r["case"] == "V2-09":
                r["attempt_id"] = first
    return h.end()


CREATE_MUTATIONS = {
    "path-version": ("path", dict(abi_version=7)), "config-version": ("config", dict(abi_version=1)),
    "config-header-reserved": ("config", dict(header_reserved=1)),
    "config-reserved": ("config", dict(reserved=b"\1" + bytes(11))),
    "hint-flags": ("config", dict(hint_features=2)), "target": ("config", dict(target=addr16("239.1.2.3"))),
    "host": ("config", dict(host_features=7)), "required": ("config", dict(policy=2)),
    "disabled": ("config", dict(policy=0)),
}


def create_fixture(h, inst):
    """One V2-04 or V2-05.S1 attempt, its input broken as its row says."""
    e, tier = inst["expect"], inst["tier"]
    code = conf.TIER_CODE[tier]
    faults = [f for f in (e["fault"], e.get("also")) if f]
    values = {"config": dict(policy=e.get("policy", 1)), "path": {}}
    credential, s4, tail, over = cred() if tier == "R" else None, 0, 0, {}
    out = None
    for f in faults:
        if f in CREATE_MUTATIONS:
            values[CREATE_MUTATIONS[f][0]].update(CREATE_MUTATIONS[f][1])
        elif f == "key-id":
            credential.update(key_id=0)
        elif f == "credential-size":
            credential.update(declared=63)
        elif f == "credential-version":
            credential.update(version=1)
        elif f == "credential-missing":
            credential = None
        elif f == "credential-unexpected":
            credential = cred()
        elif f == "size-admission":
            s4 = 1064
        elif f == "config-tail":
            tail = 8
        elif f == "overlap":
            tail = 0 if inst["subcase"] != "S3.overlap.tail" else 8
    cfg = bytearray(config(code, **values["config"]) + bytes(tail))
    if tail:
        cfg[:4] = struct.pack("<I", 120 + tail)
    if "config-tail" in faults:
        cfg[-1 if "overlap" in faults else 120] = 1
    cfg = rec("config", bytes(cfg))
    pth = rec("path", path(**values["path"]))
    if "path-null" in faults:
        pth = {"name": "path", "view": "absent"}
    if "path-misaligned" in faults:
        pth = rec("path", path(), align=1, view="backing")
    if e["view"] == "absent":
        out = {"view": "absent"}
    elif "out-misaligned" in faults:
        out = {"view": "backing", "of": "slot", "align": 1, "offset": 1, "width": 8,
               "before": "cc" * 24, "after": "cc" * 24}
    elif e["view"] == "backing":
        out = {"view": "backing", "of": "config", "align": 0, "width": 8,
               "offset": 120 if tail else 104, "before": cfg["before"], "after": cfg["after"]}
    elif e["after"] == "sentinel":
        out = slot(SENTINEL, SENTINEL)
    quiet = inst["subcase"] == "S1" and inst["case"] == "V2-04"
    if quiet:
        marker(h, "begin")
    h.create(cfg, pth, credential, e["return"], out, s4=s4)
    if quiet:
        h.wait(300)
        marker(h, "end")
    if e["return"] == 0:
        h.call("destroy", 1, None)


def marker(h, edge):
    text = "BTV2MARK %s %s" % (h.attempt, edge)
    h.emit("mark", edge=edge, text=text)
    h.wire["ra"].append((h.t, codec.udp_packet(ip4(OUTER_A[0]), ip4(OUTER_B[0]), 40000, 9,
                                               text.encode())))


def region_fixture(h, inst):
    """One V2-01.S4 control on the idle subject."""
    e, f = inst["expect"], inst["fixture"]
    name = conf.OUT_RECORD[e["api"]]
    size, declared = conf.RECORDS[name]["size"], e.get("declared")
    declared = declared or conf.RECORDS[name]["size"]
    op = e["api"].split("_")[2]
    before = bytearray(prefill(name, declared))
    if "overlap" in f:
        before = bytearray(prefill(name, 116) + b"\xcc" * 60)
    fault = e.get("fault")
    if fault:
        width = 4 if "word" in fault else 1
        before[fault["offset"]:fault["offset"] + width] = fault.get(
            "word", fault.get("byte")).to_bytes(width, "little")
    before, out = bytes(before), None
    dst = {"len": 64, "before": "cc" * 64, "after": "cc" * 64}
    body = None
    if e["return"] >= 0:
        body = self_body(h, name)
    if f == "semantic-write":
        body = conf.pack(name, code=3)
    after = publish(before, name, body) if body else before
    if e.get("view") == "absent":
        out = {"name": name, "view": "absent"}
    else:
        out = h.out(name, before, after, e.get("view", "slot"))
        if f.endswith("misaligned"):
            pad = b"\xcc"
            out.update(align=1, offset=1, before=(pad + before + pad).hex(),
                       after=(pad + after + pad).hex())
        if "overlap" in f:
            out.update(offset=0)
            dst = {"len": 64, "of": name, "offset": 112}
    h.status()
    inputs = {"status": [], "write": [inner(0), LIMITS], "read": [rec("rx", rx(84)), LIMITS],
              "poll": [LIMITS]}[op]
    r = h.call(op, 2, e["return"], inputs, out)
    if op != "status":
        r["dst"] = dst
    if op in ("write", "read"):
        r["src"] = dict(PACKET)
    h.status()


def self_body(h, name):
    if name == "status2":
        return h.status_body()
    return conf.pack(name, path=1, session=1, profile=1, evidence=1, deadline=h.t + 16000)


def update_fixture(h, inst):
    """One refused `secondary_v2`, between two equal status snapshots."""
    e, tier, sub = inst["expect"], inst["tier"], inst["subcase"]
    code, mask = conf.TIER_CODE[tier], e["mask"]
    faults = {e["fault"], e.get("also")} - {None}
    by = {"kind": 1}.get(e["fault"], 2)
    s4 = 500 if "size-admission" in faults else 0
    if by == 1:
        h.create(config1(), version=1)
    elif "required" in faults or "feature" in faults or s4:
        h.create(config(0, 2 if "required" in faults else 1,
                        host_features=7 if "feature" in faults else 15), s4=s4)
    else:
        h.create(config(code), credential=cred() if tier == "R" else None)
    m = 1 if tier == "I" else 3
    m = mask if mask is not None else m
    raw = secondary(m, code, "239.1.2.3" if "target" in faults else NEW_TARGET,
                    **({"abi_version": 1} if "update-version" in faults else {}))
    if m & 4 and tier == "R":
        raw = secondary(m)
    credential = cred(NEW_KEY) if tier == "R" and m & 2 else None
    if "credential-missing" in faults:
        credential = None
    if "credential-unexpected" in faults:
        credential = cred()
    if "credential-size" in faults:
        credential.update(declared=63)
    if "credential-version" in faults:
        credential.update(version=1)
    up = rec("update", raw)
    if e["fault"] == "update-null":
        up = {"name": "update", "view": "absent"}
    if e["fault"] == "update-misaligned":
        up.update(align=1, view="backing")
    if e["fault"] == "overlap":
        # The credential's own record follows; the driver withholds its secret.
        b = (struct.pack("<I", 144) + raw[4:] + struct.pack("<IIQQ", 64, 2, 0, KEY)).hex() \
            + "xx" * 32 + "00" * 8
        up = {"name": "update", "view": "backing", "align": 0, "declared": 144,
              "before": b, "after": b, "unchanged": True}
        credential = cred(of="update", offset=80)
    h.wait(10)
    h.status(by)
    now = h.t - 1 if "clock" in faults else h.t + 1
    r = h.call("secondary", 2, e["return"], [up], credential=credential)
    r["now"] = now
    h.status(by)
    h.call("destroy", 1, None)


def fixtures():
    h = Host("fixtures")
    rows = [i for i in MANIFEST["instances"] if i["program"] == "fixtures"]
    for i in rows:
        if i["case"] == "V2-04" or (i["case"], i["subcase"]) == ("V2-05", "S1"):
            with h.clause(*conf.key_of(i)):
                h.wait(5)
                create_fixture(h, i)
    h.create(config())
    for i in rows:
        if (i["case"], i["subcase"]) == ("V2-01", "S4"):
            with h.clause(*conf.key_of(i)):
                region_fixture(h, i)
    for i in rows:
        if i["case"] == "V2-02":
            with h.clause(*conf.key_of(i)):
                old_calls(h, i)
    h.call("destroy", 1, None)
    for i in rows:
        if i["case"] == "V2-11" or (i["case"], i["subcase"]) == ("V2-05", "S2"):
            with h.clause(*conf.key_of(i)):
                h.state = {}
                update_fixture(h, i)
    h.state = {}
    for i in rows:
        if i["case"] == "V2-10":
            with h.clause(*conf.key_of(i)):
                hint_fixture(h, i)
    return h.end()


def old_calls(h, i):
    f = i["fixture"]
    h.status()
    if i["subcase"] == "S1":
        h.result(f, -2, 1, declared=100 if f == "write" else None, untouched=True,
                 dst={"len": 64, "before": "cc" * 64, "after": "cc" * 64})
    elif i["subcase"] == "S2":
        h.status(1, 200, -2)
    elif f == "path":
        h.call("path", 1, 0, [rec("path", path(5))])
        h.state.update(path=5, evidence=2)
    elif f == "update":
        h.call("update", 1, 0, [rec("update", conf.pack("update1", mask=1, padding_mtu=1400,
                                                       new_profile=9))])
        h.state.update(profile=9)
    else:
        o = h.output(148, 128)
        h.state.update(outstanding=1)
        h.status()
        h.send(o)
        h.state.update(outstanding=0)
    h.status()


def hint_fixture(h, i):
    f = i["expect"]["fault"]
    if f == "kind":
        h.create(config1(), version=1)
    else:
        h.create(config(hint_features=0 if f == "hints-off" else 1))
    v = 1 if f == "kind" else 2
    n = 1281 if f == "quote-length" else 64
    raw = conf.pack("hint2", origin=2, icmp_type=3, icmp_code=4, kind=1, mtu=1400, path=1,
                    received_at=h.t + (1 if f == "future-time" else 0), dst_family=4,
                    dst_port=OUTER_B[1], dst_address=addr16(OUTER_B[0]), quote_flags=1)
    h.status(v)
    h.call("hint", 2, i["expect"]["return"], [rec("hint", raw)],
           quote={"len": n, "bytes": "04" * n})
    h.status(v)
    h.call("destroy", 1, None)


def build():
    out = [fixtures(), lifecycle(), cross(), recredential(), rotate(),
           positive("echo-tunnel_host", "I", 4), positive("echo-beyond_peer", "I", 5, 2, BEYOND),
           positive("responder-tunnel_host", "R", 2),
           positive("responder-beyond_peer", "R", 3, 2, BEYOND),
           retarget("retarget-I", "I"), retarget("retarget-R", "R"),
           hint_program("hint-report", True), hint_program("hint-control", False)]
    for t in "IR":
        out += [held_trace("expiry-" + t, t, "S4"), held_trace("regress-" + t, t, "S5.clock")]
    return {h.name: h for h in out}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def source(name):
    with open(os.path.join(HERE, "pmtu", name), "rb") as f:
        return digest(f.read())


def processes(name):
    """What the lab saw each process of a program run."""
    out = {"driver": {"pid": 1, "exe": digest(HOST_ELF), "library": digest(LIBRARY_ELF)}}
    peer, keys, _ = conf.PROGRAMS[name]
    if peer == "v1":
        out["peer"] = {"pid": 2, "exe": digest(PEER_ELF), "library": digest(LIBRARY_ELF)}
    elif peer == "awg":
        out["peer"] = {"pid": 2, "exe": AWG_GO_SHA256}
    if keys:
        out["service"] = {"pid": 3, "script": source("task7_responder.py")}
    if name == "retarget-R":
        out["service-new"] = {"pid": 5, "script": source("task7_responder.py")}
    if name.startswith("hint-"):
        out["branch"] = {"pid": 4, "script": source("task7_ffi_v2_conformance.py")}
    return out


def run_record():
    """What a run records about itself besides its candidate."""
    ident = {"tests/pmtu/" + n: source(n) for n in ("task7_responder.py",
                                                    "task7_ffi_v2_conformance.py")}
    host = digest(HOST_ELF)
    return {
        "run_id": "model", "identity": ident,
        "programs": {n: {"driver_exit": 0} for n in conf.PROGRAMS},
        "awg_go_version": "amneziawg-go: go1.27.1\n\tbuild\tvcs.revision=%s\n"
                          "\tbuild\tvcs.modified=false\n" % AWG_GO_REVISION,
        "binaries": {
            "awg_go": {"path": "/lab/amneziawg-go", "sha256": AWG_GO_SHA256},
            "host": {"path": "/lab/host", "sha256": host, "reproduced_sha256": host},
            "library": {"path": LIBRARY, "sha256": digest(LIBRARY_ELF)},
            "responder": {"path": "/lab/task7_responder.py",
                          "sha256": ident["tests/pmtu/task7_responder.py"]},
            "v1_host": {"path": "/lab/v1-host", "sha256": digest(PEER_ELF)}}}


def write_program(root, h):
    d = os.path.join(root, "programs", h.name)
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d)
    with open(os.path.join(d, "host.jsonl"), "w", newline="\n") as f:
        f.writelines(json.dumps(r) + "\n" for r in h.records)
    with open(os.path.join(d, "cell.json"), "w") as f:
        json.dump(h.cell, f)
    for side in ("ra", "rb", "alt"):
        if side in h.wire:
            pcap(os.path.join(d, side + ".pcap"), sorted(h.wire[side], key=lambda x: x[0]))
    pcap(os.path.join(d, "tun-a.pcap"), h.tun_a)
    pcap(os.path.join(d, "tun-b.pcap"), h.tun_b)
    with open(os.path.join(d, "processes.json"), "w") as f:
        json.dump(processes(h.name), f)
    files = dict({x: [] for x in processes(h.name) if x.startswith("service")}, **h.files)
    for name, rows in files.items():
        rows = list(rows)
        if name.startswith("service"):
            keys = [NEW_KEY] if name == "service-new" else [KEY, NEW_KEY]
            t0 = rows[0]["t_in"] - 1 if rows else 1.0
            rows = [{"event": "start", "t": t0, "keys": keys,
                     "pid": processes(h.name)[name]["pid"]}] + rows + [
                {"event": "stop", "t": (rows[-1]["t"] if rows else t0) + 1,
                 "counts": {"accepted": len(rows)}}]
        with open(os.path.join(d, name + ".jsonl"), "w", newline="\n") as f:
            f.writelines(json.dumps(r) + "\n" for r in rows)


MODEL = None


def model():
    """The conforming evidence, built once: {program: Host}."""
    global MODEL
    if MODEL is None:
        MODEL = build()
    return MODEL


class Evidence:
    """A copy of the model's evidence directory that tests may break."""

    def __init__(self, root):
        self.root, self.hosts = root, dict(model())
        with open(os.path.join(root, "run.json"), "w") as f:
            json.dump(run_record(), f)
        os.makedirs(os.path.join(root, "binaries"), exist_ok=True)
        for name, data in (("host", HOST_ELF), ("library", LIBRARY_ELF), ("v1_host", PEER_ELF)):
            with open(os.path.join(root, "binaries", name), "wb") as f:
                f.write(data)
        for h in self.hosts.values():
            write_program(root, h)

    def broken(self, name, edit):
        h = copy.deepcopy(self.hosts[name])
        edit(h)
        for n, r in enumerate(h.records):
            r["seq"] = n
        write_program(self.root, h)

    def restore(self, name):
        write_program(self.root, self.hosts[name])


def instance(case, sub, tier="none", fixture="default"):
    return next(i for i in MANIFEST["instances"] if conf.key_of(i) == (case, sub, tier, fixture))


def of(h, case, sub, tier="none", fixture="default", record=None, api=None):
    """The records of one clause, optionally of one kind."""
    return [r for r in h.records
            if (r["case"], r["subcase"], r["tier"], r["fixture"]) == (case, sub, tier, fixture)
            and (record is None or r["record"] == record)
            and (api is None or r.get("api", "").split("_")[2:3] == [api])]


def drop(h, rows):
    ids = {id(r) for r in rows}
    h.records = [r for r in h.records if id(r) not in ids]


def poke(out, record, **values):
    """Overwrite fields of a logged record after the call."""
    raw = bytearray.fromhex(out["after"])
    for name, v in values.items():
        at, width = conf.RECORDS[record]["fields"][name]
        raw[at:at + width] = v if isinstance(v, bytes) else v.to_bytes(width, "little")
    out["after"] = bytes(raw).hex()


def calls(h, api, **fields):
    """The calls of `api` whose published record holds `fields`."""
    out = []
    for r in h.records:
        if r["record"] != "call" or r["api"] != api:
            continue
        name = conf.OUT_RECORD.get(api)
        v = conf.unpack(name, conf.unhex(r["out"]["after"])) if name else {}
        if all(v.get(k) == x for k, x in fields.items()):
            out.append(r)
    return out


POLL, READ, WRITE, STATUS = (conf.API % (n, 2) for n in ("poll", "read", "write", "status"))
UPDATE, HINT, EVENT = conf.API % ("secondary", 2), conf.API % ("hint", 2), conf.API % ("event", 1)


# Fields that say nothing the evaluator relies on.
UNGRADED = {"suite", "note"}
READY_U = {"I": 96, "R": 208}
POSITIVES = [("V2-06", "I", f) for f in ("tunnel_host", "beyond_peer")] + [
    ("V2-07", "R", f) for f in ("tunnel_host", "beyond_peer")]


def after(h, r, record=None, api=None):
    """The first record behind `r`, optionally of one kind."""
    return next(x for x in h.records[h.records.index(r) + 1:]
                if (record is None or x["record"] == record) and (api is None or
                                                                  x.get("api") == api))


def received(h, r):
    """The socket record a read took its datagram from."""
    return h.records[h.records.index(r) - 1]


def held_answer(h):
    """The size-report attempt's read of the peer's held acknowledgement: the
    one read, and the one reception, of the datagram the branch let go."""
    key = "report" if h.name == "hint-report" else "no-hint-control"
    note, = [b for b in h.files["branch"] if b["event"] == "released"]

    def same(x):
        raw = bytes.fromhex((x.get("src") or x).get("bytes", ""))
        return (hashlib.sha256(raw).hexdigest(), len(raw)) == (note["sha256"], note["len"])
    rows = of(h, "V2-09", "S1", "none", key)
    got, = [x for x in rows if x["record"] == "recv" and same(x)]
    read, = [x for x in rows if x.get("api") == READ and same(x)]
    assert h.records.index(got) + 1 == h.records.index(read)
    return read


def peer_request(h):
    """The peer's own request read inside the attempt: no part of the proof."""
    key = "report" if h.name == "hint-report" else "no-hint-control"
    read, = [r for r in of(h, "V2-09", "S1", "none", key, api="read") if r is not held_answer(h)]
    return read


def carrier(h, r, raw):
    """Let the socket and the read `r` show the datagram `raw`."""
    received(h, r).update(bytes=raw, len=len(raw) // 2)
    r["src"] = {"len": len(raw) // 2, "bytes": raw}


def given(r, n, record, **values):
    """Overwrite fields of the call's input `n`."""
    x = r["inputs"][n]
    out = {"after": x["before"]}
    poke(out, record, **values)
    x["before"] = x["after"] = out["after"]


def event_word(r, **values):
    """Overwrite fields of a report's own input."""
    given(r, 0, "event1", **values)


# Where the C records keep their fields (wireguard_ffi.h), written out here:
# no test of an input asks the evaluator where a field is.
RX = dict(path_size=16, path_abi=20, path_flags=24, path_header=28, path=32, profile=40,
          hard_u=48, ip_header=52, qualification=56, family=60, path_reserved=64,
          source_family=72, source_port=76, source=80, source_tail=84, original_u=96,
          receive_flags=100)
TRANSPORT, CONTROL, CANDIDATE = 16, 20, 24


def input_at(r, name):
    return next(i for i in r["inputs"] if i["name"] == name)


def word(r, name, at, value):
    """Four bytes of the call's input `name`, the same before and after."""
    x = input_at(r, name)
    raw = bytearray.fromhex(x["before"])
    old = struct.unpack_from("<I", raw, at)[0]
    assert old != value, (name, at, value)
    struct.pack_into("<I", raw, at, value)
    x["before"] = x["after"] = raw.hex()


def short(r, name, n):
    """Only the first `n` bytes of the call's input `name` are shown."""
    x = input_at(r, name)
    assert n < len(x["before"]) // 2
    x["before"] = x["after"] = x["before"][:2 * n]


def cut_in_word(r, name, at, shown, wrong=None):
    """The call's input `name` ends `shown` bytes into the word at `at`, the
    byte `wrong` of that word another one than it was."""
    x = input_at(r, name)
    raw = bytearray.fromhex(x["before"])[:at + shown]
    if wrong is not None:
        raw[at + wrong] ^= 2
    x["before"] = x["after"] = raw.hex()


def extended(r, name, tail):
    """The call's input `name` declares and shows an extension."""
    x = input_at(r, name)
    size = x["declared"] + len(tail)
    raw = struct.pack("<I", size).hex() + x["before"][8:] + tail.hex()
    x.update(declared=size, before=raw, after=raw)


def behind(h, r, *rows):
    """Put `rows`, new or already there, right behind `r`."""
    drop(h, rows)
    at = h.records.index(r) + 1
    h.records[at:at] = rows


def moved(h, side, raw, ms):
    """The datagram `raw` seen `ms` later on one link."""
    h.wire[side] = [(t + ms if x[28:] == raw else t, x) for t, x in h.wire[side]]


class EvaluatorTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="t7f-model-")
        cls.ev = Evidence(cls.tmp)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp)

    def verdict(self, inst):
        j = conf.Judge()
        conf.judge_instance(j, inst, conf.Run(self.tmp, MANIFEST))
        return j.status(), j.fails + j.missing

    def expect(self, want, inst, edit, program=None, text="", unsaid=None):
        """`edit` one program's evidence; the instance's verdict is `want`,
        for a reason that says `text` and none that says `unsaid`, and PASS
        again once the evidence is restored."""
        program = program or inst["program"]
        try:
            self.ev.broken(program, edit)
            got_, why = self.verdict(inst)
        finally:
            self.ev.restore(program)
        self.assertEqual(got_, want, (conf.name_of(conf.key_of(inst)), why))
        self.assertTrue(not text or any(text in w for w in why), (text, why))
        self.assertFalse(unsaid and any(unsaid in w for w in why), (unsaid, why))

    # ---------------------------------------------------- the whole model

    def test_the_conforming_model_passes_whole(self):
        run = conf.Run(self.tmp, MANIFEST)
        res = conf.evaluate(MANIFEST, run, conf.FEATURES)
        bad = {k: v for k, v in res["instances"].items() if v["status"] != conf.PASS}
        self.assertEqual(bad, {})
        self.assertEqual(res["exit"], 0)
        self.assertEqual(len(res["instances"]), 133)

    def test_controls_are_never_counted_as_coverage(self):
        run = conf.Run(self.tmp, MANIFEST)
        res = conf.evaluate(MANIFEST, run, conf.FEATURES)
        for i in MANIFEST["instances"]:
            self.assertEqual(conf.name_of(conf.key_of(i)) in res["coverage"],
                             not i.get("control"))

    def test_features_select_the_instances(self):
        run = conf.Run(self.tmp, MANIFEST)
        only_i = conf.evaluate(MANIFEST, run, ("hints", "echo"))["instances"]
        self.assertIn("V2-11.S4/I/default", only_i)
        self.assertNotIn("V2-11.S4/R/default", only_i)
        self.assertEqual({conf.name_of(k) for k in conf.mandatory(("hints", "echo"))},
                         set(only_i))

    # ---------------------------------------------------- E-1, E-8, E-9

    def test_another_suite_refuses_the_run(self):
        def edit(h):
            h.records[5]["suite"] = "v1"
        with self.assertRaises(conf.Refused):
            try:
                self.ev.broken("cross", edit)
                conf.Run(self.tmp, MANIFEST)
            finally:
                self.ev.restore("cross")

    def test_every_missing_instance_is_incomplete(self):
        by = {}
        for i in MANIFEST["instances"]:
            by.setdefault(i["program"], []).append(i)
        for program, rows in sorted(by.items()):
            for i in rows:
                if i["span"] != "attempt":
                    continue

                def edit(h, key=conf.key_of(i)):
                    drop(h, of(h, *key))
                with self.subTest(conf.name_of(conf.key_of(i))):
                    self.expect(conf.INCOMPLETE, i, edit)

    def test_a_missing_program_is_incomplete(self):
        for name in sorted(self.ev.hosts):
            d = os.path.join(self.tmp, "programs", name)
            os.rename(d, d + ".away")
            try:
                for i in MANIFEST["instances"]:
                    if i["program"] == name:
                        self.assertEqual(self.verdict(i)[0], conf.INCOMPLETE, name)
            finally:
                os.rename(d + ".away", d)

    def test_a_log_that_did_not_end_is_incomplete(self):
        def edit(h):
            h.records.pop()
        self.expect(conf.INCOMPLETE, instance("V2-06", "S1", "I", "tunnel_host"), edit)

    def test_a_failure_wins_over_a_missing_observation(self):
        def edit(h):
            drop(h, of(h, "V2-04", "S4.tail"))
            of(h, "V2-04", "S4.flags")[0]["return"] = -3
        try:
            self.ev.broken("fixtures", edit)
            res = conf.evaluate(MANIFEST, conf.Run(self.tmp, MANIFEST), conf.FEATURES)
        finally:
            self.ev.restore("fixtures")
        self.assertEqual(res["exit"], 1)
        self.assertEqual(res["instances"]["V2-04.S4.tail/none/default"]["status"], conf.INCOMPLETE)
        self.assertEqual(res["instances"]["V2-04.S4.flags/none/default"]["status"], conf.FAIL)

    def test_missing_alone_exits_three(self):
        try:
            self.ev.broken("fixtures", lambda h: drop(h, of(h, "V2-04", "S4.tail")))
            res = conf.evaluate(MANIFEST, conf.Run(self.tmp, MANIFEST), conf.FEATURES)
        finally:
            self.ev.restore("fixtures")
        self.assertEqual(res["exit"], 3)

    # ---------------------------------------------------- E-2, E-3, E-4, E-7

    def test_an_action_without_a_creation_is_incomplete(self):
        def edit(h):
            drop(h, [r for r in h.records if r["record"] == "create"])
        self.expect(conf.INCOMPLETE, instance("V2-06", "S1", "I", "tunnel_host"), edit)

    def test_two_creations_of_one_token_fail(self):
        def edit(h):
            c = next(r for r in h.records if r["record"] == "create")
            h.records.insert(h.records.index(c) + 1, copy.deepcopy(c))
        self.expect(conf.FAIL, instance("V2-06", "S1", "I", "tunnel_host"), edit)

    def test_a_relabelled_constructor_fails(self):
        def edit(h):
            for r in h.records:
                if r["record"] == "call":
                    r["subject_created_by"] = "create_v2"
        self.expect(conf.FAIL, instance("V2-03", "S1"), edit)

    def test_a_version_1_subject_never_covers_a_version_2_clause(self):
        def edit(h):
            for r in h.records:
                if r.get("subject_created_by") == "create_v2":
                    r["subject_created_by"] = "create_v1"
                if r["record"] == "create":
                    r["api"], r["api_version"] = conf.API % ("create", 1), 1
        self.expect(conf.FAIL, instance("V2-06", "S1", "I", "tunnel_host"), edit)

    def test_a_control_not_marked_as_one_fails(self):
        for key in (("V2-03", "S1", "none"), ("V2-10", "S5", "none"), ("V2-11", "S5.kind", "I")):
            def edit(h, key=key):
                for r in of(h, *key):
                    r["control"] = False
            self.expect(conf.FAIL, instance(*key), edit)

    # ---------------------------------------------------- E-5: creation

    def create_edit(self, key, change):
        def edit(h):
            change(of(h, *key, record="create")[0], h)
        return edit

    def test_creation_storage(self):
        size = ("V2-04", "S3.size", "R")
        tail = ("V2-04", "S3.overlap.tail")
        kid = ("V2-04", "S2.key-id", "R")
        att = ("V2-04", "S4.attach")
        zero = "00"
        cases = [
            (conf.FAIL, size, lambda r, h: r["out"].update(after=NULL)),
            (conf.INCOMPLETE, size, lambda r, h: r["out"].pop("after")),
            (conf.FAIL, kid, lambda r, h: r["out"].update(after=SENTINEL)),
            (conf.FAIL, kid, lambda r, h: r.update(subject="ctx-99",
                                                   subject_created_by="create_v2")),
            (conf.FAIL, tail, lambda r, h: r["out"].update(
                after=r["out"]["after"][:-2] + "01")),
            (conf.INCOMPLETE, tail, lambda r, h: r["out"].pop("before")),
            (conf.FAIL, tail, lambda r, h: r.update(out=slot(SENTINEL, SENTINEL))),
            (conf.FAIL, ("V2-04", "S3.pointer.out-null"),
             lambda r, h: r.update(out=slot(NULL, NULL))),
            (conf.FAIL, ("V2-04", "S3.pointer.out-misaligned"),
             lambda r, h: r["out"].update(after=zero * 24)),
            (conf.FAIL, att, lambda r, h: r["out"].update(after=SENTINEL)),
            (conf.INCOMPLETE, att, lambda r, h: r.update(probe=None)),
            (conf.FAIL, att, lambda r, h: r["probe"].update({"return": -1})),
            (conf.FAIL, att, lambda r, h: r["probe"].update(pointer="0x0000000000000008")),
            (conf.FAIL, ("V2-04", "S4.flags"),
             lambda r, h: r["inputs"][0].update(after=zero + r["inputs"][0]["after"][2:])),
            (conf.INCOMPLETE, ("V2-04", "S4.flags"), lambda r, h: r["inputs"][0].pop("after")),
            (conf.FAIL, kid, lambda r, h: r["credential"].update(unchanged=False)),
        ]
        for n, (want, key, change) in enumerate(cases):
            with self.subTest(n):
                self.expect(want, instance(*key), self.create_edit(key, change))

    def test_a_fixture_must_carry_its_own_fault_and_no_other(self):
        """The trigger is read from the input bytes: a valid record under a
        fault's name, a second fault, or another fixture's are all wrong."""
        def valid(r, h):
            r["inputs"][0] = rec("config", config(2 if r["tier"] == "R" else 0, 0))

        def second(r, h):
            r["inputs"][0] = rec("config", config(2, 0, host_features=7))
        for key, change in ((("V2-04", "S4.flags"), valid), (("V2-04", "S4.reserved"), valid),
                            (("V2-04", "S2.key-id", "R"), second),
                            (("V2-04", "S2.target", "R"), valid)):
            with self.subTest(key):
                self.expect(conf.FAIL, instance(*key), self.create_edit(key, change))

    def test_wrong_return_codes_fail(self):
        for i in MANIFEST["instances"]:
            if i["program"] != "fixtures" or i["fixture"] != "default" or i["case"] == "V2-02":
                continue

            def edit(h, i=i):
                want = i["expect"]["return"]
                for r in of(h, *conf.key_of(i)):
                    if r["record"] == "create" and r["return"] == want != 0:
                        r["return"] = -6
                    if r["record"] == "call" and r["api"] in (UPDATE, HINT):
                        r["return"] = -6
            if i["expect"]["return"] == 0:
                continue
            with self.subTest(conf.name_of(conf.key_of(i))):
                self.expect(conf.FAIL, i, edit)

    def test_disabled_creation_is_silent(self):
        i = instance("V2-04", "S1", "I")

        def traffic(h):
            at = of(h, "V2-04", "S1", "I", record="create")[0]["t"]
            h.wire["ra"].append((at + 100, codec.udp_packet(
                ip4(OUTER_A[0]), ip4(OUTER_B[0]), OUTER_A[1], OUTER_B[1], b"\1" * 148)))

        def no_marker(h):
            a = of(h, "V2-04", "S1", "I")[0]["attempt_id"]
            h.wire["ra"] = [p for p in h.wire["ra"] if ("%s end" % a).encode() not in p[1]]
        self.expect(conf.FAIL, i, traffic)
        self.expect(conf.INCOMPLETE, i, no_marker)
        try:
            os.unlink(os.path.join(self.tmp, "programs", "fixtures", "ra.pcap"))
            self.assertEqual(self.verdict(i)[0], conf.INCOMPLETE)
        finally:
            self.ev.restore("fixtures")

    # ---------------------------------------------------- E-6: output bytes

    def region(self, fixture, change):
        key = ("V2-01", "S4", "none", fixture)
        api = {"r": "poll", "s": "status"}[fixture[0]] if fixture != "semantic-write" else "write"

        def edit(h):
            rows = of(h, *key, record="call", api=api)
            change(rows[0] if api != "status" else rows[1])
        return instance(*key), edit

    def test_output_regions(self):
        def cut(r):
            r["out"].update(before=r["out"]["before"][:224], after=r["out"]["after"][:224])

        def kept(field):
            return lambda r: poke(r["out"], conf.OUT_RECORD[r["api"]], **{field: b"\xa5" * 12})

        def byte(at, value):
            def change(r):
                a = r["out"]["after"]
                r["out"]["after"] = a[:at * 2] + value + a[at * 2 + 2:]
            return change

        def zeroed(r):
            b = r["out"]["before"]
            r["out"]["before"] = b[:32] + "00" * (len(b) // 2 - 16)
        cases = [
            (conf.FAIL, "result-exact", kept("reserved")),
            (conf.FAIL, "status-extended", kept("reserved")),
            (conf.FAIL, "status-extended", byte(180, "a5")),
            (conf.FAIL, "status-extended", byte(275, "01")),
            (conf.FAIL, "status-extended", byte(64, "ff")),
            (conf.FAIL, "result-extended", byte(114, "01")),
            (conf.FAIL, "result-extended", byte(8, "01")),
            (conf.INCOMPLETE, "result-extended", cut),
            (conf.INCOMPLETE, "result-exact", zeroed),
            (conf.FAIL, "result-tail", byte(114, "00")),
            (conf.FAIL, "status-tail", byte(275, "00")),
            (conf.FAIL, "result-version", byte(20, "02")),
            (conf.FAIL, "result-short", byte(111, "00")),
            (conf.FAIL, "status-misaligned", byte(17, "00")),
            (conf.FAIL, "result-overlap", byte(114, "cc")),
            (conf.FAIL, "semantic-write", byte(20, "00")),
            (conf.FAIL, "semantic-write", byte(40, "a5")),
            (conf.FAIL, "semantic-write", lambda r: r["dst"].update(after="cc" * 63 + "00")),
            (conf.INCOMPLETE, "semantic-write", lambda r: r["dst"].pop("after")),
            (conf.FAIL, "result-null", lambda r: r["dst"].update(after="cc" * 63 + "00")),
        ]
        for n, (want, fixture, change) in enumerate(cases):
            with self.subTest((n, fixture)):
                self.expect(want, *self.region(fixture, change))

    def test_a_v1_call_on_a_v2_context_writes_nothing(self):
        for fixture in ("write", "read", "poll"):
            def edit(h, fixture=fixture):
                r = of(h, "V2-02", "S1", "none", fixture, "call", fixture)[0]
                r["out"]["after"] = r["out"]["after"][:40] + "00" + r["out"]["after"][42:]
            self.expect(conf.FAIL, instance("V2-02", "S1", "none", fixture), edit)

        def moved(h):
            poke(of(h, "V2-02", "S2", api="status")[-1]["out"], "status2", evidence=9)
        self.expect(conf.FAIL, instance("V2-02", "S2"), moved)

    def test_v1_non_result_calls_need_their_effect(self):
        for f, field in (("path", "path"), ("update", "profile"), ("event", "outstanding")):
            def edit(h, f=f, field=field):
                rows = of(h, "V2-02", "S3", "none", f, "call", "status")
                poke(rows[-1]["out"], "status2", **{field: conf.unpack(
                    "status2", conf.unhex(rows[-2 if f == "event" else 0]["out"]["after"]))[field]})
            self.expect(conf.FAIL, instance("V2-02", "S3", "none", f), edit)

    def test_cross_version_results_have_no_v2_values(self):
        i = instance("V2-03", "S1")
        for fields in (dict(reason=22), dict(event_flags=32 | 512), dict(disposition=1)):
            def edit(h, fields=fields):
                poke(of(h, "V2-03", "S1", api="read")[1]["out"], "result2", **fields)
            self.expect(conf.FAIL, i, edit)
        for fields in (dict(scope=2), dict(value_flags2=4), dict(secondary_generation=1)):
            def edit(h, fields=fields):
                poke(of(h, "V2-03", "S1", api="status")[1]["out"], "status2", **fields)
            self.expect(conf.FAIL, i, edit)

        def no_v1(h):
            drop(h, [r for r in of(h, "V2-03", "S1", api="read") if r["api"].endswith("v1")])
        self.expect(conf.INCOMPLETE, i, no_v1)

    # ---------------------------------------------------- V2-01, V2-13

    def test_lifecycle(self):
        i = instance("V2-01", "S1")

        def twice(h):
            e = next(r for r in h.records if r.get("api") == EVENT)
            h.records.insert(h.records.index(e) + 1, copy.deepcopy(e))

        def none(h):
            drop(h, [next(r for r in h.records if r.get("api") == EVENT)])

        def late(h):
            s = next(r for r in h.records if r["record"] == "send")
            s["accepted"] += 20000

        def unconfirmed(h):
            for r in calls(h, STATUS):
                poke(r["out"], "status2", confirmed_u=0, value_flags=161)

        def undelivered(h):
            h.tun_b = []

        def no_peer(h):
            h.files["peer"] = []
        self.expect(conf.FAIL, i, twice)
        self.expect(conf.FAIL, i, none)
        self.expect(conf.FAIL, i, late)
        self.expect(conf.INCOMPLETE, i, unconfirmed)
        self.expect(conf.INCOMPLETE, i, undelivered)
        self.expect(conf.INCOMPLETE, i, no_peer)

    def test_a_blocked_output_is_sent_unchanged(self):
        i = instance("V2-01", "S2")

        def other_bytes(h):
            s = of(h, "V2-01", "S2", record="send")[0]
            s["bytes"] = s["bytes"][:-2] + "00"

        def no_writable(h):
            drop(h, [of(h, "V2-01", "S2", api="event")[1]])

        def lost(h):
            poke(of(h, "V2-01", "S2", api="status")[2]["out"], "status2", outstanding=0)
        self.expect(conf.FAIL, i, other_bytes)
        self.expect(conf.INCOMPLETE, i, no_writable)
        self.expect(conf.FAIL, i, lost)

    def test_deadlines_are_the_only_timer(self):
        i = instance("V2-01", "S3")

        def late(h):
            w = next(r for r in h.records if r["record"] == "wake")
            w["at"] += 100

        def own_timer(h):
            w = next(r for r in h.records if r["record"] == "wake")
            w["until"] -= 5000
            w["at"] -= 5000

        def limited(h):
            w = next(r for r in h.records if r["record"] == "wake" and r["case"] == "setup")
            w["limit"] = w["until"]

        def none(h):
            drop(h, [r for r in h.records if r["record"] == "wake"])
        self.expect(conf.FAIL, i, late)
        self.expect(conf.FAIL, i, own_timer)
        self.expect(conf.FAIL, i, limited)
        self.expect(conf.INCOMPLETE, i, none)

    def test_what_a_call_may_leave_behind(self):
        i = instance("V2-01", "S1")

        def first(h, op):
            return next(r for r in h.records if r["record"] == "call" and r["return"] >= 0
                        and r["api"] == "wireguard_pmtu_%s_v2" % op and "output" in r["dst"])

        def terminal(code):
            def edit(h):
                r = copy.deepcopy(first(h, "write"))
                r.update({"return": code, "dst": {"len": 65536, "output": "", "clean": True}})
                body = {f: 0 for f in ("kind", "handle", "output_len", "event_flags")}
                poke(r["out"], "result2", code=-code, consumed=1, **body)
                h.records.insert(h.records.index(first(h, "write")), r)
            return edit

        def scratch(op):
            def edit(h):
                first(h, op)["dst"]["clean"] = False
            return edit
        for edit in (scratch("read"), terminal(-13), terminal(-12)):
            self.expect(conf.PASS, i, edit)
        for edit in (scratch("write"), scratch("poll"), terminal(-3)):
            self.expect(conf.FAIL, i, edit)

    def test_only_a_shrinking_timer_may_change_an_unchanged_status(self):
        """Two statuses at one admitted `now`, of one version and across
        versions: only a present WireGuard deadline may differ, downwards,
        within the real time between the calls and never below that `now`."""
        def pairs(h, key):
            rows = of(h, *key, api="status")
            return (rows[0], rows[-1]) if key[0] == "V2-01" else (
                next((a, b) for a in rows for b in rows if a["seq"] < b["seq"]
                     and a["now"] == b["now"] and a["api"] != b["api"]))

        def edit(key, first=None, second=None, wall=0, by=None):
            def change(h):
                a, b = pairs(h, key)
                for r, values in ((a, first or {}), (b, second or {})):
                    if by is not None and r is b:
                        values = {"deadline": conf.body_of(a)["deadline"] + by}
                    values = {k: v(r) if callable(v) else v for k, v in values.items()}
                    poke(r["out"], r["out"]["name"], **values)
                b["wall"] += wall
            return change

        def flags(r):
            return conf.body_of(r)["value_flags"] & ~128

        def now(less):
            return lambda r: r["now"] - less
        for key in (("V2-01", "S4", "none", "result-version"), ("V2-03", "S1")):
            i = instance(*key)
            for n, (want, change) in enumerate((
                    (conf.PASS, edit(key, by=0)), (conf.PASS, edit(key, by=-1)),
                    (conf.PASS, edit(key, by=-40, wall=40000)),
                    (conf.PASS, edit(key, {"deadline": now(0)}, {"deadline": now(0)})),
                    (conf.FAIL, edit(key, by=1)), (conf.FAIL, edit(key, by=-40)),
                    (conf.FAIL, edit(key, by=-1, wall=-1000)),
                    # Due at the admitted time, then before it.
                    (conf.FAIL, edit(key, {"deadline": now(0)}, {"deadline": now(1)})),
                    (conf.FAIL, edit(key, {"deadline": now(1)}, {"deadline": now(1)})),
                    # No deadline: zero and nothing else, in both calls.
                    (conf.PASS, edit(key, {"value_flags": flags, "deadline": 0},
                                     {"value_flags": flags, "deadline": 0})),
                    (conf.FAIL, edit(key, {"value_flags": flags}, {"value_flags": flags})),
                    (conf.FAIL, edit(key, {"value_flags": flags, "deadline": 1},
                                     {"value_flags": flags, "deadline": 0})),
                    (conf.FAIL, edit(key, {}, {"value_flags": flags, "deadline": 0})),
                    (conf.FAIL, edit(key, {}, {"evidence": 99})),
                    (conf.FAIL, edit(key, {}, {"outstanding": 9})))):
                with self.subTest(case=key[0], row=n, want=want):
                    self.expect(want, i, change)

    def test_buffers_and_ownership(self):
        def short_consumed(h):
            poke(of(h, "V2-13", "S1", api="write")[0]["out"], "result2", consumed=1)

        def short_wrote(h):
            of(h, "V2-13", "S1", api="write")[0]["dst"]["after"] = "00" + "cc" * 31

        def no_retry(h):
            drop(h, of(h, "V2-13", "S1", api="write")[1:])

        def resealed(h):
            s = of(h, "V2-13", "S2", record="send")[0]
            s["bytes"] = "00" + s["bytes"][2:]

        def terminal(h):
            of(h, "V2-13", "S3", api="event")[1]["return"] = 0

        def no_history(h):
            rows = of(h, "V2-13", "S4", record="call")
            at = next(n for n, r in enumerate(rows) if r["api"] == EVENT)
            drop(h, [r for r in rows[1:at]])

        def too_early(h):
            rows = of(h, "V2-13", "S4", record="call")
            for r in rows[1:]:
                r["now"] = max(r["now"] - 1000, rows[0]["now"])

        def ledger(h):
            poke(of(h, "V2-13", "S2", api="status")[0]["out"], "status2", outstanding=0)
        for want, sub, edit in ((conf.FAIL, "S1", short_consumed), (conf.FAIL, "S1", short_wrote),
                                (conf.INCOMPLETE, "S1", no_retry), (conf.FAIL, "S2", resealed),
                                (conf.FAIL, "S3", terminal), (conf.INCOMPLETE, "S4", no_history),
                                (conf.INCOMPLETE, "S4", too_early), (conf.FAIL, "S5", ledger)):
            with self.subTest((sub, edit.__name__)):
                self.expect(want, instance("V2-13", sub), edit)

    # ---------------------------------------------------- V2-06, V2-07

    def positive_edits(self):
        def tier(h):
            for r in calls(h, STATUS, confirmed_u=1200):
                poke(r["out"], "status2", tier=1)

        def scope(h):
            for r in calls(h, STATUS, confirmed_u=1200):
                poke(r["out"], "status2", scope=1)

        def observed(h):
            for r in calls(h, STATUS, confirmed_u=1200):
                poke(r["out"], "status2", observed_u=1200, value_flags=161 | 4 | 2048)

        def early(h):
            for r in calls(h, STATUS, outcome=2, confirmed_u=0):
                poke(r["out"], "status2", confirmed_u=1200, value_flags=161 | 4)

        def disposition(h):
            poke(calls(h, READ, disposition=1)[0]["out"], "result2", disposition=2)

        def no_ready_receipt(h):
            drop(h, calls(h, READ, disposition=2))

        def no_base_receipt(h):
            drop(h, calls(h, READ, disposition=1))

        def deadline(h):
            r = calls(h, READ, disposition=1)[0]
            at = h.records.index(r)
            r["now"] += 16000 - 45
            for x in h.records[at + 1:]:
                if "now" in x:
                    x["now"] += 16000

        def twice_sent(h):
            o = calls(h, POLL, kind=1, output_len=1200)[0]
            e = next(r for r in h.records[h.records.index(o):] if r.get("api") == EVENT)
            h.records.insert(h.records.index(e) + 1, copy.deepcopy(e))

        def wrong_length(h):
            h.tun_b = [(t, p) for t, p in h.tun_b if len(p) != 1168]

        def two_caps(h):
            o = next(r for r in calls(h, POLL, kind=1))
            at = h.records.index(o)
            drop(h, h.records[at:at + 3])

        def delivered(h):
            r = calls(h, READ, disposition=1)[0]
            h.records.insert(h.records.index(r) + 1, dict(r, record="tun", dir="write",
                                                          bytes=h.tun_b[-1][1].hex()))

        def off_wire(h):
            raw = bytes.fromhex(calls(h, POLL, output_len=1200)[0]["dst"]["output"])
            h.wire["rb"] = [p for p in h.wire["rb"] if raw not in p[1]]
        return [(conf.FAIL, tier), (conf.FAIL, scope), (conf.FAIL, observed), (conf.FAIL, early),
                (conf.FAIL, disposition), (conf.INCOMPLETE, no_ready_receipt),
                (conf.INCOMPLETE, no_base_receipt), (conf.FAIL, deadline),
                (conf.FAIL, twice_sent), (conf.INCOMPLETE, wrong_length),
                (conf.FAIL, two_caps), (conf.FAIL, delivered), (conf.INCOMPLETE, off_wire)]

    def test_secondary_positives(self):
        for case, tier in (("V2-06", "I"), ("V2-07", "R")):
            for fixture in ("tunnel_host", "beyond_peer"):
                for want, edit in self.positive_edits():
                    with self.subTest((case, fixture, edit.__name__)):
                        self.expect(want, instance(case, "S1", tier, fixture), edit)

    def test_responder_evidence_is_joined(self):
        i = instance("V2-07", "S1", "R", "tunnel_host")

        def tun(h, change):
            h.tun_b = [(t, change(p)) for t, p in h.tun_b]

        def forged(h):
            """An ACK of the right shape under another key."""
            last = codec.udp_parts(h.tun_b[-1][1])
            p = codec.r_ack(codec.udp_parts(h.tun_b[-2][1])["payload"], b"x" * 32)
            h.tun_b[-1] = (h.tun_b[-1][0], codec.udp_packet(last["src"], last["dst"], 4797,
                                                            50000, p))

        def crossed(h):
            """The Base request answered with the readiness ACK."""
            h.tun_b[-1] = (h.tun_b[-1][0], h.tun_b[1][1])

        def two_acks(h):
            h.tun_b.append((h.tun_b[-1][0] + 1, h.tun_b[-1][1]))

        def no_log(h):
            del h.files["service"]

        def refused(h):
            h.files["service"][1]["verdict"] = "replay"

        def bad_request(h):
            raw = bytearray(h.tun_b[2][1])
            raw[60] ^= 1
            h.tun_b[2] = (h.tun_b[2][0], bytes(raw))
        for want, edit in ((conf.FAIL, forged), (conf.FAIL, crossed), (conf.FAIL, two_acks),
                           (conf.INCOMPLETE, no_log), (conf.FAIL, refused),
                           (conf.FAIL, bad_request)):
            with self.subTest(edit.__name__):
                self.expect(want, i, edit)

    def join_edits(self, tier):
        """Edits after which one phase's receipt is no longer proven, each
        with the verdict it needs."""
        u = READY_U[tier]

        def ready_read(h):
            return calls(h, READ, disposition=2)[0]

        def base_read(h):
            return calls(h, READ, disposition=1)[0]

        def recredited(h):
            carrier(h, base_read(h), ready_read(h)["src"]["bytes"])

        def swapped(h):
            a, b = ready_read(h), base_read(h)
            one, two = a["src"]["bytes"], b["src"]["bytes"]
            carrier(h, a, two)
            carrier(h, b, one)

        def read_twice(h):
            r = base_read(h)
            h.records.insert(h.records.index(r) + 1, copy.deepcopy(r))

        def received_twice(h):
            x = received(h, base_read(h))
            h.records.insert(h.records.index(x), copy.deepcopy(x))

        def replayed_on_the_link(h):
            raw = bytes.fromhex(base_read(h)["src"]["bytes"])
            h.cross(raw, False, ("rb",))

        def before_its_request(h):
            for side in ("ra", "rb"):
                moved(h, side, bytes.fromhex(base_read(h)["src"]["bytes"]), -60)

        def after_its_receipt(h):
            moved(h, "ra", bytes.fromhex(base_read(h)["src"]["bytes"]), 20)

        def other_flow(h):
            raw = bytes.fromhex(base_read(h)["src"]["bytes"])
            pkt = codec.udp_packet(ip4(OUTER_B[0]), ip4(OUTER_A[0]), OUTER_B[1], 40000, raw)
            h.wire["ra"] = [(t, pkt if x[28:] == raw else x) for t, x in h.wire["ra"]]

        def other_sender(h):
            received(h, base_read(h))["from"] = "10.241.1.9:51821"

        def other_source_given(h):
            x = base_read(h)["inputs"][0]
            x["before"] = x["after"] = x["before"].replace(ip4(OUTER_B[0]).hex(), "0af10109")

        def cut_short(h):
            received(h, base_read(h))["truncated"] = True

        def late_request(h):
            at = max(i for i, (t, x) in enumerate(h.tun_b) if len(x) == 1168
                     and x[12:16] == ip4(SOURCE))
            h.tun_b[at] = (h.tun_b[at][0] + 7, h.tun_b[at][1])

        def output_bytes(h):
            poke(base_read(h)["out"], "result2", output_len=84)

        def not_consumed(h):
            poke(base_read(h)["out"], "result2", consumed=0)

        def other_flags(h):
            poke(base_read(h)["out"], "result2", event_flags=3 | conf.EV_CONSUMED | 32)

        def wrong_ready_tier(h):
            poke(after(h, ready_read(h), api=STATUS)["out"], "status2",
                 tier=5 - conf.TIER_CODE[tier])

        def ready_not_reported(h):
            poke(after(h, ready_read(h), api=STATUS)["out"], "status2", state=1)

        def ready_still_pending(h):
            poke(after(h, ready_read(h), api=STATUS)["out"], "status2", pending=1)

        def other_path(h):
            poke(after(h, base_read(h), api=STATUS)["out"], "status2", path=999)

        def other_session(h):
            poke(base_read(h)["out"], "result2", session=9)

        def other_generation(h):
            poke(after(h, ready_read(h), api=STATUS)["out"], "status2", secondary_generation=7)

        def no_status(h):
            drop(h, [after(h, base_read(h), api=STATUS)])

        def nothing_pending(h):
            r = [x for x in calls(h, STATUS, pending=1)][-1]
            poke(r["out"], "status2", pending=0)

        def no_send(h):
            o = calls(h, POLL, kind=1, output_len=1200)[0]
            drop(h, [after(h, o, "send")])

        def short_send(h):
            after(h, calls(h, POLL, kind=1, output_len=1200)[0], "send")["n"] = 1199

        def other_bytes_sent(h):
            r = after(h, calls(h, POLL, kind=1, output_len=u)[0], "send")
            r["bytes"] = "05" + r["bytes"][2:]

        def other_acceptance(h):
            event_word(after(h, calls(h, POLL, kind=1, output_len=1200)[0], api=EVENT),
                       accepted=h.t)

        def sent_for_another_path(h):
            event_word(after(h, calls(h, POLL, kind=1, output_len=1200)[0], api=EVENT), path=4)

        def another_reply_address(h):
            t, x = h.tun_b[-1]
            h.tun_b[-1] = (t, x[:12] + ip4("10.77.0.9") + x[16:])
        out = [(conf.FAIL, e) for e in (
            recredited, swapped, read_twice, received_twice, replayed_on_the_link,
            before_its_request, after_its_receipt, other_flow, other_sender, other_source_given,
            cut_short, late_request, output_bytes, not_consumed, other_flags, wrong_ready_tier,
            ready_not_reported, ready_still_pending, other_path, other_session,
            other_generation, short_send, other_bytes_sent, other_acceptance,
            sent_for_another_path, nothing_pending, another_reply_address)]
        return out + [(conf.INCOMPLETE, no_status), (conf.INCOMPLETE, no_send)]

    def test_each_receipt_is_joined_to_its_own_request(self):
        for case, tier, fixture in POSITIVES:
            for want, edit in self.join_edits(tier):
                with self.subTest((case, fixture, edit.__name__)):
                    self.expect(want, instance(case, "S1", tier, fixture), edit)

    def reasons(self, tier):
        """Edits one rule of the join must name, whatever else they break:
        [(verdict, what it says, edit)]."""
        u = READY_U[tier]

        def asked(h, n=1):
            return calls(h, POLL, kind=1, output_len=(u, 1200)[n])[0]

        def reply(h, n=1):
            return calls(h, READ, disposition=2 - n)[0]

        def sent_twice(h):
            x = after(h, asked(h), "send")
            behind(h, x, copy.deepcopy(x))

        def accepted_before_it_was_asked(h):
            o = asked(h)
            after(h, o, "send")["accepted"] = o["now"] - 1
            event_word(after(h, o, api=EVENT), accepted=o["now"] - 1)

        def read_twice(h):
            behind(h, reply(h), copy.deepcopy(reply(h)))

        def another_datagram_came_last(h):
            x = copy.deepcopy(received(h, reply(h)))
            x["bytes"] = "05" + x["bytes"][2:]
            behind(h, received(h, reply(h)), x)

        def read_in_the_future(h):
            late = reply(h)["t"] + 1
            after(h, reply(h), api=STATUS)["now"] = reply(h)["now"] = late

        def asked_too_soon(h):
            asked(h, 0)["now"] -= 1000

        def readiness_as_a_search(h):
            poke(asked(h, 0)["out"], "result2", event_flags=32 | conf.EV_SECONDARY | conf.EV_PROBE)

        def at(h, n):
            """Request (0) or reply (1) of the Base exchange at B's tunnel."""
            return [i for i, (_, x) in enumerate(h.tun_b) if len(x) >= 1168][-2 + n] \
                if tier == "I" else len(h.tun_b) - 2 + n

        def left_twice(h):
            h.tun_b.insert(at(h, 0), h.tun_b[at(h, 0)])

        def answered_twice(h):
            h.tun_b.append(h.tun_b[-1])

        def answered_to_another(h):
            t, x = h.tun_b[-1]
            d = codec.udp_parts(x) if tier == "R" else None
            h.tun_b[-1] = (t, codec.udp_packet(d["src"], ip4("10.77.0.9"), d["sport"], d["dport"],
                                               d["payload"])
                           if d else x[:16] + ip4("10.77.0.9") + x[20:])

        def longer_carrier(h):
            carrier(h, reply(h), reply(h)["src"]["bytes"] + "00" * 16)

        def never_seen_pending(h):
            o, r = h.records.index(asked(h)), h.records.index(reply(h))
            drop(h, [x for x in h.records[o:r] if x.get("api") == STATUS])

        def other_target(h):
            r = of(h, "setup", h.name, tier, record="create")[0]
            given(r, 0, "config2", target=addr16("10.77.0.77"))
        what, no = "the Base request", conf.INCOMPLETE
        return [(conf.FAIL, *x) for x in (
            ("the send of %s is not the one reported" % what, sent_twice),
            (what + " was accepted outside its time", accepted_before_it_was_asked),
            (what + ": one datagram was read more than once", read_twice),
            (what + " was answered 2 times", read_twice),
            (what + ": the read is not of one datagram just received", another_datagram_came_last),
            ("readiness came before the third request's timeout", asked_too_soon),
            ("the readiness request has flags", readiness_as_a_search),
            (what + " left B's tunnel 2 times", left_twice),
            (what + " has 2 authentic replies", answered_twice),
            ("the reply to %s is not between its own ends" % what, answered_to_another),
            ("the reply to %s was carried in U" % what, longer_carrier),
            ("the subject is not configured for this fixture", other_target))] + [
            (no, what + ": the read's time is not the driver's", read_in_the_future),
            (no, "no status while %s was pending" % what, never_seen_pending)]

    def test_each_rule_of_the_join_names_what_it_found(self):
        for case, tier, fixture in POSITIVES:
            for want, text, edit in self.reasons(tier):
                with self.subTest((case, fixture, edit.__name__)):
                    self.expect(want, instance(case, "S1", tier, fixture), edit, text=text)

    def test_every_reply_at_the_target_answers_a_request(self):
        def another(h):
            t, x = h.tun_b[-1]
            d = codec.udp_parts(x)
            p = d["payload"][:-1] + bytes([d["payload"][-1] ^ 1])
            h.tun_b.append((t + 1, codec.udp_packet(d["src"], d["dst"], d["sport"], d["dport"], p)))
        for fixture in ("tunnel_host", "beyond_peer"):
            self.expect(conf.FAIL, instance("V2-07", "S1", "R", fixture), another,
                        text="a reply that answers no request of this run")

    def test_the_service_answered_between_request_and_reply(self):
        def later(h):
            r = h.files["service"][-1]
            r["t"] += 0.02
            r["t_in"] += 0.02

        def other_port(h):
            h.files["service"][-1]["sport"] = 50001
        for edit in (later, other_port):
            with self.subTest(edit.__name__):
                self.expect(conf.FAIL, instance("V2-07", "S1", "R", "tunnel_host"), edit)

    def test_a_call_shows_what_it_took_and_what_it_left(self):
        """Every contributing call holds its own inputs and output record,
        whatever another phase shows."""
        def edits(op, name):
            def r(h):
                rows = calls(h, conf.API % (op, 2))
                if op == "read":
                    rows = [x for x in rows if conf.unpack("result2", conf.unhex(
                        x["out"]["after"]))["disposition"] == 1]
                return rows[-1]

            def no_inputs(h):
                r(h).pop("inputs")

            def one_input_less(h):
                r(h)["inputs"].pop()

            def no_output(h):
                r(h)["out"] = None

            def cut_output(h):
                r(h)["out"].update(before="00" * 16, after="00" * 16, declared=16)

            def no_source(h):
                r(h).pop("src")

            def no_destination(h):
                r(h).pop("dst")
            out = [no_output, cut_output]
            out += [no_inputs, one_input_less] if op != "status" else []
            out += [no_destination] if op != "status" else []
            return out + ([no_source] if op == "read" else [])
        i = instance("V2-07", "S1", "R", "tunnel_host")
        for op, name in (("read", "result2"), ("poll", "result2"), ("status", "status2")):
            for edit in edits(op, name):
                with self.subTest((op, edit.__name__)):
                    self.expect(conf.INCOMPLETE, i, edit)

    def test_every_contributing_record_is_identified(self):
        i = instance("V2-07", "S1", "R", "tunnel_host")

        def last_read(h):
            return calls(h, READ, disposition=1)[0]

        def put(**kw):
            return lambda h: last_read(h).update(kw)

        def without(name):
            return lambda h: last_read(h).pop(name)
        missing = {n: without(n) for n in ("process_id", "attempt_id", "case", "fixture", "tier",
                                           "control", "api_version", "subject",
                                           "subject_created_by", "return", "now")}
        missing.update({
            "empty process": put(process_id=""), "typed process": put(process_id=7),
            "another process": put(process_id="responder-tunnel_host:2"),
            "empty attempt": put(attempt_id=""), "typed control": put(control=0),
            "typed version": put(api_version=2.0), "boolean return": put(**{"return": True}),
            "unknown fixture": put(fixture="other"), "shared attempt": put(attempt_id="a1")})
        for name, edit in missing.items():
            with self.subTest(name):
                self.expect(conf.INCOMPLETE, i, edit)

        def used_after_destroy(h):
            r = h.call("destroy", 1, None)
            h.records.remove(r)
            h.records.insert(h.records.index(last_read(h)), r)
        for name, edit in (("version", put(api_version=1)), ("control", put(control=True)),
                           ("constructor", put(subject_created_by="create_v1")),
                           ("ended context", used_after_destroy)):
            with self.subTest(name):
                self.expect(conf.FAIL, i, edit)

    def test_the_setup_of_an_attempt_is_checked_too(self):
        key = ("V2-08", "S3", "R", "default")

        def creation(h):
            return next(r for r in h.records if r["record"] == "create")

        def control(h):
            creation(h)["control"] = True

        def version(h):
            creation(h)["api_version"] = 1

        def no_config(h):
            creation(h)["inputs"] = creation(h)["inputs"][1:]

        def no_credential(h):
            creation(h).pop("credential")
        for want, edit in ((conf.FAIL, control), (conf.FAIL, version),
                           (conf.INCOMPLETE, no_config), (conf.INCOMPLETE, no_credential)):
            with self.subTest(edit.__name__):
                self.expect(want, instance(*key), edit)

    def test_each_rule_of_a_record_names_what_it_found(self):
        def read(h):
            return calls(h, READ, disposition=1)[0]

        def creation(h):
            return next(r for r in h.records if r["record"] == "create")

        def put(of_, **kw):
            return lambda h: of_(h).update(kw)

        def without(of_, name):
            return lambda h: of_(h).pop(name)

        def no_input_bytes(h):
            short(read(h), "rx", 4)

        def input_changed(h):
            x = read(h)["inputs"][0]
            x["after"] = x["after"][:-2] + "77"

        def configuration_changed(h):
            x = creation(h)["inputs"][0]
            x["after"] = x["after"][:-2] + "77"

        def marked_changed(h):
            read(h)["inputs"][0]["unchanged"] = False

        def input_of_another_size(h):
            read(h)["inputs"][0]["declared"] += 8

        def credential_changed(h):
            creation(h)["credential"]["unchanged"] = False

        def packet_length(h):
            read(h)["src"]["len"] += 1

        def another_record(h):
            read(h)["out"]["name"] = "result1"

        def unmarked(h):
            x = read(h)["out"]
            x["before"] = x["before"][:40] + "00" + x["before"][42:]

        def breaks_a_rule(h):
            given(creation(h), 0, "config2", policy=2)

        def null_accepted(h):
            read(h)["inputs"][1] = {"name": read(h)["inputs"][1]["name"], "view": "absent"}

        def setup_of_another(h):
            creation(h)["subcase"] = "retarget-R"

        no, bad = conf.INCOMPLETE, conf.FAIL
        i = instance("V2-07", "S1", "R", "tunnel_host")
        for want, text, edit in (
                (bad, "no entry point of this library", put(read, api=conf.API % ("read", 3))),
                (no, "no version", without(read, "api_version")),
                (bad, "said to be version 1", put(read, api_version=1)),
                (no, "the inputs shown are", put(read, inputs=[])),
                (bad, "accepted no limits", null_accepted),
                (no, "input rx is not shown whole", no_input_bytes),
                (bad, "input rx changed", input_changed),
                (bad, "input rx changed", marked_changed),
                (bad, "input config changed", configuration_changed),
                (bad, "input rx declares another size", input_of_another_size),
                (no, "the credential argument is not shown", without(creation, "credential")),
                (bad, "the credential changed", credential_changed),
                (no, "the src bytes are not shown whole", without(read, "src")),
                (bad, "is not of one datagram just received", packet_length),
                (bad, "the record is a result1", another_record),
                (no, "the body was not marked before", unmarked),
                (bad, "accepted although it breaks", breaks_a_rule),
                (no, "its inputs are not shown", put(creation, inputs=[])),
                (no, "configuration is not shown", put(creation, inputs=[])),
                (no, "says not whether it is a control", without(read, "control")),
                (bad, "its control mark is not its clause's", put(read, control=True)),
                (no, "names no constructor", without(read, "subject_created_by")),
                (bad, "created by create_v2", put(read, subject_created_by="create_v1")),
                (no, "a setup record of another program", setup_of_another),
                (no, "no instance of this program", put(creation, case="V2-04"))):
            with self.subTest((text, edit)):
                self.expect(want, i, edit, text=text)

        def quote_length(h):
            of(h, "V2-09", "S1", "none", "report", api="hint")[0]["quote"]["len"] -= 1
        self.expect(bad, instance("V2-09", "S1", "none", "report"), quote_length,
                    text="the quote bytes: 520 for 519")
        self.expect(bad, instance("V2-08", "S3", "R"), put(creation, control=True),
                    text="its control mark is not its clause's")

        def created_elsewhere(h):
            mine, other = of(h, "V2-11", "S1", "I"), of(h, "V2-11", "S2", "I")
            next(r for r in mine if r["record"] == "create").update(
                subcase="S2", attempt_id=other[0]["attempt_id"])
        self.expect(bad, instance("V2-11", "S1", "I"), created_elsewhere,
                    text="was created by another clause")

        def shared_setup(h):
            r = next(r for r in h.records if r["case"] == "setup" and r.get("inputs")
                     and r["record"] == "call")
            r["inputs"][0]["after"] = r["inputs"][0]["after"][:-2] + "77"
        self.expect(bad, instance("V2-13", "S1"), shared_setup, text="changed")

        def borrowed(h):
            """An attempt's name serves two clauses of one program."""
            a, b = [of(h, "V2-08", s, "R") for s in ("S4", "S3")]
            for r in b:
                r["attempt_id"] = a[0]["attempt_id"]
        self.expect(no, instance("V2-08", "S3", "R"), borrowed, text="is not one instance's")

    def test_an_argument_not_shown_is_missing_and_never_wrong(self):
        """One clause of each kind; any one argument its program's calls do
        not show. Nothing passes without it, and nothing is disproved."""
        held = {"write": ("inputs", "out", "src", "dst"), "read": ("inputs", "out", "src", "dst"),
                "poll": ("inputs", "out", "dst"), "status": ("inputs", "out"),
                "create": ("inputs", "out", "live")}
        clauses, run = {}, conf.Run(self.tmp, MANIFEST)
        for i in MANIFEST["instances"]:
            clauses.setdefault((i["case"], i["subcase"].split(".")[0], i["tier"],
                                i["fixture"] if i["case"] == "V2-02" else ""), i)
        for i in clauses.values():
            h, found = self.ev.hosts[i["program"]], {}
            for n, r in enumerate(h.records):
                own = conf.key_of(r) == conf.key_of(i)
                if own or r["case"] == "setup" and i["program"] != "fixtures":
                    if r["record"] not in ("call", "create"):
                        continue
                    made = r["record"] == "create" and r["return"] == 0
                    names = held.get(conf.op_of(r) or r["record"], ("inputs",))
                    for name in names + ("probe",) * made \
                            + ("credential",) * (r.get("credential") is not None):
                        found.setdefault((own, r["api"], name), []).append(n)
            for (own, api, name), at in found.items():
                for n in sorted({at[0], at[-1]} if own else {at[0]}):
                    with self.subTest((conf.name_of(conf.key_of(i)), n, api, name)):
                        self.assertEqual(self.damaged(run, i, n, name, "absent"),
                                         conf.INCOMPLETE)
            self.ev.restore(i["program"])
            run.programs[i["program"]] = run.program(i["program"])

    def test_an_argument_absent_in_another_clause_is_a_gap_of_the_program(self):
        """The clause does not rest on that call, but it rests on the log."""
        i = instance("V2-13", "S2")
        for arg in ("inputs", "out", "dst", "src"):
            with self.subTest(arg):
                self.expect(conf.INCOMPLETE, i, lambda h: of(h, "V2-13", "S1", api="write")[0].pop(
                    arg), text="shows no " + arg)

    def test_the_short_write_and_its_retry_name_what_is_wrong(self):
        """The clause itself says it, besides what the program lacks."""
        i, text = instance("V2-13", "S1"), "the retry was not sent"

        def sent(h):
            return of(h, "V2-13", "S1", api="event")[0]
        self.expect(conf.FAIL, i, lambda h: sent(h).update({"return": -7}), text=text)
        self.expect(conf.FAIL, i, lambda h: drop(h, [sent(h)]), text=text)
        self.expect(conf.INCOMPLETE, i, lambda h: self.unread(sent(h)), text=text)
        for arg in ("out", "dst"):
            with self.subTest(arg):
                self.expect(conf.INCOMPLETE, i, lambda h: of(h, "V2-13", "S1", api="write")[0].pop(
                    arg), text="the short write is not shown whole")

    def test_a_missing_argument_never_hides_a_failure(self):
        """The other way round: what is wrong elsewhere stays wrong."""
        for case, tier, fixture in POSITIVES:
            def edit(h):
                calls(h, POLL, kind=1, event_flags=32 | 128)[0].pop("dst")
                poke(after(h, calls(h, READ, disposition=1)[0], api=STATUS)["out"], "status2",
                     path=999)
            with self.subTest((case, fixture)):
                self.expect(conf.FAIL, instance(case, "S1", tier, fixture), edit)

    def test_a_log_with_holes_proves_no_count_wrong(self):
        """An unreadable request may be the one that is not counted."""
        def unreadable(h):
            calls(h, POLL, kind=1, event_flags=32 | 128)[1]["now"] = "x"

        def absent(h):
            o = calls(h, POLL, kind=1, event_flags=32 | 128)[1]
            drop(h, [o, after(h, o, "send"), after(h, o, api=EVENT)])
        i = instance("V2-07", "S1", "R", "tunnel_host")
        text = "follows 2 endpoint requests, not 3"
        self.expect(conf.INCOMPLETE, i, unreadable, text=text)
        self.expect(conf.FAIL, i, absent, text=text)

    def test_evidence_that_cannot_be_read_is_incomplete(self):
        def broken(*_):
            raise KeyError("x")
        i = instance("V2-07", "S1", "R", "tunnel_host")
        with unittest.mock.patch.dict(conf.CLAUSES, {("V2-07", "S1"): broken}):
            try:
                res = conf.evaluate(dict(MANIFEST, instances=[i]), conf.Run(self.tmp, MANIFEST),
                                    conf.FEATURES)
            except KeyError:
                self.fail("the evaluator stopped at evidence it could not read")
        got_ = res["instances"][conf.name_of(conf.key_of(i))]
        self.assertEqual((res["exit"], got_["status"]), (3, conf.INCOMPLETE))
        self.assertIn("unreadable evidence", got_["why"][0])

    def test_a_refused_null_argument_stays_legitimate(self):
        """An absent view is evidence of a NULL argument, and only a
        pointer refusal may show one."""
        i = instance("V2-11", "S5.pointer", "I")

        def accepted(h):
            of(h, "V2-11", "S5.pointer", "I", api="secondary")[0]["return"] = 0
        self.expect(conf.FAIL, i, accepted)

    def test_missing_evidence_never_hides_a_failure(self):
        i = instance("V2-07", "S1", "R", "tunnel_host")

        def edit(h):
            calls(h, READ, disposition=1)[0].pop("inputs")
            poke(after(h, calls(h, READ, disposition=2)[0], api=STATUS)["out"], "status2", tier=3)
        self.expect(conf.FAIL, i, edit)

    def test_damaged_records_are_never_read_as_evidence(self):
        """Any one field missing or of another type: graded without an
        exception, and never as a pass of the clause that rests on it."""
        for program, inst in (
                ("responder-tunnel_host", instance("V2-07", "S1", "R", "tunnel_host")),
                ("hint-report", instance("V2-09", "S1", "none", "report")),
                ("fixtures", instance("V2-11", "S1", "I"))):
            h = self.ev.hosts[program]
            kinds = {}
            for n, r in enumerate(h.records):
                key = conf.key_of(r)
                if key == conf.key_of(inst) or key[0] == "setup" and program != "fixtures":
                    kinds[r["record"], r.get("api")] = n
            run = conf.Run(self.tmp, MANIFEST)
            for (record, api), n in sorted(kinds.items(), key=str):
                if record in ("tun", "wake", "mark", "end"):
                    continue
                for field in sorted(set(h.records[n]) - UNGRADED):
                    good = h.records[n][field]
                    for value in ("absent", {"x": 1}, -1):
                        if good is None and value == "absent" \
                                or field in ("s4", "inputs") and value == -1:
                            continue
                        with self.subTest((program, record, api, field, value)):
                            self.assertNotEqual(self.damaged(run, inst, n, field, value),
                                                conf.PASS)
            self.ev.restore(program)

    def damaged(self, run, inst, n, field, value):
        """The verdict with one field of record `n` changed."""
        return self.judged(run, inst, n, field, value)[0]

    def judged(self, run, inst, n, field, value):
        """That verdict and its reasons."""
        name = inst["program"]
        records = list(self.ev.hosts[name].records)
        records[n] = dict(records[n])
        if value == "absent":
            del records[n][field]
        else:
            records[n][field] = value
        with open(os.path.join(self.tmp, "programs", name, "host.jsonl"), "w",
                  newline="\n") as f:
            f.writelines(json.dumps(r) + "\n" for r in records)
        try:
            run.programs[name] = run.program(name)
        except conf.Refused as e:
            return conf.INCOMPLETE, [str(e)]
        j = conf.Judge()
        try:
            conf.judge_instance(j, inst, run)
        except (KeyError, TypeError, AttributeError) as e:  # as `evaluate` grades it
            j.lack("unreadable evidence: %r" % e)
        return j.status(), j.fails + j.missing

    def test_an_exposed_secret_fails(self):
        i = instance("V2-07", "S1", "R", "tunnel_host")

        def edit(h):
            h.records[3]["note"] = conf.credential(h.name, KEY).hex()
        self.expect(conf.FAIL, i, edit)

        def derived(h):
            h.files["note"] = [{"k": codec.r_keys(conf.credential(h.name, KEY), KEY)[1].hex()}]
        self.expect(conf.FAIL, i, derived)

    # ---------------------------------------------------- V2-08, V2-12

    def test_a_canceled_request(self):
        for key in (("V2-08", "S1", "I"), ("V2-08", "S2", "R")):
            i = instance(*key)

            def new_handle(h):
                r = of(h, *key, api="write")[0]
                poke(r["out"], "result2", handle=999)

            def consumed(h):
                poke(of(h, *key, api="write")[0]["out"], "result2", consumed=1)

            def reason(h):
                for r in of(h, *key, api="status")[1:]:
                    poke(r["out"], "status2", reason=24)

            def not_first(h):
                r = calls(h, POLL, kind=6)[0]
                poke(r["out"], "result2", kind=5, handle=0)

            def other_handle(h):
                poke(calls(h, POLL, kind=6)[0]["out"], "result2", handle=5)

            def accepted(h):
                of(h, *key, api="event")[-1]["return"] = 0

            def still_ready(h):
                poke(of(h, *key, api="status")[1]["out"], "status2", outcome=2)

            def two_steps(h):
                poke(of(h, *key, api="status")[1]["out"], "status2", secondary_generation=2)

            def was_sent(h):
                o = of(h, *key, api="poll")[0]
                h.cross(bytes.fromhex(o["dst"]["output"]))

            def no_barrier(h):
                drop(h, of(h, *key, api="write"))

            def no_late_sent(h):
                drop(h, of(h, *key, api="event"))

            def old_target(h):
                h.tun_b = [(t, p) for t, p in h.tun_b if ip4(NEW_TARGET) not in p[:20]]

            def e_skipped(h):
                last = calls(h, POLL, kind=1, event_flags=32 | 512 | 128)[-1]
                caps = [r for r in calls(h, POLL, kind=1, event_flags=32 | 128)
                        if r["seq"] < last["seq"]][-1]
                at = h.records.index(caps)
                drop(h, h.records[at:at + 3])
            for want, edit in ((conf.FAIL, new_handle), (conf.FAIL, consumed),
                               (conf.FAIL, reason), (conf.FAIL, not_first),
                               (conf.FAIL, other_handle), (conf.FAIL, accepted),
                               (conf.FAIL, still_ready), (conf.FAIL, two_steps),
                               (conf.FAIL, was_sent), (conf.INCOMPLETE, no_barrier),
                               (conf.INCOMPLETE, no_late_sent), (conf.INCOMPLETE, old_target),
                               (conf.FAIL, e_skipped)):
                with self.subTest((key, edit.__name__)):
                    self.expect(want, i, edit)

    def test_a_credential_change(self):
        for key in (("V2-08", "S3", "R"), ("V2-12", "S1", "R")):
            i = instance(*key)

            def reason(h):
                for r in of(h, *key, api="status")[1:]:
                    poke(r["out"], "status2", reason=23)

            def old_key(h):
                req = request(h, "R", 208, KEY, TARGET, 9)
                at = [n for n, (t, p) in enumerate(h.tun_b)
                      if codec.udp_parts(p)["dport"] == 4797][-1]
                h.tun_b[at] = (h.tun_b[at][0], req)
            for want, edit in ((conf.FAIL, reason), (conf.FAIL, old_key)):
                with self.subTest((key, edit.__name__)):
                    self.expect(want, i, edit)

    def test_an_old_acknowledgement_is_no_evidence(self):
        i = instance("V2-12", "S1", "R")

        def evidence(h):
            poke(of(h, "V2-12", "S1", "R", api="read")[0]["out"], "result2", disposition=1)

        def confirms(h):
            poke(of(h, "V2-12", "S1", "R", api="status")[-1]["out"], "status2", confirmed_u=1336,
                 value_flags=161 | 4)

        def never_came(h):
            drop(h, of(h, "V2-12", "S1", "R", api="read"))
        self.expect(conf.FAIL, i, evidence)
        self.expect(conf.FAIL, i, confirms)
        self.expect(conf.INCOMPLETE, i, never_came)

    # ---------------------------------------------------- V2-09, V2-10

    def test_a_size_report_retires_a_sent_request(self):
        i = instance("V2-09", "S1", "none", "report")
        key = ("V2-09", "S1", "none", "report")

        def canceled(h):
            r = held_answer(h)
            at = h.records.index(r)
            h.records.insert(at, copy.deepcopy(r))
            c = h.records[at]
            c["api"] = POLL
            c["return"] = 0
            sent = of(h, *key, api="poll")[0]
            handle = conf.unpack("result2", conf.unhex(sent["out"]["after"]))["handle"]
            poke(c["out"], "result2", kind=6, handle=handle, consumed=0)

        def accepted(h):
            poke(of(h, *key, api="status")[-1]["out"], "status2", confirmed_u=1472,
                 operational_u=1472)

        def lease(h):
            poke(of(h, *key, api="status")[-1]["out"], "status2", evidence_expiry=950000)

        def too_big(h):
            poke(of(h, *key, api="poll")[-1]["out"], "result2", output_len=1400)

        def no_replacement(h):
            at = h.records.index(of(h, *key, api="poll")[-1])
            drop(h, h.records[at:at + 3])

        def no_ack(h):
            drop(h, of(h, *key, api="read"))

        def late_ack(h):
            h.__dict__.update(hint_program(h.name, True, 16000).__dict__)

        def not_ours(h):
            q = of(h, *key, api="hint")[0]["quote"]
            q["bytes"] = "00" * q["len"]

        def no_report(h):
            drop(h, of(h, *key, record="errqueue"))

        def grade(h):
            for r in of(h, *key, api="status")[1:]:
                poke(r["out"], "status2", os_hint_grade=2)

        def not_forwarded(h):
            h.files["branch"] = [b for b in h.files["branch"] if b["event"] != "forwarded"]

        def other_datagram(h):
            next(b for b in h.files["branch"] if b["event"] == "forwarded")["sha256"] = "0" * 64

        def not_on_the_link(h):
            """The hand-over is only what the branch says."""
            del h.wire["alt"][:]

        def answer_not_from_peer(h):
            sha = next(b for b in h.files["branch"] if b["event"] == "released")["sha256"]
            h.wire["rb"] = [(t, x) for t, x in h.wire["rb"]
                            if hashlib.sha256(x[28:]).hexdigest() != sha]

        def twice(h):
            h.wire["alt"].append(h.wire["alt"][0])

        def crossed_bottleneck(h):
            raw = bytes.fromhex(of(h, *key, api="poll")[0]["dst"]["output"])
            h.cross(raw, only=("rb",))
        for want, edit in ((conf.FAIL, canceled), (conf.FAIL, accepted), (conf.FAIL, lease),
                           (conf.FAIL, too_big), (conf.INCOMPLETE, no_replacement),
                           (conf.INCOMPLETE, no_ack), (conf.INCOMPLETE, late_ack),
                           (conf.FAIL, not_ours), (conf.INCOMPLETE, no_report),
                           (conf.FAIL, grade), (conf.INCOMPLETE, not_forwarded),
                           (conf.INCOMPLETE, other_datagram), (conf.INCOMPLETE, twice),
                           (conf.INCOMPLETE, not_on_the_link),
                           (conf.INCOMPLETE, answer_not_from_peer),
                           (conf.FAIL, crossed_bottleneck)):
            with self.subTest(edit.__name__):
                self.expect(want, i, edit)

        def unconfirmed(h):
            for r in calls(h, STATUS, confirmed_u=1472):
                poke(r["out"], "status2", confirmed_u=1200)
        self.expect(conf.INCOMPLETE, i, lambda h: drop(h, h.records), "hint-control")
        self.expect(conf.FAIL, instance("V2-09", "S1", "none", "no-hint-control"), unconfirmed)

    def test_a_size_report_joins_one_exact_request(self):
        def key(fixture):
            return ("V2-09", "S1", "none", fixture)

        def probe(h, n=0):
            return calls(h, POLL, kind=1, event_flags=32 | conf.EV_PROBE)[1 + n]

        def sent(h, n=0):
            return after(h, probe(h, n), api=EVENT)

        def answer_(h):
            return held_answer(h)

        def short(h):
            event_word(sent(h), actual_u=1471)

        def not_sent(h):
            event_word(sent(h), kind=2)

        def no_event(h):
            drop(h, [sent(h)])

        def no_send(h):
            drop(h, [after(h, probe(h), "send")])

        def sent_again(h):
            e = sent(h)
            h.records.insert(h.records.index(e) + 1, copy.deepcopy(e))

        def other_bytes(h):
            r = after(h, probe(h), "send")
            r["bytes"] = "05" + r["bytes"][2:]

        def other_binding(h):
            poke(after(h, answer_(h), api=STATUS)["out"], "status2", path=999)

        def other_profile_sent(h):
            event_word(sent(h), profile=2)

        def nobody_reported(h):
            """The socket's report without the router's own message."""
            h.wire["ra"] = [(t, x) for t, x in h.wire["ra"] if x[9] != 1]

        def reported_before_it_was_sent(h):
            h.wire["ra"] = [(t - 5 if x[9] == 1 else t, x) for t, x in h.wire["ra"]]

        def another_router(h):
            of(h, *key("report"), record="errqueue")[0]["from"] = "10.240.1.77"

        def never_held(h):
            h.files["branch"] = [b for b in h.files["branch"] if b["event"] != "held"]

        def released_twice(h):
            h.files["branch"].append(dict(h.files["branch"][-1]))

        def held_another(h):
            next(b for b in h.files["branch"] if b["event"] == "held")["sha256"] = "0" * 64

        def released_too_early(h):
            raw = bytes.fromhex(answer_(h)["src"]["bytes"])
            moved(h, "ra", raw, -45)

        def peer_saw_nothing(h):
            h.files["peer"] = h.files["peer"][:1]

        def peer_refused(h):
            next(x for x in h.files["peer"] if x.get("call") == "read")["ret"] = -4

        def peer_answered_first(h):
            for x in h.files["peer"][1:]:
                x["t"] -= 50
        both = [(conf.FAIL, e) for e in (short, not_sent, sent_again, other_bytes, other_binding,
                                         other_profile_sent, reported_before_it_was_sent)]
        both += [(conf.INCOMPLETE, e) for e in (no_event, no_send, nobody_reported, never_held,
                                                released_twice, peer_saw_nothing, peer_refused)]
        both += [(conf.FAIL, e) for e in (peer_answered_first, held_another)]
        for fixture, program in (("report", "hint-report"), ("no-hint-control", "hint-control")):
            for want, edit in both:
                with self.subTest((fixture, edit.__name__)):
                    self.expect(want, instance(*key(fixture)), edit, program)
        i = instance(*key("report"))

        def duplicate_accepted(h):
            [r for r in of(h, *key("report"), api="event") if r["return"] == -7][0]["return"] = 0

        def early_replacement(h):
            r = probe(h, 1)
            r["now"] = answer_(h)["now"]

        def just_early(h):
            r = probe(h, 1)
            r["now"] = probe(h)["now"] + 999

        def no_replacement_event(h):
            drop(h, [sent(h, 1)])

        def replacement_not_sent(h):
            event_word(sent(h, 1), kind=2)

        def replacement_short(h):
            event_word(sent(h, 1), actual_u=1335)

        def same_handle(h):
            handle = conf.unpack("result2", conf.unhex(probe(h)["out"]["after"]))["handle"]
            poke(probe(h, 1)["out"], "result2", handle=handle)
            event_word(sent(h, 1), handle=handle)
            after(h, probe(h, 1), "send")["handle"] = handle

        def elsewhere(h):
            """The next request belongs to another attempt."""
            at = h.records.index(probe(h, 1))
            for r in h.records[at:at + 3]:
                r.update(case="setup", subcase=h.name, fixture="default", attempt_id="setup")

        def replacement_other_binding(h):
            poke(probe(h, 1)["out"], "result2", session=2)

        def not_a_step_up(h):
            poke(probe(h, 1)["out"], "result2", event_flags=32 | 64 | 512)
        for want, edit in (
                (conf.FAIL, duplicate_accepted), (conf.FAIL, early_replacement),
                (conf.FAIL, just_early), (conf.INCOMPLETE, no_replacement_event),
                (conf.FAIL, replacement_not_sent), (conf.FAIL, replacement_short),
                (conf.FAIL, same_handle), (conf.INCOMPLETE, elsewhere),
                (conf.FAIL, replacement_other_binding), (conf.INCOMPLETE, not_a_step_up),
                (conf.FAIL, another_router), (conf.FAIL, released_too_early)):
            with self.subTest(edit.__name__):
                self.expect(want, i, edit)

        def low_flags(h):
            poke(probe(h)["out"], "result2", event_flags=32 | 128)

        def other_quote(h):
            x = of(h, *key(h.name[5:].replace("control", "no-hint-control")),
                   record="errqueue")[0]
            x["quote"] = "05" + x["quote"][2:]

        def released_another(h):
            h.files["branch"][-1]["sha256"] = "0" * 64

        def peer_received_twice(h):
            h.files["peer"].insert(2, dict(h.files["peer"][1]))

        def answer_with_a_handle(h):
            poke(answer_(h)["out"], "result2", handle=5)

        def asked_again(h):
            x = copy.deepcopy(probe(h))
            poke(x["out"], "result2", handle=77)
            behind(h, sent(h), x)
        fixtures = (("report", "hint-report"), ("no-hint-control", "hint-control"))
        for fixture, program in fixtures:
            for want, text, edit in (
                    (conf.INCOMPLETE, "the first request is of U 1472, flags", low_flags),
                    (conf.FAIL, "the report quotes another datagram", other_quote),
                    (conf.FAIL, "the branch released another datagram", released_another),
                    (conf.INCOMPLETE, "the peer received 2 datagrams", peer_received_twice),
                    (conf.FAIL, "the answer gave", answer_with_a_handle),
                    (conf.INCOMPLETE, "another request was admitted before", asked_again)):
                with self.subTest((fixture, edit.__name__)):
                    self.expect(want, instance(*key(fixture)), edit, program, text)

        def hint(h):
            return of(h, *key("report"), api="hint")[0]

        def second(h):
            return [r for r in of(h, *key("report"), api="event") if r["return"] == -7][0]

        def other_mtu(h):
            given(hint(h), 0, "hint2", mtu=1399)

        def still_pending(h):
            poke(after(h, hint(h), api=STATUS)["out"], "status2", pending=1)

        def settled_before(h):
            poke(after(h, sent(h), api=STATUS)["out"], "status2", pending=0)

        def another_size(h):
            for x in of(h, *key("report"), api="status"):
                poke(x["out"], "status2", confirmed_u=1192)

        def counted_twice(h):
            for x in of(h, *key("report"), api="status")[2:]:
                poke(x["out"], "status2", hints_applied=2)

        def left_pending(h):
            poke(after(h, answer_(h), api=STATUS)["out"], "status2", pending=1)

        def other_lease(h):
            poke(after(h, hint(h), api=STATUS)["out"], "status2", confirmation_due=1)

        def answered_before_the_report(h):
            r = answer_(h)
            r["now"] = hint(h)["now"]
            behind(h, after(h, sent(h), record="errqueue"), received(h, r), r)

        def no_second_sent(h):
            drop(h, [second(h)])

        def second_sent_first(h):
            second(h)["now"] = hint(h)["now"]
            behind(h, after(h, hint(h), api=STATUS), second(h))

        def larger(h):
            poke(probe(h, 1)["out"], "result2", output_len=1400)

        def never_on_the_link(h):
            raw = bytes.fromhex(after(h, probe(h, 1), "send")["bytes"])
            h.wire["ra"] = [(t, x) for t, x in h.wire["ra"] if not x.endswith(raw)]

        def replaced_in_the_future(h):
            r = probe(h, 1)
            r["now"] = r["t"] + 1
        for want, text, edit in (
                (conf.FAIL, "the submitted report is not the socket's", other_mtu),
                (conf.FAIL, "the report did not retire the request", still_pending),
                (conf.FAIL, "the report changed the confirmation", other_lease),
                (conf.FAIL, "the request was not pending before the report", settled_before),
                (conf.FAIL, "the report changed the confirmation", another_size),
                (conf.FAIL, "the report was not counted once", counted_twice),
                (conf.FAIL, "a retired request's answer left it pending", left_pending),
                (conf.INCOMPLETE, "the answer was read before the report",
                 answered_before_the_report),
                (conf.INCOMPLETE, "no second Sent of the retired handle", no_second_sent),
                (conf.INCOMPLETE, "the second Sent was not after the answer", second_sent_first),
                (conf.FAIL, "the replacement is of U 1400", larger),
                (conf.INCOMPLETE, "the replacement is not in capture ra", never_on_the_link),
                (conf.FAIL, "the replacement's time is not the driver's", replaced_in_the_future)):
            with self.subTest(edit.__name__):
                self.expect(want, i, edit, text=text)

        def control_settled(h):
            r = [x for x in of(h, *key("no-hint-control"), api="status")
                 if h.records.index(x) < h.records.index(answer_(h))][-1]
            poke(r["out"], "status2", pending=0)
        for edit in (control_settled, settled_before):
            self.expect(conf.FAIL, instance(*key("no-hint-control")), edit, "hint-control",
                        "the request was not pending before its answer")

        def reported_after_all(h):
            """The control's own search never learns of the report."""
            poke(of(h, *key("no-hint-control"), api="status")[-1]["out"], "status2",
                 hints_applied=1)
        self.expect(conf.FAIL, instance(*key("no-hint-control")), reported_after_all,
                    "hint-control")

    def test_an_attempt_borrows_none_of_its_steps(self):
        """Every action the size report rests on is the attempt's own: not
        the setup's, another clause's, another attempt's or another
        context's. The setup's own calls in between stay legitimate."""
        def steps(h):
            key = ("V2-09", "S1", "none", "report" if h.name == "hint-report"
                   else "no-hint-control")
            asked = calls(h, POLL, kind=1, event_flags=32 | conf.EV_PROBE)
            first, read = asked[1], held_answer(h)
            sent = after(h, first, api=EVENT)
            out = {"request": first, "send": after(h, first, "send"), "Sent": sent,
                   "status after the Sent": after(h, sent, api=STATUS),
                   "socket report": after(h, first, "errqueue"), "reception": received(h, read),
                   "read": read, "status after the read": after(h, read, api=STATUS)}
            if h.name == "hint-report":
                hint = of(h, *key, api="hint")[0]
                more = asked[2]
                out.update({"report": hint, "status after the report": after(h, hint, api=STATUS),
                            "second Sent": after(h, read, api=EVENT), "replacement": more,
                            "its send": after(h, more, "send"),
                            "its Sent": after(h, more, api=EVENT)})
            return out

        def lend(r, **kw):
            r.update(kw)
        i = {n: instance("V2-09", "S1", "none", f) for n, f in (
            ("hint-report", "report"), ("hint-control", "no-hint-control"))}
        for program, inst in i.items():
            names = steps(self.ev.hosts[program])
            self.assertEqual(len({id(r) for r in names.values()}), len(names))
            others = [("the setup", dict(case="setup", subcase=program, fixture="default",
                                         attempt_id="setup", control=False)),
                      ("another attempt", dict(attempt_id="a77"))]
            if program == "hint-report":
                others.append(("another clause", dict(case="V2-10", fixture="default",
                                                      attempt_id="a2")))
            for name in names:
                for who, label in others:
                    with self.subTest((program, name, who)):
                        self.expect(conf.INCOMPLETE, inst,
                                    lambda h: lend(steps(h)[name], **label), program)
                if names[name]["record"] == "call":
                    with self.subTest((program, name, "no known context")):
                        self.expect(conf.INCOMPLETE, inst,
                                    lambda h: steps(h)[name].update(subject="ctx-9"), program)

            def on_another_context(h):
                made = copy.deepcopy(next(r for r in h.records if r["record"] == "create"))
                made["subject"] = "ctx-9"
                steps(h)["status after the Sent"]["subject"] = "ctx-9"
                h.records.insert(1, made)
            self.expect(conf.INCOMPLETE, inst, on_another_context, program, "of one context")

            def unrelated(h):
                """A selector control: the peer's own request and its read."""
                x = peer_request(h)
                self.assertNotEqual(x["src"]["len"], conf.ACK_U)
                for y in (received(h, x), x):
                    lend(y, **others[0][1])
            self.expect(conf.PASS, inst, unrelated, program)
            if program == "hint-control":  # its status is the one before the answer
                self.expect(conf.INCOMPLETE, inst,
                            lambda h: lend(after(h, peer_request(h), api=STATUS), **others[0][1]),
                            program, "no status right before the answer")

            def gaps(h):
                """Where one more call may come between a step and the status
                next to it, and whether the proof rests on that status."""
                at, control = steps(h), h.name == "hint-control"
                last = [x for x in of(h, *conf.key_of(inst), api="status")
                        if h.records.index(x) < h.records.index(at["read"])][-1]
                out = {"after the Sent": (at["Sent"], control),
                       "before the answer": (last, control),
                       "after the answer": (at["read"], True)}
                if not control:
                    out.update({"before the report": (at["status after the Sent"], True),
                                "after the report": (at["report"], True)})
                return out

            def setup_status(h, step):
                x = copy.deepcopy(step if step.get("api") == STATUS else after(h, step, api=STATUS))
                lend(x, **others[0][1])
                behind(h, step, x)

            def setup_poll(h, step):
                """A poll that had nothing to do, made between the two."""
                x = copy.deepcopy(next(r for r in h.records if r.get("api") == POLL))
                x.update({"now": step["now"], "return": 1})
                poke(x["out"], "result2", kind=0, handle=0, output_len=0, event_flags=0)
                x["dst"].update(output="", clean=True)
                behind(h, step, x)

            def own_poll(h, step):
                setup_poll(h, step)
                lend(after(h, step), **{k: step[k] for k in others[0][1]})
            for gap, (_, needed) in gaps(self.ev.hosts[program]).items():
                for insert in (setup_status, setup_poll, own_poll):
                    lost = needed and insert is not setup_status
                    with self.subTest((program, gap, insert.__name__)):
                        self.expect(conf.INCOMPLETE if lost else conf.PASS, inst,
                                    lambda h: insert(h, gaps(h)[gap][0]), program,
                                    "no status right " + gap if lost else "")

            def borrowed_and_short(h):
                lend(steps(h)["Sent"], **others[0][1])
                event_word(steps(h)["Sent"], actual_u=1471)
            self.expect(conf.FAIL, inst, borrowed_and_short, program, "has reports")
        at = [r["seq"] for r in of(self.ev.hosts["hint-report"], "V2-09", "S1", "none", "report")]
        self.assertTrue([r for r in calls(self.ev.hosts["hint-report"], WRITE)
                         if r["case"] == "setup" and at[0] < r["seq"] < at[-1]])

        def held_output(h):
            lend(of(h, "V2-11", "S4", "R", api="event")[0], case="setup", subcase=h.name,
                 tier="R", attempt_id="setup")

        def old_reply(h):
            lend(received(h, of(h, "V2-12", "S1", "R", api="read")[0]), case="setup",
                 subcase=h.name, attempt_id="setup")
        self.expect(conf.INCOMPLETE, instance("V2-11", "S4", "R"), held_output,
                    text="is not of this attempt")
        self.expect(conf.INCOMPLETE, instance("V2-12", "S1", "R"), old_reply,
                    text="was not received in this attempt")

    def test_the_answer_read_is_the_one_held_and_released(self):
        """The branch's notes against the datagram that was read: another
        size or digest contradicts, an absent one is missing."""
        def note(event, **values):
            def edit(h):
                x = next(b for b in h.files["branch"] if b["event"] == event)
                for k, v in values.items():
                    x.pop(k) if v is None else x.update({k: v})
            return edit

        def both(*edits):
            return lambda h: [e(h) for e in edits]
        no, bad = conf.INCOMPLETE, conf.FAIL
        cases = []
        for e in ("held", "released"):
            cases += [(bad, e, dict(len=n)) for n in (0, 1, 135, 137)]
            cases += [(no, e, dict(len=n)) for n in (None, "136", True)]
            cases += [(bad, e, dict(sha256="0" * 64)), (no, e, dict(sha256=None)),
                      (no, e, dict(sha256="0" * 63)), (bad, e, dict(sha256=None, len=1)),
                      (bad, e, dict(sha256="0" * 64, len=None))]
        cases += [(bad, "forwarded", dict(len=1471)), (no, "forwarded", dict(len=None))]
        for fixture, program in (("report", "hint-report"), ("no-hint-control", "hint-control")):
            i = instance("V2-09", "S1", "none", fixture)
            for want, event, values in cases:
                with self.subTest((fixture, event, values)):
                    self.expect(want, i, note(event, **values), program)
            for want, edit in (
                    (bad, both(note("held", len=1), note("released", len=1))),
                    (bad, both(note("held", len=1), note("released", len=None))),
                    (no, both(note("held", sha256=None), note("released", sha256=None))),
                    (no, both(note("held", sha256="0" * 64), note("released", sha256="0" * 64)))):
                self.expect(want, i, edit, program)

    def test_an_input_is_shown_whole(self):
        """Every input of every entry point, cut at its header, at its last
        byte or on one side: missing, never whole and never wrong. A declared
        extension is part of the record."""
        run, found, sizes = conf.Run(self.tmp, MANIFEST), {}, {}
        for i in MANIFEST["instances"]:
            if i["program"] == "fixtures" and i["expect"].get("return") == -1:
                continue
            h = self.ev.hosts[i["program"]]
            for n, r in enumerate(h.records):
                if r["record"] in ("call", "create") and (
                        conf.key_of(r) == conf.key_of(i)
                        or r["case"] == "setup" and i["program"] != "fixtures"):
                    for k, x in enumerate(r["inputs"]):
                        if x["view"] == "slot":
                            found.setdefault((r["api"], x["name"]), (i, n, k))
        self.assertEqual(set(found), {(a, n) for a, names in conf.INPUTS.items() for n in names})
        for (api, name), (i, n, k) in found.items():
            r = self.ev.hosts[i["program"]].records[n]

            def graded(**kw):
                inputs = copy.deepcopy(r["inputs"])
                inputs[k].update(kw)
                return self.damaged(run, i, n, "inputs",
                                    [{a: b for a, b in x.items() if b is not None}
                                     for x in inputs])
            raw = r["inputs"][k]["before"]
            size = r["inputs"][k]["declared"]
            self.assertEqual(len(raw), 2 * size)
            sizes[api, name] = size
            head, last = raw[:32], raw[:-2]
            longer = (size + 8).to_bytes(4, "little").hex() + raw[8:]
            changed = head[:-2] + "%02x" % (int(head[-2:], 16) ^ 1)
            with self.subTest((api, name)):
                for cut in (head, last):
                    for sides in (("before", "after"), ("before",), ("after",)):
                        self.assertEqual(graded(**{s: cut for s in sides}), conf.INCOMPLETE,
                                         (len(cut), sides))
                for side in ("before", "after"):
                    self.assertEqual(graded(**{side: None}), conf.INCOMPLETE, side)
                self.assertEqual(graded(before=head, after=changed), conf.FAIL)
                self.assertEqual(graded(before=head, after=head, declared=size + 8), conf.FAIL)
                self.assertEqual(graded(before=longer, after=longer, declared=size + 8),
                                 conf.INCOMPLETE)
                whole = longer + "00" * 8
                self.assertEqual(graded(before=whole[:-2], after=whole[:-2], declared=size + 8),
                                 conf.INCOMPLETE)
                if api not in (UPDATE, HINT):  # their clauses fix the size themselves
                    self.assertEqual(graded(before=whole, after=whole, declared=size + 8),
                                     conf.PASS)
                small = (size - 1).to_bytes(4, "little").hex() + raw[8:]
                self.assertEqual(graded(before=small, after=small, declared=size - 1), conf.FAIL)
            self.ev.restore(i["program"])
            run.programs[i["program"]] = run.program(i["program"])
        self.assertEqual(sizes, conf.KNOWN)

    def test_a_cut_input_never_hides_what_it_shows(self):
        def cut(r, n, at, **kw):
            x = r["inputs"][n]
            x.update(before=x["before"][:2 * at], after=x["after"][:2 * at], **kw)

        def base_read(h):
            return calls(h, READ, disposition=1)[0]

        def other_path(h):
            given(base_read(h), 0, "rx1", path=9)
            cut(base_read(h), 0, 103)

        def wrong_elsewhere(h):
            cut(base_read(h), 0, 16)
            poke(after(h, calls(h, READ, disposition=2)[0], api=STATUS)["out"], "status2", tier=1)
        for case, tier, fixture in POSITIVES:
            i = instance(case, "S1", tier, fixture)
            self.expect(conf.FAIL, i, other_path, text="another source, size or path")
            self.expect(conf.FAIL, i, wrong_elsewhere)

        def cut_event(actual_u, at=63):
            def edit(h):
                e = after(h, calls(h, POLL, kind=1, event_flags=32 | conf.EV_PROBE)[1], api=EVENT)
                event_word(e, actual_u=actual_u)
                cut(e, 0, at)
            return edit
        i = instance("V2-09", "S1", "none", "report")
        for at in (63, 32):  # the last byte; everything behind the handle
            self.expect(conf.INCOMPLETE, i, cut_event(1472, at),
                        text="the Sent of the search request is not shown whole")
        self.expect(conf.FAIL, i, cut_event(1471), text="has reports")

    # ------------------------------------------- the inputs of accepted calls

    HEADER = [(4, 999, "abi_version"), (8, 1, "flags"), (12, 1, "header_reserved")]
    PATH = [(16, 0, "path 0"), (24, 0, "profile 0"), (32, 0, "hard_u"), (32, 65508, "hard_u"),
            (36, 21, "ip_header"), (36, 16, "ip_header"), (44, 5, "family")]
    # {(input, version of its call): [(offset, value, what the reason names)]}
    BODY = {
        ("config", 1): [(56, 1, "reserved"), (60, 1, "reserved"), (16, 3, "policy"),
                        (20, 5, "family")],
        ("config", 2): [(108, 1, "reserved"), (116, 1, "reserved"), (104, 2, "hint_features")],
        ("path", 0): [(48, 1, "reserved"), (52, 1, "reserved"), (40, 32, "qualification")] + PATH,
        ("update", 1): [(40, 1, "reserved"), (44, 1, "reserved"), (16, 5, "mask"),
                        (16, 0, "padding_mtu"), (24, 9, "keepalive"), (28, 9, "keepalive")],
        ("update", 2): [(68, 1, "reserved"), (76, 1, "reserved"), (16, 9, "mask")],
        ("hint", 0): [(80, 1, "reserved"), (92, 1, "reserved"), (76, 3, "quote_flags")],
        ("inner", 0): [(40, 1, "reserved"), (60, 1, "reserved"), (36, 5, "address_flags"),
                       (36, 0, "ipv4"), (20, 1, "ipv6")],
        ("limits", 0): [(28, 1, "reserved")] + [
            (at, v, name) for at, name in ((16, "transport_u"), (20, "control_u"),
                                           (24, "candidate_u")) for v in (0, 65508)],
        ("event", 0): [(16, 0, "kind"), (16, 7, "kind"), (20, 1, "code"), (60, 1, "limit_u"),
                       (24, 0, "handle")],
        ("rx", 0): [(16, 999, "path_size"), (20, 999, "path_version"), (24, 1, "path_flags"),
                    (28, 1, "path_header_reserved"), (64, 1, "path_reserved"),
                    (68, 1, "path_reserved"), (56, 63, "qualification"),
                    (100, 4, "receive_flags"), (72, 5, "source_family"), (76, 0, "source_port"),
                    (76, 65536 + OUTER_B[1], "source_port"), (84, 1, "source_address")] + [
                        (at + 16, v, name) for at, v, name in PATH],
    }

    def accepted_inputs(self):
        """{(call, input): (instance, record, input's place)} of one accepted
        call each."""
        found = {}
        for i in MANIFEST["instances"]:
            for n, r in enumerate(self.ev.hosts[i["program"]].records):
                if r["record"] in ("call", "create") and (r["return"] or 0) >= 0 and (
                        conf.key_of(r) == conf.key_of(i)
                        or r["case"] == "setup" and i["program"] != "fixtures"):
                    for k, x in enumerate(r["inputs"]):
                        found.setdefault((r["api"], x["name"]), (i, n, k))
        self.assertEqual(set(found), {(a, n) for a, names in conf.INPUTS.items() for n in names})
        return found

    def test_an_accepted_input_obeys_its_record(self):
        """Section 13.4's record and value rules, one at a time on one
        accepted call of every kind: what is shown contradicts even when the
        rest of the record is not, and what is not shown never does."""
        run = conf.Run(self.tmp, MANIFEST)
        for (api, name), (i, n, k) in self.accepted_inputs().items():
            r = self.ev.hosts[i["program"]].records[n]
            size = r["inputs"][k]["declared"]
            version = r["api_version"]

            def graded(change):
                x = copy.deepcopy(r)
                change(x)
                return self.judged(run, i, n, "inputs", x["inputs"])
            rows = self.BODY.get((name, version), self.BODY.get((name, 0)))
            for at, value, field in self.HEADER + rows:
                old = struct.unpack_from("<I", bytes.fromhex(r["inputs"][k]["before"]), at)[0]
                if value == old:
                    continue
                with self.subTest((api, name, at, value)):
                    status, why = graded(lambda x: word(x, name, at, value))
                    self.assertEqual(status, conf.FAIL)
                    self.assertTrue([w for w in why if "input %s" % name in w and field in w], why)
                    # Eight-byte fields, and rules that need a later field.
                    if at + 8 <= size and field not in ("path 0", "profile 0", "handle", "ipv6",
                                                        "padding_mtu"):
                        status, why = graded(lambda x: (word(x, name, at, value),
                                                        short(x, name, at + 4)))
                        self.assertEqual(status, conf.FAIL, why)
                    status, why = graded(lambda x: (word(x, name, at, value), short(x, name, at)))
                    self.assertEqual(status, conf.INCOMPLETE, why)
            with self.subTest((api, name, "extension")):
                if name not in ("hint", "update"):  # their clauses fix the size themselves
                    self.assertEqual(graded(lambda x: extended(x, name, bytes(4)))[0], conf.PASS)
                for tail in (b"\1\0\0\0", b"\0\0\0\1"):
                    status, why = graded(lambda x: extended(x, name, tail))
                    self.assertEqual(status, conf.FAIL)
                    self.assertTrue([w for w in why if "extension" in w], why)
                status, why = graded(lambda x: (extended(x, name, b"\1\0\0\0"),
                                                short(x, name, size + 1)))
                self.assertEqual(status, conf.FAIL, why)
            for align in (1, 2, 3):
                with self.subTest((api, name, "alignment", align)):
                    status, why = graded(lambda x: input_at(x, name).update(align=align))
                    self.assertEqual(status, conf.FAIL)
                    self.assertTrue([w for w in why if "misaligned" in w], why)
            self.ev.restore(i["program"])
            run.programs[i["program"]] = run.program(i["program"])

    # What every record says at one place: {offset: (value, its name)}. The ABI
    # number is the record's own; a reception holds a path record at 16.
    FIXED = {8: (0, "flags"), 12: (0, "header_reserved")}
    ABI = {("config", 2): 2, ("update", 2): 2, ("hint", 2): 2}
    NESTED = {16: (56, "path_size"), 20: (1, "path_version"), 24: (0, "path_flags"),
              28: (0, "path_header_reserved")}

    def test_a_fixed_word_cut_short_contradicts_with_what_it_shows(self):
        """Each fixed word of every accepted input, one to three of its bytes
        shown: alike they are missing evidence, one other byte is enough to
        contradict, the last shown one alone included."""
        run = conf.Run(self.tmp, MANIFEST)
        for (api, name), (i, n, k) in self.accepted_inputs().items():
            r = self.ev.hosts[i["program"]].records[n]
            raw = bytes.fromhex(r["inputs"][k]["before"])

            def graded(change):
                x = copy.deepcopy(r)
                change(x)
                return self.judged(run, i, n, "inputs", x["inputs"])
            words = {4: (self.ABI.get((name, r["api_version"]), 1), "abi_version")}
            words.update(self.FIXED)
            words.update(self.NESTED if name == "rx" else {})
            for at, (value, field) in words.items():
                self.assertEqual(raw[at:at + 4], value.to_bytes(4, "little"), (api, name, field))
                for shown in (1, 2, 3):
                    with self.subTest((api, name, field, shown)):
                        status, why = graded(lambda x: cut_in_word(x, name, at, shown))
                        self.assertEqual(status, conf.INCOMPLETE, why)
                        self.assertFalse([w for w in why if "was taken" in w], why)
                    for wrong in range(shown):
                        with self.subTest((api, name, field, shown, wrong)):
                            status, why = graded(lambda x: cut_in_word(x, name, at, shown, wrong))
                            self.assertEqual(status, conf.FAIL, why)
                            self.assertTrue([w for w in why if "input %s was taken with %s" % (
                                name, field) in w], why)
                for side, other in (("before", "after"), ("after", "before")):
                    with self.subTest((api, name, field, "only " + side)):
                        def one_side(x, wrong):
                            cut_in_word(x, name, at, 1, wrong)
                            input_at(x, name).pop(other)
                        self.assertEqual(graded(lambda x: one_side(x, None))[0], conf.INCOMPLETE)
                        self.assertEqual(graded(lambda x: one_side(x, 0))[0], conf.FAIL)
            self.ev.restore(i["program"])
            run.programs[i["program"]] = run.program(i["program"])

    # What an accepted input may hold in one word, as the library checks it:
    # {(input, version of its call): [(offset, its name, [(what is shown of a
    # value, is some legal value like it?)])]}. The numbers are written out.
    U = [(b"\0", True), (b"\0\0", False), (b"\0\0\0", False), (b"\1\0\0", True),
         (b"\xe3\xff", True), (b"\xe3\xff\0", True), (b"\xe4\xff", False),
         (b"\xe4\xff\0", False), (b"\xe4", True), (b"\xb0\4\1", False), (b"\xb0\4", True)]
    FAMILY = [(b"\4", True), (b"\6\0", True), (b"\5", False), (b"\4\1", False),
              (b"\4\0\1", False)]
    PORT = [(b"\0", True), (b"\0\0", False), (b"\0\0\0", False), (b"\1\0\0", True),
            (b"\xff\xff", True), (b"\xff\xff\0", True), (b"\1\0\1", False)]

    @staticmethod
    def bits(known):
        """Of a word of flags: the first unknown bit, one in each later byte,
        and every known bit."""
        return [(bytes([known]), True), (bytes([known, 0]), True), (bytes([known, 0, 0]), True),
                (bytes([known + 1]), False), (b"\0\1", False), (b"\0\0\x80", False),
                (bytes([known, 0, 1]), False)]

    def words(self):
        path = [(32, "hard_u", self.U),
                (36, "ip_header", [(b"\x14", True), (b"\x3c\0", True), (b"\x15", False),
                                   (b"\x10", True), (b"\x10\0", False), (b"\x28\5", False),
                                   (b"\x14\0\1", False)]),
                (40, "qualification", self.bits(31)), (44, "family", self.FAMILY)]
        zero = [(b"\0", True), (b"\0\0\0", True), (b"\7", False), (b"\0\1", False),
                (b"\0\0\1", False)]
        return {
            ("config", 1): [(16, "policy", [(b"\2", True), (b"\3", False), (b"\1\1", False),
                                            (b"\0\0\1", False)]), (20, "family", self.FAMILY)],
            ("config", 2): [(104, "hint_features", self.bits(1))],
            ("path", 0): path,
            ("update", 1): [(16, "mask", self.bits(3)), (24, "keepalive_low", zero)],
            ("update", 2): [(16, "mask", self.bits(7))],
            ("hint", 0): [(76, "quote_flags", self.bits(1))],
            ("inner", 0): [(36, "address_flags", self.bits(3)[1:]), (36, "ipv4", [(b"\2", False)])],
            ("limits", 0): [(16, "transport_u", self.U), (20, "control_u", self.U),
                            (24, "candidate_u", self.U)],
            ("event", 0): [(16, "kind", [(b"\0", False), (b"\7", False), (b"\1\1", False),
                                         (b"\1\0\1", False), (b"\1\0\0", True)]),
                           (20, "code", zero), (60, "limit_u", zero)],
            ("rx", 0): [(at + 16, name, rows) for at, name, rows in path] + [
                (72, "source_family", [(b"\4", True), (b"\6", False), (b"\4\0\1", False)]),
                (76, "source_port", self.PORT), (100, "receive_flags", self.bits(3))],
        }

    def test_a_value_cut_short_contradicts_when_no_legal_one_begins_so(self):
        """The bit masks and value ranges the library checks, with one to
        three bytes of a word shown. A part that a legal value has too is
        missing evidence; of the last of an accepted read's own facts, the
        receipt itself may say more."""
        run = conf.Run(self.tmp, MANIFEST)
        for (api, name), (i, n, k) in self.accepted_inputs().items():
            r = self.ev.hosts[i["program"]].records[n]
            rows = self.words().get((name, r["api_version"]), self.words().get((name, 0)))
            raw = bytes.fromhex(r["inputs"][k]["before"])
            for at, field, cases in rows:
                for part, legal in cases:
                    x = copy.deepcopy(r)
                    e = input_at(x, name)
                    e["before"] = e["after"] = (raw[:at] + part).hex()
                    with self.subTest((api, name, field, part)):
                        status, why = self.judged(run, i, n, "inputs", x["inputs"])
                        why = [w for w in why if "input %s was taken with" % name in w]
                        self.assertEqual([w for w in why if field in w] != [], not legal, why)
                        self.assertEqual(status == conf.FAIL or legal, True, status)
                        if part == raw[at:at + len(part)]:
                            self.assertEqual(status, conf.INCOMPLETE)
            self.ev.restore(i["program"])
            run.programs[i["program"]] = run.program(i["program"])

    def test_a_cap_cut_short_against_the_output_it_let_out(self):
        """The Base request of 1200 bytes and its call's own candidate cap:
        open while a cap of 1200 to 65507 begins with the shown bytes."""
        def request(h):
            return calls(h, POLL, kind=1, event_flags=32 | conf.EV_SECONDARY | conf.EV_PROBE)[0]

        def cap(part, at=CANDIDATE):
            def edit(h):
                x = input_at(request(h), "limits")
                x["before"] = x["after"] = x["before"][:2 * at] + part.hex()
            return edit
        text = "an output of U 1200 over its call's candidate_u"
        for case, tier, fixture in POSITIVES:
            i = instance(case, "S1", tier, fixture)
            for part in (b"\xb0", b"\xb0\4", b"\xb0\4\0", b"\xaf", b"\0", b"\0\5", b"\1\xff\0"):
                with self.subTest((case, fixture, part)):
                    self.expect(conf.INCOMPLETE, i, cap(part), unsaid="an output of U")
            for part in (b"\xaf\4", b"\xaf\4\0", b"\1\0", b"\xff\0\0", b"\xff\3"):
                with self.subTest((case, fixture, part)):
                    self.expect(conf.FAIL, i, cap(part), text=text)
            # Another class's cap says nothing of this output.
            self.expect(conf.INCOMPLETE, i, cap(b"\1", CONTROL), unsaid="an output of U")

    def test_what_the_first_bytes_of_a_value_may_still_become(self):
        """The shared rule against a count of every two-byte value."""
        for legal in ((), (0,), (1, 2), range(1, 300), (0x0100, 0x0203), range(255, 257)):
            for n in range(65536):
                raw = bytes((n & 255, n >> 8))
                self.assertIs(conf.allowed(raw, 2, legal), n in tuple(legal)
                              if len(legal) < 9 else 1 <= n < 300)
            for low in range(256):
                like = [n for n in range(65536) if n % 256 == low and n in legal]
                self.assertIs(conf.allowed(bytes((low,)), 2, legal), None if like else False)
            self.assertIsNone(conf.allowed(b"", 2, legal))
        # A rule asks for several: one that fails decides, else an open one.
        for allows, whole, names in (((True, True), True, []), ((True, None), False, []),
                                     ((None, False), True, ["it"]), ((False, None), True, ["it"])):
            found = conf.Rules()
            found.rule("C2", -3, "it", lambda: conf.broken(*allows))
            self.assertEqual((found.whole, found.names), (whole, names), allows)

    def test_the_handle_of_an_event(self):
        """Zero with the last kind and only there, also when it is cut."""
        at = conf.RECORDS["event1"]["fields"]["handle"][0]
        for kind, handle, shown, want in (
                (6, 5, 8, "handle 5"), (6, 5, 1, "handle beginning 05"),
                (6, 1 << 16, 3, "handle beginning 000001"), (6, 1 << 16, 2, None),
                (6, 0, 8, None), (5, 0, 8, "handle 0"), (5, 0, 7, None), (5, 5, 1, None)):
            raw = conf.pack("event1", kind=kind, handle=handle)[:at + shown].hex()
            x = {"name": "event", "declared": 64, "align": 0, "before": raw, "after": raw}
            with self.subTest((kind, handle, shown)):
                self.assertEqual([w.replace("with ", "") for w in conf.input_faults(
                    conf.API % ("event", 1), 0, "event", x)], [want] if want else [])

    def test_the_size_a_record_gives_itself(self):
        """Its first word, against the size the driver noted and, whether or
        not it did, against the sizes the library takes: from the known
        record to 1024 bytes. Of a size cut short, only one that no hidden
        byte could make a permitted one contradicts."""
        run = conf.Run(self.tmp, MANIFEST)
        for (api, name), (i, n, k) in self.accepted_inputs().items():
            r = self.ev.hosts[i["program"]].records[n]
            size = r["inputs"][k]["declared"]

            def graded(own, shown=None, **noted):
                x = copy.deepcopy(r)
                e = input_at(x, name)
                raw = own.to_bytes(4, "little") + bytes.fromhex(e["before"])[4:]
                e["before"] = e["after"] = raw[:shown].hex()
                e.update(noted)
                if None in noted.values():
                    e.pop("declared")
                return self.judged(run, i, n, "inputs", x["inputs"])
            no, bad = conf.INCOMPLETE, conf.FAIL
            noted, other, taken = {}, "declares another size", "was taken at"
            unnoted = {"declared": None}
            for want, text, case in (
                    [(no, "", (size, k, noted)) for k in (1, 2, 3)]
                    + [(bad, other, (size ^ 2 << 8 * b, k, noted)) for k in (1, 2, 3)
                       for b in range(k)]
                    + [(no, "", (size, k, unnoted)) for k in (1, 2, 3, None)]
                    + [(no, "", (size, None, {"declared": x})) for x in ("104", True, 104.0)]
                    + [(bad, taken, (x, None, unnoted)) for x in (0, 8, size - 1, 1025, 1 << 24)]
                    + [(no, "", (8, 1, unnoted)), (no, "", (0x200, 2, unnoted)),
                       (no, "", (0x400, 2, unnoted)), (no, "", (0x200, 3, unnoted)),
                       (bad, taken, (0x401, 2, unnoted)), (bad, taken, (8, 2, unnoted)),
                       (bad, taken, (8, 3, unnoted)), (bad, taken, (0x10000 + size, 3, unnoted))]):
                with self.subTest((api, name, want, case)):
                    status, why = graded(case[0], case[1], **case[2])
                    self.assertEqual(status, want, why)
                    self.assertTrue(not text or [w for w in why if "input %s %s" % (
                        name, text) in w], why)
            with self.subTest((api, name, "an extension of zeros")):
                def longer(x):
                    extended(x, name, bytes(8))
                x = copy.deepcopy(r)
                longer(x)
                if name not in ("hint", "update"):  # their clauses fix the size themselves
                    self.assertEqual(self.judged(run, i, n, "inputs", x["inputs"])[0], conf.PASS)
                input_at(x, name).pop("declared")
                self.assertEqual(self.judged(run, i, n, "inputs", x["inputs"])[0], no)
            self.ev.restore(i["program"])
            run.programs[i["program"]] = run.program(i["program"])

    def test_a_cut_word_of_the_base_read(self):
        """In the clause that rests on that read, and beside another gap."""
        def base_read(h):
            return calls(h, READ, disposition=1)[0]

        def elsewhere(h):
            self.unread(calls(h, POLL, kind=0)[-1])
        for case, tier, fixture in POSITIVES:
            i = instance(case, "S1", tier, fixture)
            for at, field in ((4, "abi_version"), (8, "flags"), (16, "path_size"),
                              (20, "path_version"), (24, "path_flags")):
                self.pairs(i, (field, lambda h: short(base_read(h), "rx", at + 1),
                               lambda h: word(base_read(h), "rx", at, 2),
                               "was taken with " + field))
                with self.subTest((conf.name_of(conf.key_of(i)), field, "beside another gap")):
                    self.expect(conf.FAIL, i, lambda h: (
                        cut_in_word(base_read(h), "rx", at, 1, 0), elsewhere(h)),
                        text="was taken with " + field)
            self.pairs(i, ("size", lambda h: input_at(base_read(h), "rx").pop("declared"),
                           lambda h: (word(base_read(h), "rx", 0, 8), input_at(
                               base_read(h), "rx").update(declared=8)), "was taken at 8 bytes"))

    def test_a_refusal_proves_no_more_of_a_cut_word(self):
        """The same order of checks for a word that is not shown whole and
        for a size only the record itself gives."""
        def faults(version, ret, change):
            r = next(copy.deepcopy(x) for h in self.ev.hosts.values() for x in h.records
                     if x["record"] == "call" and x["api"] == conf.API % ("read", version)
                     and x["return"] >= 0)
            r["return"] = ret
            change(r)
            j = conf.Judge()
            conf.check_inputs(j, r)
            self.assertTrue(j.missing)
            return bool(j.fails)

        def cut(at, wrong=0):
            return lambda r: cut_in_word(r, "rx", at, 1, wrong)

        def small(name, noted):
            def change(r):
                x = input_at(r, name)
                x["before"] = x["after"] = "08000000" + x["before"][8:]
                x.pop("declared")
                x.update(noted)
            return change
        first, all_ = (-1, -2), (0, 1, -3, -7, -8, -12)
        for version, change, proven, silent in (
                (2, cut(4), all_, first), (1, cut(4), all_, first),
                (2, cut(8), all_, first), (1, cut(8), all_, first),
                (2, cut(16), (0, -2, -3, -7), (-1,)), (1, cut(16), (0, -7), (-1, -2, -3)),
                (2, cut(20), (0, -3, -7), first), (1, cut(20), (0, -7), (-1, -2, -3)),
                (2, cut(24), (0, -3, -7), first), (1, cut(24), (0, -7), (-1, -2, -3)),
                (2, small("limits", {}), (0, -2, -3, -7), (-1,)),
                (1, small("limits", {}), (0, -3, -7), first),
                (1, small("rx", {}), (0, -3, -7), first),
                (2, cut(4, None), (), (0, -1, -2, -3, -7))):
            for ret in proven + silent:
                with self.subTest((version, proven, ret)):
                    self.assertEqual(faults(version, ret, change), ret in proven)
        # A size the driver itself noted stays a fault of any call that was
        # not refused for its memory.
        for version, ret, want in ((1, -2, True), (1, -3, True), (2, -2, True), (2, -1, False)):
            with self.subTest((version, ret, "a noted size")):
                self.assertEqual(faults(version, ret, lambda r: (
                    small("limits", {"declared": 8})(r), r.pop("src"))), want)

    def test_the_fields_of_one_event_kind(self):
        """The event record's unused fields are zero, each kind its own."""
        i = instance("V2-01", "S2")
        for at, value, field in ((20, 1, "code"), (32, 5, "accepted"), (56, 5, "actual_u"),
                                 (60, 5, "limit_u")):
            for n, name in enumerate(("WouldBlock", "Writable")):
                with self.subTest((name, field)):
                    self.expect(conf.FAIL, i, lambda h: word(
                        of(h, "V2-01", "S2", api="event")[n], "event", at, value), text=field)

    def test_a_refusal_proves_only_the_rules_before_it(self):
        """The order of section 13.4: a memory refusal says nothing of the
        records, a record refusal nothing of the values, and a version 1
        value refusal nothing of the bodies it did not come to."""
        def faults(op, version, ret, name, *change):
            r = next(copy.deepcopy(x) for h in self.ev.hosts.values() for x in h.records
                     if x["record"] == "call" and x["api"] == conf.API % (op, version)
                     and x["return"] >= 0)
            r["return"] = ret
            for at, value in change:
                word(r, name, at, value)
            j = conf.Judge()
            conf.check_inputs(j, r)
            self.assertFalse(j.missing)
            return bool(j.fails)
        abi, size, reserved, bits, value = (4, 9), (16, 60), (64, 1), (100, 4), (72, 5)
        for version, change, proven, silent in (
                (2, abi, (0, 1, -3, -7, -8, -12), (-1, -2)),
                (1, abi, (0, 1, -3, -7, -8, -12), (-1, -2)),
                (2, size, (0, -2, -3, -7), (-1,)), (1, size, (0, -7), (-1, -2, -3)),
                (2, reserved, (0, -3, -7), (-1, -2)), (1, reserved, (0, -7), (-1, -2, -3)),
                (2, bits, (0, -3, -7), (-1, -2)), (1, bits, (0, -7), (-1, -2, -3)),
                (2, value, (0, 1, -7, -8, -14), (-1, -2, -3)),
                (1, value, (0, 1, -7, -8, -14), (-1, -2, -3))):
            for ret in proven + silent:
                with self.subTest((version, change, ret)):
                    self.assertEqual(faults("read", version, ret, "rx", change), ret in proven)
        for ret in (0, 1, -7, -8):
            self.assertTrue(faults("poll", 2, ret, "limits", (CONTROL, 0)), ret)
        for ret in (-1, -2, -3):
            self.assertFalse(faults("poll", 2, ret, "limits", (CONTROL, 0)), ret)

    # ------------------------------------------------- what a receipt rests on

    def receipts(self):
        """[(instance, name, the read's selector, is it a claimed receipt)]:
        a clause rests on the endpoint's held answer and on every secondary
        reply, a late one and the setup's included."""
        out = []
        for case, tier, fixture in POSITIVES:
            for name, disposition in (("readiness", 2), ("Base", 1)):
                out.append((instance(case, "S1", tier, fixture), name,
                            lambda h, d=disposition: calls(h, READ, disposition=d)[0], True))
        for fixture in ("report", "no-hint-control"):
            out.append((instance("V2-09", "S1", "none", fixture), "held answer", held_answer, True))
        out += [(instance("V2-12", "S1", "R"), "old acknowledgement",
                 lambda h: of(h, "V2-12", "S1", "R", api="read")[0], True),
                (instance("V2-08", "S3", "R"), "readiness before the update",
                 lambda h: calls(h, READ, disposition=2)[0], True),
                (instance("V2-08", "S1", "I"), "readiness after the update",
                 lambda h: calls(h, READ, disposition=2)[-1], True)]
        out += [(instance("V2-03", "S1"), "version %d" % (n + 1),
                 lambda h, n=n: of(h, "V2-03", "S1", api="read")[n], False) for n in (0, 1)]
        return out + [(instance("V2-01", "S1"), "endpoint reply",
                       lambda h: next(r for r in h.records if r.get("api") == READ), False)]

    def test_a_receipt_is_of_the_path_and_socket_in_use(self):
        """Every fact of the reception, alone, against the path the context
        was given, the peer and the datagram itself."""
        text = "another source, size or path"
        wrong = [("path", 9), ("path", 0), ("profile", 999), ("hard_u", 1400), ("ip_header", 24),
                 ("qualification", 15), ("family", 6), ("source_family", 6),
                 ("source_port", OUTER_B[1] + 1), ("source", 0x0102F10A), ("source_tail", 1),
                 ("receive_flags", 2)]
        for i, name, pick, claimed in self.receipts():
            for field, value in wrong + [("receive_flags", 1)] * claimed:
                if field == "path" and value == 9 and not claimed:
                    continue  # a newer token than the context's is a candidate, not a fault
                with self.subTest((conf.name_of(conf.key_of(i)), name, field, value)):
                    self.expect(conf.FAIL, i, lambda h: word(pick(h), "rx", RX[field], value),
                                text=text)
                    if RX[field] < 96:
                        self.expect(conf.FAIL, i, lambda h: (
                            word(pick(h), "rx", RX[field], value),
                            short(pick(h), "rx", RX[field] + 8 - 4 * (RX[field] >= 48))), text=text)
            for more in (1, -1):
                with self.subTest((conf.name_of(conf.key_of(i)), name, "original", more)):
                    self.expect(conf.FAIL, i, lambda h: word(
                        pick(h), "rx", RX["original_u"], pick(h)["src"]["len"] + more), text=text)
            for field, at, value in (("profile", 24, 2), ("hard_u", 32, 1400),
                                     ("ip_header", 36, 24), ("qualification", 40, 15)):
                with self.subTest((conf.name_of(conf.key_of(i)), name, "created with", field)):
                    self.expect(conf.FAIL, i, lambda h: word(
                        next(r for r in h.records if r["record"] == "create"), "path", at, value),
                        text=text)

    def test_a_receipts_result_is_of_the_path_in_use(self):
        """Every result of a run may agree on a path its context never had."""
        def renamed(**kw):
            def edit(h):
                for r in h.records:
                    for x in (r, r.get("probe") or {}):
                        out = x.get("out")
                        if isinstance(out, dict) and out.get("name") in ("result2", "status2"):
                            poke(out, out["name"], **kw)
                    if r.get("api") == EVENT:
                        event_word(r, **kw)
            return edit
        for i, name, _, claimed in self.receipts():
            for field in ("path", "profile") if claimed else ():
                with self.subTest((conf.name_of(conf.key_of(i)), name, field)):
                    self.expect(conf.FAIL, i, renamed(**{field: 9}),
                                text="the read's result is not of the path in use")

    def test_the_held_answer_was_accepted(self):
        """No output is what a retired or a forged datagram gives as well."""
        for fixture in ("report", "no-hint-control"):
            for flags in (0, 1, 2, 16):
                with self.subTest((fixture, flags)):
                    self.expect(conf.FAIL, instance("V2-09", "S1", "none", fixture),
                                lambda h: poke(held_answer(h)["out"], "result2",
                                               event_flags=flags), text="the answer gave")

    def test_input_that_counts_for_nothing_stays_legitimate(self):
        """A retired, a stale and a foreign datagram the library dropped."""
        def dropped(field, value):
            def edit(h):
                made = next(r for r in h.records if r["record"] == "create")
                x = copy.deepcopy(calls(h, READ, disposition=2)[0])
                x.update({k: made[k] for k in ("t", "wall", "now")})
                raw = "07" * x["src"]["len"]
                x["src"]["bytes"] = raw
                word(x, "rx", RX[field], value)
                poke(x["out"], "result2", event_flags=0, disposition=0)
                behind(h, made, x)
            return edit
        for case, tier, fixture in POSITIVES:
            for field, value in (("receive_flags", 2), ("source_port", 9), ("path", 9)):
                with self.subTest((case, fixture, field)):
                    self.expect(conf.PASS, instance(case, "S1", tier, fixture),
                                dropped(field, value))
            # What the call checks before it drops anything still holds.
            self.expect(conf.FAIL, instance(case, "S1", tier, fixture),
                        dropped("source_family", 6), text="source_family 6")

    def test_an_accepted_datagram_may_be_cut_short_by_the_socket(self):
        """Only a claimed receipt needs the whole datagram."""
        text = "another source, size or path"
        for i, name, pick, claimed in self.receipts():
            if claimed:
                continue

            def cut(h, more):
                word(pick(h), "rx", RX["receive_flags"], 1)
                if more:
                    word(pick(h), "rx", RX["original_u"], pick(h)["src"]["len"] + more)
            with self.subTest((conf.name_of(conf.key_of(i)), name)):
                for more in (0, 40):
                    self.expect(conf.PASS, i, lambda h: cut(h, more))
                self.expect(conf.FAIL, i, lambda h: cut(h, -1), text=text)

    def test_a_receipt_needs_the_path_of_its_context(self):
        for i, name, pick, _ in self.receipts():
            def edit(h):
                subject = pick(h)["subject"]
                short(next(r for r in h.records if r["record"] == "create"
                           and r["subject"] == subject), "path", 40)
            with self.subTest((conf.name_of(conf.key_of(i)), name)):
                self.expect(conf.INCOMPLETE, i, edit, text="the path of its context is not shown")

    def test_a_path_or_profile_change_moves_what_a_receipt_needs(self):
        """The facts follow the accepted calls, not the creation alone."""
        i = instance("V2-07", "S1", "R", "tunnel_host")

        def program(change, **state):
            h = Host(i["program"], "R")
            h.create(config(2), credential=cred())
            change(h)
            h.state.update(state, scope_asserted=1, outcome=0)
            silent_e(h)
            ready(h, "R")
            base(h, "R", 2)
            return h.end()

        def new_path(h):
            h.call("path", 1, 0, [rec("path", path(5, hard_u=1452))])

        def new_profile(h):
            h.call("update", 1, 0, [rec("update", conf.pack("update1", mask=1, padding_mtu=1400,
                                                           new_profile=9))])

        def adopted(flags):
            def change(h):
                h.receive(116, event_flags=flags, path=7,
                          inputs=[rec("rx", rx(116, 7)), LIMITS])
            return change

        def facts(**kw):
            """The driver's own facts of the later receptions."""
            def edit(h):
                for r in calls(h, READ, disposition=1) + calls(h, READ, disposition=2):
                    for k, v in kw.items():
                        word(r, "rx", RX[k], v)
            return edit
        same = facts()
        cases = [
            (conf.PASS, new_path, dict(path=5), facts(hard_u=1452)),
            (conf.FAIL, new_path, dict(path=5), same),  # the old path's size
            (conf.FAIL, new_path, dict(path=5), facts(hard_u=1452, path=1)),
            (conf.FAIL, lambda h: None, dict(path=5), same),  # never told
            (conf.PASS, new_profile, dict(profile=9), same),
            (conf.FAIL, new_profile, dict(profile=9), facts(profile=1)),
            (conf.FAIL, lambda h: None, dict(profile=9), same),
            (conf.PASS, adopted(7), dict(path=7), same),
            (conf.FAIL, adopted(3), dict(path=7), same)]  # a candidate only
        for n, (want, change, state, edit) in enumerate(cases):
            def replace(h):
                h.__dict__.update(program(change, **state).__dict__)
                edit(h)
            with self.subTest(n):
                self.expect(want, i, replace, text="" if want == conf.PASS
                            else "another source, size or path")

        def refused(h):
            replace_with = program(lambda h: h.call("path", 1, -7, [rec("path", path(5))]))
            h.__dict__.update(replace_with.__dict__)
        self.expect(conf.PASS, i, refused)

    # -------------------------------------------- the ceilings of one call

    def ceilings(self):
        """[(instance, name, the producing call's selector, its class's cap)]."""
        def flags(*names):
            return 32 | sum(names)
        out = []
        for case, tier, fixture in POSITIVES:
            i = instance(case, "S1", tier, fixture)
            out += [(i, "endpoint request",
                     lambda h: calls(h, POLL, kind=1, event_flags=32 | 128)[0], CONTROL),
                    (i, "readiness", lambda h: calls(h, POLL, kind=1, event_flags=flags(
                        conf.EV_SECONDARY, conf.EV_CONTROL))[0], CONTROL),
                    (i, "Base", lambda h: calls(h, POLL, kind=1, event_flags=flags(
                        conf.EV_SECONDARY, conf.EV_PROBE))[0], CANDIDATE)]

        def probe(h, n):
            return calls(h, POLL, kind=1, event_flags=flags(conf.EV_PROBE))[n]
        report, control = [instance("V2-09", "S1", "none", f) for f in ("report",
                                                                        "no-hint-control")]
        out += [(report, "request", lambda h: probe(h, 1), CANDIDATE),
                (report, "replacement", lambda h: probe(h, 2), CANDIDATE),
                (control, "request", lambda h: probe(h, 1), CANDIDATE),
                (instance("V2-13", "S2"), "application write",
                 lambda h: of(h, "V2-13", "S2", api="write")[0], TRANSPORT),
                (instance("V2-02", "S3", "none", "event"), "handshake",
                 lambda h: next(r for r in of(h, "V2-02", "S3", "none", "event", "call")
                                if (conf.body_of(r) or {}).get("kind") == 1), CONTROL)]
        return out + [(instance("V2-03", "S1"), "write through version %d" % (n + 1),
                       lambda h, n=n: of(h, "V2-03", "S1", api="write")[n], TRANSPORT)
                      for n in (0, 1)]

    def test_an_output_keeps_to_its_own_calls_ceiling(self):
        """The whole UDP payload against the cap of its class, of the call
        that produced it: one byte less fails, the exact size passes, and no
        other class's cap counts."""
        for i, name, pick, cap in self.ceilings():
            out = pick(self.ev.hosts[i["program"]])
            u = len(out["dst"]["output"]) // 2
            for value in (u - 1, 1):
                with self.subTest((conf.name_of(conf.key_of(i)), name, value)):
                    self.expect(conf.FAIL, i, lambda h: word(pick(h), "limits", cap, value),
                                text="over its call's")
                    self.expect(conf.FAIL, i, lambda h: (word(pick(h), "limits", cap, value),
                                                         short(pick(h), "limits", cap + 4)),
                                text="over its call's")
            with self.subTest((conf.name_of(conf.key_of(i)), name, "not shown")):
                self.expect(conf.INCOMPLETE, i, lambda h: (word(pick(h), "limits", cap, 1),
                                                           short(pick(h), "limits", cap)))
            with self.subTest((conf.name_of(conf.key_of(i)), name, "legitimate")):
                self.expect(conf.PASS, i, lambda h: word(pick(h), "limits", cap, u))
                for other in {TRANSPORT, CONTROL, CANDIDATE} - {cap}:
                    self.expect(conf.PASS, i, lambda h: word(pick(h), "limits", other, 1))

    def test_a_ceiling_belongs_to_one_call(self):
        """The calls beside the producing one, a call without an output and
        a refused short buffer may have any valid cap."""
        def lowered(pick):
            return lambda h: [word(pick(h), "limits", at, 1)
                              for at in (TRANSPORT, CONTROL, CANDIDATE)]
        i = instance("V2-07", "S1", "R", "tunnel_host")

        def base_request(h):
            return calls(h, POLL, kind=1, event_flags=32 | conf.EV_SECONDARY | conf.EV_PROBE)[0]
        self.expect(conf.PASS, i, lowered(lambda h: after(h, base_request(h), api=POLL)))
        self.expect(conf.PASS, i, lowered(lambda h: calls(h, READ, disposition=1)[0]))
        self.expect(conf.PASS, i, lowered(
            lambda h: [r for r in calls(h, POLL, kind=0) if r["seq"] < base_request(h)["seq"]][-1]))
        self.expect(conf.PASS, instance("V2-13", "S1"), lowered(
            lambda h: of(h, "V2-13", "S1", api="write")[0]))

    def test_the_class_of_an_output(self):
        """A keepalive is transport although it is no application output, and
        every output is of exactly one class."""
        i = instance("V2-07", "S1", "R", "tunnel_host")

        def answered(at, value, u=32, kind=4):
            def edit(h):
                made = next(r for r in h.records if r["record"] == "create")
                x = copy.deepcopy(calls(h, READ, disposition=2)[0])
                x.update({k: made[k] for k in ("t", "wall", "now")})
                x["return"] = 0
                x["src"]["bytes"] = "02" + "07" * (x["src"]["len"] - 1)
                poke(x["out"], "result2", kind=1, handle=9, output_len=u, disposition=0,
                     event_flags=32 | conf.EV_CONTROL | 27, deadline=made["now"] + 9)
                x["dst"].update(output=struct.pack("<I", kind).hex() + "00" * (u - 4))
                word(x, "limits", at, value)
                behind(h, made, x)
            return edit
        self.expect(conf.FAIL, i, answered(TRANSPORT, 31), text="over its call's transport_u")
        self.expect(conf.PASS, i, answered(TRANSPORT, 32))
        self.expect(conf.PASS, i, answered(CONTROL, 1))
        self.expect(conf.PASS, i, answered(TRANSPORT, 1, 92, 2))
        self.expect(conf.FAIL, i, answered(CONTROL, 91, 92, 2), text="over its call's control_u")
        self.expect(conf.FAIL, i, answered(CONTROL, 31, 32, 2), text="over its call's control_u")
        for flags in (32, 32 | conf.EV_PROBE | conf.EV_CONTROL, 32 | conf.EV_PROBE | 256,
                      32 | conf.EV_CONTROL | 256):
            with self.subTest(flags):
                self.expect(conf.FAIL, i, lambda h: poke(calls(
                    h, POLL, kind=1, event_flags=32 | 128)[0]["out"], "result2", event_flags=flags),
                    text="not of one class")

    # ------------------------------- a contradiction beside a missing part

    def test_a_cut_input_still_tells_that_it_changed(self):
        """The driver's own comparison, and the bytes on the two sides, of an
        input that is not shown whole."""
        for case, tier, fixture in POSITIVES:
            i = instance(case, "S1", tier, fixture)

            def base_read(h):
                return calls(h, READ, disposition=1)[0]

            def said(n):
                def edit(h):
                    short(base_read(h), "rx", n)
                    input_at(base_read(h), "rx")["unchanged"] = False
                return edit

            def differs(n):
                def edit(h):
                    short(base_read(h), "rx", n)
                    x = input_at(base_read(h), "rx")
                    x["after"] = x["after"][:-2] + "%02x" % (int(x["after"][-2:], 16) ^ 1)
                return edit

            def only_short(n):
                return lambda h: short(base_read(h), "rx", n)
            for n in (8, 16, 40, 103):
                with self.subTest((case, fixture, n)):
                    self.expect(conf.FAIL, i, said(n), text="input rx changed")
                    self.expect(conf.FAIL, i, differs(n), text="input rx changed")
                    self.expect(conf.INCOMPLETE, i, only_short(n), text="is not shown whole")
            self.expect(conf.FAIL, i, lambda h: (short(base_read(h), "rx", 4),
                                                 input_at(base_read(h), "rx").update(declared=108)),
                        text="declares another size")
            for n in (4, 16):
                self.expect(conf.FAIL, i, lambda h: (extended(base_read(h), "rx", bytes(921)),
                                                     short(base_read(h), "rx", n)),
                            text="was taken at 1025 bytes")

    def test_a_cut_record_still_answers_its_clause(self):
        """What the shown part of a report, an update or a path says against
        its clause stays said; the part not shown is only missing."""
        def cut(case, sub, tier, fixture, op, name, at, value, n, text):
            i = instance(case, sub, tier, fixture)

            def pick(h):
                return of(h, case, sub, tier, fixture, api=op)[0]
            with self.subTest((case, sub, tier, fixture, name, at)):
                self.expect(conf.FAIL, i, lambda h: (word(pick(h), name, at, value),
                                                     short(pick(h), name, n)), text=text)
                self.expect(conf.INCOMPLETE, i, lambda h: short(pick(h), name, n))
        report = ("V2-09", "S1", "none", "report", "hint", "hint")
        text = "the submitted report is not the socket's"
        for at, value in ((16, 1), (20, 11), (24, 3), (28, 2), (32, 1300), (36, 9), (44, 1),
                          (52, 6), (56, 9), (60, 9)):
            cut(*report, at, value, {36: 44, 44: 52, 60: 76}.get(at, at + 4), text)
        cut("V2-02", "S3", "none", "path", "path", "path", 16, 6, 24,
            "the new path is not in effect")
        cut("V2-02", "S3", "none", "update", "update", "update", 32, 8, 40,
            "the new profile is not in effect")
        cut("V2-02", "S3", "none", "event", "event", "event", 24, 999, 32,
            "Sent did not end the output")
        cut("V2-08", "S1", "I", "default", "secondary", "update", 16, 4, 20, "not mask 1")
        cut("V2-08", "S1", "I", "default", "secondary", "update", 36, 0x09004D0A, 52,
            "not the new target")
        cut("V2-11", "S4", "I", "default", "secondary", "update", 16, 4, 20, "not mask 1")
        for case, tier, fixture in POSITIVES:
            i = instance(case, "S1", tier, fixture)
            for at, value, n in ((16, 2, 20), (56, 0, 60), (60, 3, 64), (72, 0x0900A8C0, 88)):
                def made(h):
                    return next(r for r in h.records if r["record"] == "create")
                with self.subTest((case, fixture, "config", at)):
                    self.expect(conf.FAIL, i, lambda h: (word(made(h), "config", at, value),
                                                         short(made(h), "config", n)),
                                text="not configured for this fixture")
                    self.expect(conf.INCOMPLETE, i, lambda h: short(made(h), "config", n))

    def test_a_cut_output_still_tells_that_it_was_written(self):
        """A refused call's record and the header of a published one."""
        def cut(r, n, at=None):
            x = r["out"]
            x.update(before=x["before"][:2 * n], after=x["after"][:2 * n])
            if at is not None:
                raw = bytearray.fromhex(x["after"])
                raw[at] ^= 1
                x["after"] = raw.hex()

        def refused(h):
            return of(h, "V2-02", "S1", "none", "read", api="read")[0]

        def published_(h):
            return calls(h, READ, disposition=1)[0]
        i, k = instance("V2-02", "S1", "none", "read"), instance("V2-07", "S1", "R", "tunnel_host")
        for n in (17, 50):
            self.expect(conf.FAIL, i, lambda h: cut(refused(h), n, n - 1), text="and wrote")
            self.expect(conf.INCOMPLETE, i, lambda h: cut(refused(h), n))
        for n in (16, 50):
            self.expect(conf.FAIL, k, lambda h: cut(published_(h), n, 9),
                        text="the header or the extension changed")
            self.expect(conf.INCOMPLETE, k, lambda h: cut(published_(h), n))

    def test_a_cut_output_still_tells_its_size(self):
        """The result's own length and flags against the call's cap, although
        the output's bytes or the end of the result are not shown."""
        def no_bytes(r):
            del r["dst"]["output"]

        def no_end(r):
            for k in ("before", "after"):
                r["out"][k] = r["out"][k][:2 * 92]  # up to the event flags
        for i, name, pick, cap in self.ceilings():
            u = len(pick(self.ev.hosts[i["program"]])["dst"]["output"]) // 2
            for cut in (no_bytes, no_end, lambda r: (no_bytes(r), no_end(r))):
                with self.subTest((conf.name_of(conf.key_of(i)), name)):
                    self.expect(conf.FAIL, i, lambda h: (word(pick(h), "limits", cap, u - 1),
                                                         cut(pick(h))), text="over its call's")
                    self.expect(conf.INCOMPLETE, i, lambda h: (
                        word(pick(h), "limits", cap, u), cut(pick(h))))
        # A control output of a keepalive's size may be one: only both caps bind.
        i = instance("V2-07", "S1", "R", "tunnel_host")

        def request(h):
            return calls(h, POLL, kind=1, event_flags=32 | 128)[0]

        def keepalive_size(*caps):
            def edit(h):
                r = request(h)
                poke(r["out"], "result2", output_len=32)
                no_bytes(r)
                for at in caps:
                    word(r, "limits", at, 31)
            return edit
        self.expect(conf.FAIL, i, keepalive_size(CONTROL, TRANSPORT), text="over its call's")
        for caps in ((CONTROL,), (TRANSPORT,)):
            self.expect(conf.INCOMPLETE, i, keepalive_size(*caps), unsaid="over its call's")

    def test_a_cut_datagram_disproves_no_size(self):
        """The size a read was given is that of the whole datagram: shown in
        part, only a smaller one contradicts."""
        for i, name, pick, _ in self.receipts():
            def cut(h, length, more=0, shown=-20):
                r = pick(h)
                n = r["src"]["len"]
                r["src"]["bytes"] = r["src"]["bytes"][:shown]
                if not length:
                    del r["src"]["len"]
                if more:
                    word(r, "rx", RX["original_u"], n + more)
            with self.subTest((conf.name_of(conf.key_of(i)), name)):
                for length in (True, False):
                    self.expect(conf.INCOMPLETE, i, lambda h: cut(h, length),
                                unsaid="another source, size or path")
                    self.expect(conf.FAIL, i, lambda h: cut(h, length, -11),
                                text="another source, size or path")
                for shown in (-20, 0):
                    self.expect(conf.FAIL, i, lambda h: cut(h, True, 1, shown),
                                text="another source, size or path")

    def test_a_cut_result_still_tells_its_path(self):
        """The end of an accepted read's result is not shown; its path is."""
        for i, name, pick, claimed in self.receipts():
            if not claimed:
                continue

            def cut(h, **kw):
                out = pick(h)["out"]
                poke(out, out["name"], **kw)
                for k in ("before", "after"):
                    out[k] = out[k][:2 * 92]
            with self.subTest((conf.name_of(conf.key_of(i)), name)):
                self.expect(conf.FAIL, i, lambda h: cut(h, path=9),
                            text="the read's result is not of the path in use")
                self.expect(conf.INCOMPLETE, i, cut)

    def test_bytes_not_shown_contradict_nothing(self):
        """An output, a refused argument or an event cut short is a gap; what
        is still shown of it, or shown too much, contradicts."""
        def of_case(i):
            return lambda h: next(r for r in h.records if conf.key_of(r) == conf.key_of(i)
                                  and r["record"] in ("call", "create") and "out" in r
                                  and r.get("return") not in (0, 1))

        def hexes(at, **new):
            for k, f in new.items():
                at[k] = f(at[k])
        for i, name, pick, _ in self.ceilings():
            with self.subTest((conf.name_of(conf.key_of(i)), name)):
                self.expect(conf.INCOMPLETE, i, lambda h: hexes(
                    pick(h)["dst"], output=lambda x: x[:40]), unsaid="bytes it owns")
                self.expect(conf.FAIL, i, lambda h: hexes(
                    pick(h)["dst"], output=lambda x: x + "00"), text="bytes it owns")
        for name in ("result-exact", "result-misaligned", "status-tail", "semantic-write"):
            i = instance("V2-01", "S4", "none", name)
            pick = of_case(i) if name != "result-exact" else (
                lambda h, i=i: next(r for r in h.records if conf.key_of(r) == conf.key_of(i)
                                    and conf.op_of(r) == "poll"))

            def cut(h, n, byte=None):
                def f(x):
                    raw = bytearray.fromhex(x)[:n]
                    if byte is not None:
                        raw[byte] ^= 1
                    return raw.hex()
                hexes(pick(h)["out"], before=f, after=f)
            with self.subTest(name):
                for n in (0, 10):
                    self.expect(conf.INCOMPLETE, i, lambda h: cut(h, n),
                                unsaid="is not this control's")
                self.expect(conf.FAIL, i, lambda h: cut(h, 10, 5), text="is not this control's")
        i = instance("V2-04", "S3.overlap")

        def backing(h):
            return of_case(i)(h)["out"]
        self.expect(conf.INCOMPLETE, i, lambda h: hexes(backing(h), after=lambda x: x[:20]),
                    unsaid="backing changed")
        self.expect(conf.FAIL, i, lambda h: hexes(backing(h), after=lambda x: "0f" + x[2:20]),
                    text="backing changed")
        i = instance("V2-13", "S3")

        def short_sent(h):
            return of(h, "V2-13", "S3", api="event")[0]
        self.expect(conf.INCOMPLETE, i, lambda h: short(short_sent(h), "event", 40),
                    unsaid="a short Sent returned")

        def other_answer(h):
            short(short_sent(h), "event", 40)
            short_sent(h)["return"] = 0
        self.expect(conf.FAIL, i, other_answer, text="a short Sent returned")

    # ------------- a gap softens only what the missing part could have shown

    def pairs(self, i, *cases):
        """(name, the gap, the violation, its text): the gap alone is missing
        evidence, the violation alone and beside that gap a contradiction."""
        for name, gap, wrong, text in cases:
            with self.subTest((conf.name_of(conf.key_of(i)), name)):
                self.expect(conf.INCOMPLETE, i, gap, unsaid=text)
                self.expect(conf.FAIL, i, wrong, text=text)
                self.expect(conf.FAIL, i, lambda h: (wrong(h), gap(h)), text=text)

    @staticmethod
    def unread(r):
        """The record is there and says what it was, but cannot be used."""
        r["now"] = "x"

    def test_a_hole_softens_only_the_counts_it_may_change(self):
        i = instance("V2-07", "S1", "R", "tunnel_host")

        def requests(h):
            return calls(h, POLL, kind=1, event_flags=32 | 128)

        def one_less(h):
            o = requests(h)[1]
            drop(h, [o, after(h, o, "send"), after(h, o, api=EVENT)])
        text = "follows 2 endpoint requests, not 3"

        def base_read(h):
            return calls(h, READ, disposition=1)[0]

        def idle(h):
            return next(r for r in calls(h, POLL, kind=0) if r["return"] == 1)

        def cut_result(h, r, n):
            for k in ("before", "after"):
                r["out"][k] = r["out"][k][:2 * n]
        self.pairs(
            i, ("a cut reception", lambda h: short(base_read(h), "rx", 16), one_less, text),
            ("cut limits", lambda h: short(base_read(h), "limits", 16), one_less, text),
            ("a cut status", lambda h: cut_result(h, after(h, base_read(h), api=STATUS), 40),
             one_less, text),
            ("an unread status", lambda h: self.unread(after(h, base_read(h), api=STATUS)),
             one_less, text),
            ("the end of a read's result", lambda h: cut_result(h, base_read(h), 100),
             one_less, text),
            ("a read's name", lambda h: base_read(h)["out"].pop("name"), one_less, text),
            ("a cut poll that returned no output", lambda h: cut_result(h, idle(h), 16),
             one_less, text),
            ("the return of a poll without output", lambda h: idle(h).pop("return"),
             one_less, text))
        for gap in (lambda h: self.unread(requests(h)[1]),
                    lambda h: cut_result(h, requests(h)[1], 16),
                    lambda h: requests(h)[1].update(record="x", api="x")):
            self.expect(conf.INCOMPLETE, i, gap, text=text)
        # One event is missing: that handle's report may be the one.
        i = instance("V2-13", "S2")

        def row(h, api, sub="S2"):
            return of(h, "V2-13", sub, api=api)[0]

        def two_reports(h):
            e = row(h, "event")
            behind(h, e, copy.deepcopy(e))
        text = "Sent was not accepted once"
        self.pairs(
            i, ("a cut limit", lambda h: short(row(h, "write"), "limits", 20), two_reports, text),
            ("another clause's event", lambda h: self.unread(row(h, "event", "S1")),
             two_reports, text))
        self.expect(conf.INCOMPLETE, i, lambda h: self.unread(row(h, "event")), text=text)

        # What is shown of the reports still counts, and so do the statuses.
        def another_unread(h):
            e = row(h, "event")
            behind(h, e, copy.deepcopy(e))
            self.unread(e)
        for wrong in (two_reports, lambda h: row(h, "event").update({"return": -7})):
            self.expect(conf.FAIL, i, lambda h: (wrong(h), another_unread(h)), text=text)

        def no_report(h):
            e = row(h, "event")
            drop(h, [e] + [r for r in of(h, "V2-13", "S2", api="status") if r["seq"] > e["seq"]])

        def one_more(h):
            poke(row(h, "status")["out"], "status2", outstanding=5)
        self.pairs(
            i, ("another clause's event, no report", lambda h: self.unread(row(h, "event", "S1")),
                no_report, text),
            ("another clause's event, a status", lambda h: self.unread(row(h, "event", "S1")),
             one_more, "5 outstanding"))
        self.expect(conf.INCOMPLETE, i, lambda h: short(row(h, "event"), "event", 16), text=text)

    def test_a_gap_counts_where_its_record_would(self):
        """Of its own clause and handle, or of any where it does not say."""
        life, sent, short_ = (instance("V2-01", "S1"), instance("V2-13", "S2"),
                              instance("V2-13", "S1"))

        def writes(h, sub):
            return of(h, "V2-13", sub, api="write")

        def reports(h):
            """The reports of the setup's first two outputs."""
            out = [conf.body_of(r)["handle"] for r in h.records
                   if r["record"] == "call" and (conf.body_of(r) or {}).get("kind") == 1][:2]
            return [next(r for r in h.records if r.get("api") == EVENT
                         and conf.input_of(r, "event", "event1")["handle"] == x) for x in out]
        text = "has no terminal report"
        self.expect(conf.FAIL, life, lambda h: (self.unread(reports(h)[1]),
                                                drop(h, reports(h)[:1])), text=text)
        self.expect(conf.INCOMPLETE, life, lambda h: self.unread(reports(h)[0]), text=text)
        for label in ("case", "subcase", "tier", "fixture"):
            with self.subTest(label):
                self.expect(conf.INCOMPLETE, sent, lambda h: of(h, "V2-13", "S2", api="event")[
                    0].pop(label))
                self.expect(conf.INCOMPLETE, short_, lambda h: (
                    self.unread(writes(h, "S1")[0]), writes(h, "S1")[0].pop(label)))
        # The other clause's write may not be this one's short write.
        self.expect(conf.FAIL, short_, lambda h: (self.unread(writes(h, "S2")[0]),
                                                  drop(h, writes(h, "S1")[:1])),
                    text="not refused as it must be")

    def test_a_damaged_log_may_hide_what_is_missing(self):
        """A line that is no record, one that is not there although the next
        is numbered behind it, and an end that is cut off."""
        i, last = instance("V2-07", "S1", "R", "tunnel_host"), instance("V2-13", "S2")

        def judged(inst, change):
            path = os.path.join(self.tmp, "programs", inst["program"], "host.jsonl")
            try:
                with open(path) as f:
                    lines = f.read().split("\n")
                rows = [json.loads(x) for x in lines[:-1]]
                with open(path, "w", newline="\n") as f:
                    f.write("\n".join(change(lines, rows)))
                return self.verdict(inst)
            finally:
                self.ev.restore(inst["program"])

        def second(rows):
            """The lines of the second endpoint request, its send and Sent."""
            h = types.SimpleNamespace(records=rows)
            o = calls(h, POLL, kind=1, event_flags=32 | 128)[1]
            return {rows.index(x) for x in (o, after(h, o, "send"), after(h, o, api=EVENT))}

        def no_record(lines, rows):
            return ["{" if n in second(rows) else x for n, x in enumerate(lines)]

        def line_between(lines, rows):
            """No number is missing; one line is no record."""
            gone = second(rows)
            rows = [x for n, x in enumerate(rows) if n not in gone]
            for n, x in enumerate(rows):
                x["seq"] = n
            lines = [json.dumps(x) for x in rows] + [""]
            return lines[:min(gone)] + ["{"] + lines[min(gone):]

        def not_there(lines, rows):
            return [x for n, x in enumerate(lines) if n not in second(rows)]

        def behind_the_end(lines, rows):
            """Everything is numbered and ended, and a torn line follows. It
            may be the report of a clause that names no later action, but not
            a request that belongs before one."""
            sent = of(types.SimpleNamespace(records=rows), "V2-13", "S2", api="event")
            gone = second(rows) if rows[0]["program"] == i["program"] else {
                n for n in range(rows.index(sent[0]), len(rows)) if rows[n]["record"] != "end"}
            rows = [x for n, x in enumerate(rows) if n not in gone]
            for n, x in enumerate(rows):
                x["seq"] = n
            self.assertEqual(rows[-1]["record"], "end")
            return [json.dumps(x) for x in rows] + ['{"suite": "v2", "rec']

        def cut_off(lines, rows):
            sent = of(types.SimpleNamespace(records=rows), "V2-13", "S2", api="event")[0]
            return lines[:rows.index(sent)] + [lines[rows.index(sent)][:40]]

        def whole_lines_only(lines, rows):
            return cut_off(lines, rows)[:-1] + [""]
        requests, report = "follows 2 endpoint requests, not 3", "Sent was not accepted once"
        for inst, change, text, want in ((i, no_record, requests, conf.INCOMPLETE),
                                         (i, line_between, requests, conf.INCOMPLETE),
                                         (i, not_there, requests, conf.INCOMPLETE),
                                         (i, behind_the_end, requests, conf.FAIL),
                                         (last, behind_the_end, report, conf.INCOMPLETE),
                                         (last, whole_lines_only, report, conf.INCOMPLETE),
                                         (last, cut_off, report, conf.INCOMPLETE)):
            with self.subTest((change.__name__, text)):
                got_, why = judged(inst, change)
                self.assertEqual(got_, want, why)
                self.assertTrue(any(text in w for w in why), why)

    def test_a_sleep_is_explained_only_by_the_calls_before_it(self):
        """What a call tells of the next deadline counts until the next one
        does: only a gap in between may be why a sleep looks wrong."""
        i = instance("V2-01", "S3")

        def near(h, step):
            """The last call before the first sleep, one before that, ..."""
            wake = next(r for r in h.records if r["record"] == "wake")
            at = h.records.index(wake)
            if step > 0:
                return next(r for r in h.records[at:] if r["record"] == "call")
            return [r for r in h.records[:at] if r["record"] == "call"][step]

        def cut(r):
            for k in ("before", "after"):
                r["out"][k] = r["out"][k][:32]

        def shifted(h):
            w = next(r for r in h.records if r["record"] == "wake")
            w.update(until=w["until"] - 5, at=w["at"] - 5)
        text = "slept until"
        first = [n for n in range(-12, -1) if conf.op_of(near(self.ev.hosts[i["program"]], n))
                 == "status"][0]
        for change in (cut, self.unread):
            self.pairs(i, ("superseded", lambda h: change(near(h, first)), shifted, text),
                       ("later", lambda h: change(near(h, 1)), shifted, text))
            self.expect(conf.INCOMPLETE, i, lambda h: (shifted(h), change(near(h, -1))), text=text)

    def test_the_action_that_is_left_is_told_by_its_facts(self):
        """One of two writes cannot be read: the other is the short one or
        the retry by what it shows, and is judged as that."""
        i = instance("V2-13", "S1")

        def write(h, n):
            return of(h, "V2-13", "S1", api="write")[n]
        short_text, retry = "not refused as it must be", "the retry gave U"
        self.pairs(
            i, ("the retry is not read", lambda h: self.unread(write(h, 1)),
                lambda h: poke(write(h, 0)["out"], "result2", required_len=99), short_text),
            ("the retry is not read, the short one accepted", lambda h: self.unread(write(h, 1)),
             lambda h: write(h, 0).update({"return": 0}), short_text),
            ("a status is not read", lambda h: self.unread(of(h, "V2-13", "S1", api="status")[0]),
             lambda h: poke(write(h, 0)["out"], "result2", required_len=99), short_text),
            ("a status is not read, the retry", lambda h: self.unread(
                of(h, "V2-13", "S1", api="status")[0]),
             lambda h: poke(write(h, 1)["out"], "result2", consumed=0), retry))

        def lone_retry(h):
            poke(write(h, 1)["out"], "result2", consumed=0)
            self.unread(write(h, 0))
        self.expect(conf.INCOMPLETE, i, lambda h: self.unread(write(h, 0)), unsaid=short_text)
        self.expect(conf.FAIL, i, lone_retry, text=retry)
        # Its size is not shown either: it may be the one or the other.
        for n in (0, 1):
            with self.subTest(n):
                self.expect(conf.INCOMPLETE, i, lambda h: (
                    self.unread(write(h, 1 - n)), write(h, n)["dst"].pop("len")), unsaid="the ")

    def test_a_missing_report_excuses_only_the_refused_sent(self):
        """The report that retired the request is not there. A second Sent
        behind the first is that trace's only if it was refused."""
        i = instance("V2-09", "S1", "none", "report")

        def report(h):
            return of(h, "V2-09", "S1", "none", "report", api="hint")[0]

        def sents(h):
            return of(h, "V2-09", "S1", "none", "report", api="event")

        text = "the search request has reports"
        self.expect(conf.INCOMPLETE, i, lambda h: self.unread(report(h)), unsaid=text)
        for wrong in (lambda h: sents(h)[1].update({"return": 0}),
                      lambda h: sents(h)[0].update({"return": -7}),
                      lambda h: event_word(sents(h)[1], kind=conf.REFUSED, accepted=0, actual_u=0),
                      lambda h: event_word(sents(h)[0], actual_u=1471)):
            self.expect(conf.FAIL, i, lambda h: (wrong(h), self.unread(report(h))), text=text)
        # Without a gap that may be it, no report was made: nothing excuses the Sent.
        for gap in (lambda h: None, lambda h: self.unread(
                of(h, "V2-09", "S1", "none", "report", api="status")[-1])):
            self.expect(conf.FAIL, i, lambda h: (gap(h), drop(h, [report(h)])), text=text)

    def test_a_missing_label_hides_no_other(self):
        i = instance("V2-07", "S1", "R", "tunnel_host")

        def made(h):
            return next(r for r in h.records if r["record"] == "create")

        def probe_out(h):
            made(h)["probe"]["out"]["name"] = "result2"
        self.pairs(
            i, ("version", lambda h: made(h).pop("api_version"),
                lambda h: made(h).update(subject_created_by="create_v1"), "falsified constructor"),
            ("maker", lambda h: made(h).pop("subject_created_by"),
             lambda h: made(h).update(api_version=1), "falsified constructor"),
            ("probe's time", lambda h: made(h)["probe"].pop("now"),
             lambda h: made(h)["probe"].update({"return": -3}), "not of this context"),
            ("probe's return", lambda h: made(h)["probe"].pop("return"),
             lambda h: made(h)["probe"].update(now=7), "not of this context"),
            ("probe's pointer", lambda h: made(h)["probe"].pop("pointer"),
             lambda h: made(h)["probe"].update(now=7), "not of this context"),
            ("probe's pointer cut", lambda h: made(h)["probe"].update(pointer="0x00"),
             lambda h: made(h)["probe"].update(now=7), "not of this context"),
            ("probe's name", lambda h: made(h)["probe"].pop("api"), probe_out,
             "the record is a result2"),
            ("slot's view", lambda h: made(h)["out"].pop("view"),
             lambda h: made(h)["out"].update(after=made(h)["out"]["before"]),
             "no new pointer was published"),
            ("argument's name", lambda h: made(h)["inputs"][0].pop("name"),
             lambda h: word(made(h), "config", 60, 7), "accepted although it breaks"),
            ("sentinel", lambda h: made(h)["out"].pop("sentinel"),
             lambda h: word(made(h), "config", 60, 7), "accepted although it breaks"))

        self.pairs(
            instance("V2-13", "S1"), ("label", lambda h: made(h).pop("fixture"),
                                      lambda h: made(h).update(case="V2-13", subcase="S2"),
                                      "by another clause"))

    def test_a_cut_argument_still_breaks_the_rules_it_shows(self):
        """A refused call's input, cut right behind one field: what is left
        still breaks that field's rule, and nothing else is held against it."""
        def call(i):
            return lambda h: next(r for r in h.records if conf.key_of(r) == conf.key_of(i)
                                  and (r["record"] == "create" or conf.op_of(r) == "secondary"))
        misaligned, host, target = (
            instance("V2-04", "S3.pointer.out-misaligned"), instance("V2-04", "S2.host", "I"),
            instance("V2-11", "S4", "I"))
        for i, name, record, field, value in (
                (misaligned, "config", "config2", "flags", 1),
                (misaligned, "config", "config2", "header_reserved", 1),
                (misaligned, "config", "config2", "policy", 3),
                (misaligned, "config", "config2", "family", 7),
                (misaligned, "config", "config2", "scope", 1),
                (misaligned, "config", "config2", "hint_features", 2),
                (misaligned, "path", "path1", "path", 0),
                (misaligned, "path", "path1", "profile", 0),
                (host, "config", "config2", "scope", 9),
                (target, "update", "secondary2", "scope", 9)):
            at, width = conf.RECORDS[record]["fields"][field]
            pick = call(i)
            self.pairs(i, ("%s.%s" % (name, field), lambda h: short(pick(h), name, at + width),
                           lambda h: word(pick(h), name, at, value), "the inputs break"))
        # The path's record, which would disagree, is not shown either.
        self.expect(conf.FAIL, misaligned, lambda h: (
            word(call(misaligned)(h), "config", conf.RECORDS["config2"]["fields"]["family"][0], 7),
            short(call(misaligned)(h), "config", 24), short(call(misaligned)(h), "path", 12)),
            text="the inputs break")
        # The very part that breaks the fixture's rule is not shown.
        for sub, size in (("S4.tail", 120), ("S4.reserved", 108), ("S4.flags", 104)):
            i = instance("V2-04", sub)
            self.expect(conf.INCOMPLETE, i, lambda h: short(call(i)(h), "config", size),
                        unsaid="the inputs break")

    def test_a_cut_header_word_still_breaks_the_rules_it_shows(self):
        """A refused call's record, cut inside a word of its header or
        without its noted size: the rule that the rest breaks stays broken,
        and the fixture's own fault may be the one that is shown in part."""
        def call(i):
            return lambda h: [r for r in h.records if conf.key_of(r) == conf.key_of(i) and (
                r["record"] == "create" if i["case"] == "V2-04" else
                conf.op_of(r) == "secondary")][-1]
        created = instance("V2-04", "S3.pointer.out-misaligned")
        updated = instance("V2-11", "S5.pointer", "I", "misaligned")
        target, text = instance("V2-11", "S4", "I"), "the inputs break"
        keyed = instance("V2-11", "S5.pointer", "R", "misaligned")
        for i, name in ((created, "config"), (created, "path"), (updated, "update")):
            pick = call(i)
            for at in (4, 8):
                for shown in (1, 2, 3):
                    with self.subTest((conf.name_of(conf.key_of(i)), name, at, shown)):
                        self.expect(conf.INCOMPLETE, i, lambda h: cut_in_word(
                            pick(h), name, at, shown), unsaid=text)
                        self.expect(conf.FAIL, i, lambda h: cut_in_word(
                            pick(h), name, at, shown, shown - 1), text=text)
            for own, shown, want in ((8, None, conf.FAIL), (1025, None, conf.FAIL),
                                     (8, 3, conf.FAIL), (8, 1, conf.INCOMPLETE)):
                with self.subTest((conf.name_of(conf.key_of(i)), name, "size", own, shown)):
                    def sized(h):
                        x = input_at(pick(h), name)
                        x["before"] = x["after"] = (
                            own.to_bytes(4, "little").hex() + x["before"][8:])[
                                :shown and 2 * shown]
                        x.pop("declared")
                    self.expect(want, i, sized, **{
                        "text" if want == conf.FAIL else "unsaid": text})
            self.expect(conf.INCOMPLETE, i, lambda h: input_at(pick(h), name).pop("declared"),
                        unsaid=text)
        with self.subTest("a refusal behind the header"):
            self.expect(conf.FAIL, target, lambda h: cut_in_word(
                call(target)(h), "update", 4, 1, 0), text="was taken with abi_version")
        # The words behind the header, by the ranges and masks of their own rules.
        host, disabled = instance("V2-04", "S2.host", "I"), instance("V2-04", "S1")
        for i, name, at, legal, wrong in (
                (created, "config", 12, b"\0", b"\1"), (created, "config", 12, b"\0\0", b"\0\1"),
                (created, "path", 12, b"\0\0\0", b"\0\0\1"),
                (created, "config", 16, b"\2", b"\3"), (created, "config", 16, b"\1\0", b"\1\1"),
                (created, "config", 20, b"\4", b"\5"), (created, "config", 20, b"\4\0", b"\4\1"),
                (created, "config", 52, b"\1", b"\2"), (created, "config", 56, b"\0", b"\1"),
                (disabled, "config", 60, b"\0", b"\1"), (created, "config", 104, b"\1", b"\2"),
                (created, "config", 108, b"\0\0", b"\0\1"), (created, "path", 48, b"\0", b"\1"),
                (created, "path", 44, b"\4", b"\6"),
                (host, "config", 60, b"\1", b"\3"), (host, "config", 64, b"\4", b"\6"),
                (host, "config", 68, b"\0", b"\1"), (host, "config", 68, b"\0\0", b"\0\1"),
                (updated, "update", 16, b"\1", b"\x09"), (updated, "update", 16, b"\1\0", b"\1\1"),
                (updated, "update", 20, b"\3", b"\1"),
                (keyed, "update", 20, b"\2", b"\3"), (updated, "update", 24, b"\1", b"\3"),
                (updated, "update", 28, b"\4", b"\5"), (updated, "update", 32, b"\0", b"\1"),
                (updated, "update", 68, b"\0", b"\1")):
            pick = call(i)

            def ends(part):
                def edit(h):
                    x = input_at(pick(h), name)
                    x["before"] = x["after"] = x["before"][:2 * at] + part.hex()
                return edit
            with self.subTest((conf.name_of(conf.key_of(i)), name, at, wrong)):
                self.expect(conf.INCOMPLETE, i, ends(legal), unsaid=text)
                self.expect(conf.FAIL, i, ends(wrong), text=text)
        # A tier that cannot be the one a credential is for.
        beside = instance("V2-04", "S2.key-id", "R")
        for part, want in ((b"\2", conf.INCOMPLETE), (b"\3", conf.FAIL)):
            def tier_cut(h):
                x = input_at(call(beside)(h), "config")
                x["before"] = x["after"] = x["before"][:112] + part.hex()
            with self.subTest(("credential", part)):
                self.expect(want, beside, tier_cut, **{
                    "text" if want == conf.FAIL else "unsaid": text})
        # What the fixture itself does wrong, shown only in part, is no other fault.
        for sub, name, at in (("S4.version.v2", "config", 4), ("S4.version.shared", "path", 4),
                              ("S4.header-reserved", "config", 12)):
            i = instance("V2-04", sub)
            with self.subTest(sub):
                self.expect(conf.INCOMPLETE, i, lambda h: short(call(i)(h), name, at + 1),
                            unsaid=text)

    def test_an_update_cut_short_names_what_is_missing(self):
        """The clause itself says why it is open, besides the program."""
        self.expect(conf.INCOMPLETE, instance("V2-08", "S3", "R"), lambda h: short(
            of(h, "V2-08", "S3", "R", api="secondary")[0], "update", 40),
            text="the update's inputs are not shown")

    def test_one_side_or_label_that_is_missing_contradicts_nothing(self):
        sent, retry = instance("V2-13", "S2"), instance("V2-13", "S1")
        shared = instance("V2-11", "S5.overlap", "I")

        def last(h, i, api):
            return [r for r in h.records if conf.key_of(r) == conf.key_of(i)
                    and conf.op_of(r) == api][-1]
        for side in ("before", "after"):
            self.expect(conf.INCOMPLETE, sent, lambda h: last(h, sent, "event")["inputs"][0].pop(
                side), unsaid="the host holds")
        for part in ("align", "declared", "version"):
            self.expect(conf.INCOMPLETE, shared, lambda h: last(h, shared, "secondary")[
                "credential"].pop(part), unsaid="the inputs break")
        # Behind the update's own record may be the credential that is not shown.
        self.expect(conf.INCOMPLETE, shared, lambda h: last(h, shared, "secondary").pop(
            "credential"), unsaid="the inputs break")
        for api in ("write", "event"):
            self.expect(conf.INCOMPLETE, retry, lambda h: last(h, retry, api).pop("subject"),
                        unsaid="was not sent")
        # A report that names its context is of no other one's output.
        self.expect(conf.FAIL, instance("V2-01", "S1"), lambda h: next(
            r for r in h.records if r.get("api") == EVENT).update(subject="another"),
            text="has no terminal report")

    def test_a_slot_shows_its_pointers_whole(self):
        """In the clause of the attempt, and as a gap of the whole program."""
        i, other = instance("V2-04", "S4.tail"), instance("V2-04", "S4.flags")

        def slot(h):
            return next(r for r in h.records if r["record"] == "create"
                        and conf.key_of(r) == conf.key_of(i))["out"]
        for part in ("before", "after", "sentinel"):
            with self.subTest(part):
                self.expect(conf.INCOMPLETE, i, lambda h: slot(h).update({part: "0x00"}),
                            text="the slot is not shown whole")
        self.expect(conf.INCOMPLETE, i, lambda h: h.records[0].pop("sentinel"),
                    text="the slot is not shown whole")
        self.expect(conf.INCOMPLETE, other, lambda h: slot(h).update(sentinel="0x00"),
                    text="shows no out.sentinel")

    def test_a_log_line_shows_its_datagram_whole(self):
        """The same for every line of a program, whichever clause it is of."""
        i = instance("V2-01", "S1")

        def first(h, kind):
            return next(r for r in h.records if r["record"] == kind)
        for kind in ("send", "recv", "tun"):
            for n in (0, 2, 6, 20, -1):
                with self.subTest((kind, n)):
                    self.expect(conf.INCOMPLETE, i, lambda h: first(h, kind).update(
                        bytes=bytes.fromhex(first(h, kind)["bytes"])[:n].hex()))
        # Its length field agrees, but that is no whole IP header.
        self.expect(conf.INCOMPLETE, i, lambda h: first(h, "tun").update(
            bytes="4500000a" + 12 * "0"))
        for part in ("name", "view"):
            with self.subTest(part):
                self.expect(conf.INCOMPLETE, i, lambda h: first(h, "create")["probe"]["out"].pop(
                    part))

    def test_a_missing_part_of_an_argument_hides_no_other(self):
        def one(i, record=None, api=None):
            return lambda h: next(r for r in h.records if conf.key_of(r) == conf.key_of(i)
                                  and r["record"] == (record or "call")
                                  and (api is None or conf.op_of(r) == api))

        def touched(r, at):
            raw = bytearray.fromhex(r["out"]["after"])
            raw[at] ^= 1
            r["out"]["after"] = raw.hex()
        i = instance("V2-02", "S1", "none", "read")
        pick = one(i, api="read")
        for field in ("view", "name", "align", "declared"):
            self.pairs(i, ("out." + field, lambda h: pick(h)["out"].pop(field),
                           lambda h: touched(pick(h), 40), "and wrote"))
        for side in ("before", "after"):
            def cut(h):
                pick(h)["dst"][side] = pick(h)["dst"][side][:8]

            def wrote(h):
                x = pick(h)["dst"]
                x["after"] = "%02x" % (int(x["after"][:2], 16) ^ 1) + x["after"][2:]
            self.pairs(i, ("dst " + side, cut, wrote, "wrote the destination"))
        for name, field in (("result-exact", "view"), ("result-exact", "align"),
                            ("status-tail", "view")):
            i = instance("V2-01", "S4", "none", name)
            pick_ = one(i, api=name.split("-")[0].replace("result", "poll")) \
                if name != "status-tail" else (lambda h, i=i: [
                    r for r in h.records if conf.key_of(r) == conf.key_of(i)
                    and conf.op_of(r) == "status"][1])

            def header(h):
                x = pick_(h)["out"]
                for k in ("before", "after"):
                    x[k] = x[k][:8] + "07" + x[k][10:]
            self.pairs(i, ("%s without %s" % (name, field), lambda h: pick_(h)["out"].pop(field),
                           header, "is not this control's"))
        # A fixture with a part of its inputs missing still breaks no other rule.
        i = instance("V2-04", "S3.pointer.out-misaligned")
        made = one(i, "create")
        self.pairs(i, ("alignment", lambda h: made(h)["out"].pop("align"),
                       lambda h: word(made(h), "path", 8, 1), "the inputs break"))
        i = instance("V2-04", "S1")
        made_ = one(i, "create")
        self.pairs(i, ("sentinel", lambda h: made_(h)["out"].pop("sentinel"),
                       lambda h: made_(h)["out"].update(after=SENTINEL), "the slot holds"),
                   ("part of the sentinel", lambda h: made_(h)["out"].update(sentinel="0x00"),
                    lambda h: made_(h)["out"].update(after=SENTINEL), "the slot holds"))

        def flags(h):  # not through word(): the credential's part is not in the log
            x = pick__(h)["inputs"][0]
            for side in ("before", "after"):
                x[side] = x[side][:16] + "01" + x[side][18:]
        for name, field in (("overlap", "of"), ("overlap", "offset")):
            i = instance("V2-11", "S5." + name, "I")
            pick__ = one(i, api="secondary")
            self.pairs(i, ("credential." + field, lambda h: pick__(h)["credential"].pop(field),
                           flags, "the inputs break"))

    def test_a_shown_byte_that_differs_beats_a_missing_one(self):
        """Every byte string that may be cut: the matching start of it alone
        is a gap, a differing byte in that start a contradiction."""
        report, control = [instance("V2-09", "S1", "none", f) for f in ("report",
                                                                        "no-hint-control")]
        i = instance("V2-07", "S1", "R", "tunnel_host")

        def base_poll(h):
            return calls(h, POLL, kind=1, event_flags=32 | conf.EV_SECONDARY | conf.EV_PROBE)[0]

        def quote(h):
            return next(r for r in h.records if r["record"] == "errqueue"
                        and r["case"] == "V2-09")

        def hint(h):
            return of(h, "V2-09", "S1", "none", "report", api="hint")[0]["quote"]

        def retained(h):
            return of(h, "V2-13", "S2", record="send")[0]
        for inst, pick, key, text in (
                (i, lambda h: after(h, base_poll(h), "send"), "bytes", "of other bytes"),
                (i, lambda h: base_poll(h)["dst"], "output", "of other bytes"),
                (instance("V2-13", "S2"), retained, "bytes", "not the bytes returned"),
                (report, quote, "quote", "quotes another datagram"),
                (control, quote, "quote", "quotes another datagram"),
                (report, hint, "bytes", "the submitted quote is not the socket's")):
            def edit(h, differs):
                x = pick(h)
                first = "%02x" % (int(x[key][:2], 16) ^ differs)
                x[key] = first + x[key][2:32]
            with self.subTest((conf.name_of(conf.key_of(inst)), key, text)):
                self.expect(conf.INCOMPLETE, inst, lambda h: edit(h, 0))
                self.expect(conf.FAIL, inst, lambda h: edit(h, 1), text=text)

    def missing_fields(self, *programs):
        """Each kind of record a program writes, without one of its fields at
        any depth: that is a gap, never a wrong value, and never unreadable."""
        def fields(x, path=()):
            for k in list(x) if isinstance(x, dict) else range(len(x)):
                if isinstance(x, dict):
                    yield path + (k,)
                if isinstance(x[k], (dict, list)):
                    yield from fields(x[k], path + (k,))
        run = conf.Run(self.tmp, MANIFEST)
        for program in programs:
            mine = [i for i in MANIFEST["instances"] if i["program"] == program]
            seen = set()
            try:
                for n, r in enumerate(self.ev.hosts[program].records):
                    b = conf.body_of(r) or {} if "api" in r else {}
                    kind = (conf.key_of(r)[0] == "setup", r["record"], r.get("api"),
                            r.get("return"), b.get("kind"), str(r.get("out"))[:20],
                            program in ("hint-report", "expiry-I") and conf.key_of(r))
                    if kind in seen:
                        continue
                    seen.add(kind)
                    inst = next((i for i in mine if conf.key_of(i) == conf.key_of(r)), mine[0])
                    for path in fields(r):
                        if path == ("run_id",) or path == ("suite",):
                            continue  # evidence of another run or suite is refused whole
                        value = "absent"
                        if len(path) > 1:
                            value = copy.deepcopy(r[path[0]])
                            at = value
                            for k in path[1:-1]:
                                at = at[k]
                            del at[path[-1]]
                        with self.subTest((program, r["seq"], r.get("api"), path)):
                            status, why = self.judged(run, inst, n, path[0], value)
                            self.assertNotEqual(status, conf.FAIL, why)
                            self.assertFalse([w for w in why if "unreadable" in w], why)
            finally:
                self.ev.restore(program)

    def test_a_missing_field_of_a_fixture_is_a_gap(self):
        self.missing_fields("fixtures")

    def test_a_missing_field_of_a_trace_is_a_gap(self):
        self.missing_fields("lifecycle", "cross", "expiry-I")

    def test_a_missing_field_of_an_attempt_is_a_gap(self):
        self.missing_fields("hint-report", "responder-tunnel_host")

    def test_a_contexts_clock_never_goes_back(self):
        """An admitted call at an earlier time than one admitted before it on
        the same context contradicts; a refused one moves nothing."""
        def status_of(h, phase):
            return after(h, calls(h, READ, disposition=phase)[0], api=STATUS)

        def shifted(phase, ms, more=None):
            def edit(h):
                r = status_of(h, phase)
                r["now"] = calls(h, READ, disposition=phase)[0]["now"] + ms
                if more:
                    more(h)
            return edit

        def no_clock(phase):
            return lambda h: status_of(h, phase).pop("now")

        def no_inputs(h):
            calls(h, READ, disposition=1)[0].pop("inputs")

        def extra(ms, ret, op=STATUS, behind_read=False):
            """One more call behind the Base read or its status, `ms` from
            their time."""
            def edit(h):
                read = calls(h, READ, disposition=1)[0]
                x = copy.deepcopy(status_of(h, 1))
                x.update({"now": read["now"] + ms, "return": ret})
                if op == STATUS and ret < 0:
                    x["out"]["after"] = x["out"]["before"]
                if op == EVENT:
                    x = copy.deepcopy(next(r for r in h.records if r.get("api") == EVENT))
                    x.update({"now": read["now"] + ms, "return": ret, "t": read["t"] + 5})
                behind(h, read if behind_read else status_of(h, 1), x)
            return edit
        for case, tier, fixture in POSITIVES:
            i = instance(case, "S1", tier, fixture)
            for phase in (2, 1):
                for want, edit, text in (
                        (conf.PASS, shifted(phase, 0), ""),
                        (conf.FAIL, shifted(phase, -1), "was admitted at"),
                        (conf.FAIL, shifted(phase, -20000), "was admitted at"),
                        (conf.FAIL, shifted(phase, -1, no_inputs), "was admitted at"),
                        (conf.INCOMPLETE, shifted(phase, 1), "its time is not the driver's"),
                        (conf.INCOMPLETE, no_clock(phase), "")):
                    with self.subTest((case, fixture, phase, text)):
                        self.expect(want, i, edit, text=text)
            for want, *how in ((conf.PASS, -1, -3), (conf.PASS, -20000, -3), (conf.FAIL, -1, 0),
                               (conf.PASS, 0, 0), (conf.FAIL, -1, -7, EVENT),
                               (conf.FAIL, 1, -7, EVENT, True)):
                with self.subTest((case, fixture, how)):
                    self.expect(want, i, extra(*how),
                                text="was admitted at" if want == conf.FAIL else "")
        def ahead_elsewhere(h):
            """Another clause's call names a later time than the setup's next."""
            of(h, "V2-10", "S1", api="status")[0]["now"] += 50
        self.expect(conf.FAIL, instance("V2-09", "S1", "none", "report"), ahead_elsewhere,
                    text="write_v2 at")
        # The clauses that rest on a refused earlier time keep their pass.
        for key in (("V2-11", "S5.clock", "I"), ("V2-11", "S4", "R")):
            self.expect(conf.PASS, instance(*key), lambda h: None)

    def test_hint_negatives(self):
        def applied(h):
            poke(of(h, "V2-10", "S1", api="status")[-1]["out"], "status2", hints_applied=2)

        def not_counted(h):
            poke(of(h, "V2-10", "S1", api="status")[-1]["out"], "status2", hints_ignored=0)

        def another(h):
            r = of(h, "V2-10", "S1", api="hint")[0]["inputs"][0]
            r["before"] = r["after"] = r["before"][:64] + "0a050000" + r["before"][72:]
        self.expect(conf.FAIL, instance("V2-10", "S1"), applied)
        self.expect(conf.FAIL, instance("V2-10", "S1"), not_counted)
        self.expect(conf.FAIL, instance("V2-10", "S1"), another)

        def moved(sub):
            return lambda h: poke(of(h, "V2-10", sub, api="status")[-1]["out"], "status2",
                                  hints_ignored=1)

        def valid_quote(h):
            of(h, "V2-10", "S2", api="hint")[0]["quote"].update(len=1280, bytes="04" * 1280)
        for sub in ("S2", "S3"):
            self.expect(conf.FAIL, instance("V2-10", sub), moved(sub))
        self.expect(conf.FAIL, instance("V2-10", "S2"), valid_quote)

    # ---------------------------------------------------- V2-05.S2, V2-11

    def test_a_refused_update_changes_nothing(self):
        for i in MANIFEST["instances"]:
            if i["program"] != "fixtures" or (i["case"], i["subcase"]) != ("V2-05", "S2") \
                    and i["case"] != "V2-11":
                continue
            key = conf.key_of(i)
            name = "status1" if i.get("control") else "status2"

            def moved(h):
                poke(of(h, *key, api="status")[-1]["out"], name, evidence=9)

            def one_snapshot(h):
                drop(h, of(h, *key, api="status")[1:])
            with self.subTest(conf.name_of(key)):
                self.expect(conf.FAIL, i, moved)
                self.expect(conf.INCOMPLETE, i, one_snapshot)

    def test_an_update_fixture_carries_its_own_fault(self):
        def valid(tier):
            mask = 1 if tier == "I" else 3
            return rec("update", secondary(mask, conf.TIER_CODE[tier], NEW_TARGET))
        for tier in "IR":
            for sub in ("S1", "S2"):
                key = ("V2-11", sub, tier)

                def edit(h):
                    r = of(h, *key, api="secondary")[0]
                    r["inputs"][0] = valid(tier)
                    r["credential"] = cred(NEW_KEY) if tier == "R" else None
                with self.subTest(key):
                    self.expect(conf.FAIL, instance(*key), edit)

    def test_clock_and_admission_pair(self):
        for tier in "IR":
            s4, clock = ("V2-11", "S4", tier), ("V2-11", "S5.clock", tier)
            good = secondary(1 if tier == "I" else 3, conf.TIER_CODE[tier], NEW_TARGET)

            def valid_input(h):
                r = of(h, *s4, api="secondary")[0]
                r["inputs"][0] = rec("update", good)
                r["credential"] = cred(NEW_KEY) if tier == "R" else None

            def not_at_d(h):
                of(h, *s4, api="secondary")[0]["now"] -= 1

            def no_short_write(h):
                drop(h, of(h, *s4, api="write")[1:])

            def moved(h):
                poke(of(h, *s4, api="status")[1]["out"], "status2", outstanding=0)

            def clock_kept(h):
                r = of(h, *s4, api="status")[-1]
                r["return"] = 0

            def live(h):
                of(h, *s4, api="event")[-1]["return"] = 0

            def cancels(h):
                r = of(h, *s4, api="write")[-1]
                poke(r["out"], "result2", kind=6)

            def multicast(h):
                r = of(h, *clock, api="secondary")[0]
                r["inputs"][0] = rec("update", secondary(1 if tier == "I" else 3,
                                                         conf.TIER_CODE[tier], "239.1.2.3"))

            def no_regression(h):
                of(h, *clock, api="secondary")[0]["now"] += 2

            def nothing_held(h):
                drop(h, of(h, *clock, api="write"))
                for r in of(h, *clock, api="status"):
                    poke(r["out"], "status2", outstanding=0)
            for want, key, edit in (
                    (conf.FAIL, s4, valid_input), (conf.FAIL, s4, not_at_d),
                    (conf.INCOMPLETE, s4, no_short_write), (conf.FAIL, s4, moved),
                    (conf.FAIL, s4, clock_kept), (conf.FAIL, s4, live), (conf.FAIL, s4, cancels),
                    (conf.FAIL, clock, multicast), (conf.FAIL, clock, no_regression),
                    (conf.INCOMPLETE, clock, nothing_held)):
                with self.subTest((key, edit.__name__)):
                    self.expect(want, instance(*key), edit)

    def test_an_alias_never_fills_an_exact_clause(self):
        """A record under the generic case name, or another tier's, is not
        the instance's."""
        for key, other in ((("V2-11", "S4", "I", "default"), ("V2-11", "", "I", "default")),
                           (("V2-04", "S3.size", "R", "default"), ("V2-04b", "S2", "R", "default"))):
            def edit(h):
                for r in of(h, *key):
                    r["case"], r["subcase"], r["tier"], r["fixture"] = other
            self.expect(conf.INCOMPLETE, instance(*key), edit)


class ManifestTest(unittest.TestCase):
    def test_the_inventory_is_the_plans(self):
        self.assertEqual(conf.validate(MANIFEST), [])

    def test_a_changed_inventory_is_refused(self):
        def less(m):
            m["instances"].pop(40)

        def twice(m):
            m["instances"].append(copy.deepcopy(m["instances"][0]))

        def feature(m):
            m["features"] = ["echo"]

        def unmarked(m):
            next(r for r in m["instances"] if r.get("control")).pop("control")

        def optional(m):
            next(r for r in m["instances"] if r["tier"] == "I")["features"] = []

        def unknown(m):
            m["instances"][0]["skip"] = True
        for edit in (less, twice, feature, unmarked, optional, unknown):
            m = copy.deepcopy(MANIFEST)
            edit(m)
            with self.subTest(edit.__name__):
                self.assertNotEqual(conf.validate(m), [])

    def test_the_command_line_validates(self):
        out = subprocess.run([sys.executable, "-B", conf.__file__, "--validate", "--scenarios",
                              SCENARIOS], capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)


class CommandTest(unittest.TestCase):
    """The real command line over sealed evidence of a candidate."""

    FEATURES = "hints,echo,responder"

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.repo, cls.sealed = [os.path.join(cls.tmp.name, n) for n in ("repo", "sealed")]
        os.makedirs(cls.repo)
        cls.git("init", "-q")
        cls.base = cls.commit("base")
        root = os.path.dirname(HERE)
        for rel in conf.IDENTITY:
            to = os.path.join(cls.repo, rel)
            os.makedirs(os.path.dirname(to), exist_ok=True)
            shutil.copyfile(os.path.join(root, rel), to)
        cls.candidate = cls.commit("candidate")
        os.makedirs(cls.sealed)
        Evidence(cls.sealed)
        ident, errors = conf.identity(cls.repo, cls.candidate)
        assert not errors, errors
        cls.meta = {
            **run_record(), "schema": conf.SCHEMA, "suite": "v2", "host_abi": "v2",
            "features": list(conf.FEATURES), "candidate": cls.candidate, "base": cls.base,
            "candidate_tree": cls.git("rev-parse", cls.candidate + "^{tree}"),
            "identity": ident}
        result = conf.seal(cls.sealed, dict(cls.meta), MANIFEST)
        assert result["exit"] == 0
        cls.close(cls.sealed, 0)

    @classmethod
    def tearDownClass(cls):
        def writable(f, path, _):
            os.chmod(path, 0o700)
            f(path)
        shutil.rmtree(cls.repo, onerror=writable)
        cls.tmp.cleanup()

    @classmethod
    def git(cls, *a):
        return subprocess.run(["git", "-c", "core.autocrlf=false", "-c", "user.name=t", "-c",
                               "user.email=t@example.invalid", "-c", "commit.gpgsign=false",
                               "-C", cls.repo] + list(a), check=True, capture_output=True,
                              text=True).stdout.strip()

    @classmethod
    def commit(cls, message):
        cls.git("add", "-A")
        cls.git("commit", "-q", "--allow-empty", "-m", message)
        return cls.git("rev-parse", "HEAD")

    @staticmethod
    def close(ev, code, **over):
        """The wrapper's final record of a run that ended with `code`."""
        for n in ("before", "after"):
            with open(os.path.join(ev, "host-state-%s.txt" % n), "w") as f:
                f.write("unchanged\n")

        def sha(name):
            with open(os.path.join(ev, name), "rb") as f:
                return hashlib.sha256(f.read()).hexdigest()
        rec = {"schema": 1, "completed": True, "host_state": "unchanged", "matrix_exit": code,
               "harness_exit": code, "results_sha256": sha("results.json"),
               "before_sha256": sha("host-state-before.txt"),
               "after_sha256": sha("host-state-after.txt")}
        with open(os.path.join(ev, "final-cleanup.json"), "w") as f:
            json.dump(dict(rec, **over), f)

    def evidence(self, name="case"):
        ev = os.path.join(self.tmp.name, name)
        shutil.rmtree(ev, ignore_errors=True)
        shutil.copytree(self.sealed, ev)
        return ev

    def evaluate(self, ev, **over):
        a = {"--candidate": self.candidate, "--base": self.base, "--repo": self.repo,
             "--host-abi": "v2", "--features": self.FEATURES, "--scenarios": SCENARIOS,
             "--evidence-dir": ev}
        a.update(over)
        cmd = [sys.executable, "-B", conf.__file__, "--evaluate"]
        for k, v in a.items():
            cmd += [k, v] if v else []
        out = subprocess.run(cmd, capture_output=True, text=True)
        return out.returncode, out.stdout + out.stderr

    def expect(self, code, text, ev, **over):
        got, out = self.evaluate(ev, **over)
        self.assertEqual(got, code, out)
        self.assertIn(text, out)

    @staticmethod
    def edit_json(ev, name, change):
        path = os.path.join(ev, name)
        with open(path) as f:
            d = json.load(f)
        change(d)
        with open(path, "w") as f:
            json.dump(d, f)

    def test_sealed_evidence_passes(self):
        self.expect(0, "offline evaluation exit 0", self.sealed)

    def test_the_inventory_validates(self):
        out = subprocess.run([sys.executable, "-B", conf.__file__, "--validate", "--scenarios",
                              SCENARIOS], capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)

    def test_another_abi_or_feature_set_is_refused(self):
        for over in ({"--host-abi": "v1"}, {"--host-abi": None}, {"--features": "hints,echo"},
                     {"--features": "echo,hints,responder"}, {"--features": None}):
            with self.subTest(over):
                self.expect(3, "INVALID", self.sealed, **over)

    def test_another_candidate_or_base_is_refused(self):
        self.expect(3, "INCOMPLETE", self.sealed, **{"--candidate": self.base})
        self.expect(3, "INCOMPLETE", self.sealed, **{"--candidate": "0" * 40})
        self.expect(3, "the run's base", self.sealed, **{"--base": self.candidate})
        self.expect(3, "not an ancestor", self.sealed, **{"--base": "0" * 40})

    def test_changed_evidence_is_refused(self):
        def append(ev):
            with open(os.path.join(ev, "programs", "lifecycle", "host.jsonl"), "a") as f:
                f.write("\n")

        def remove(ev):
            os.remove(os.path.join(ev, "programs", "lifecycle", "ra.pcap"))

        def add(ev):
            open(os.path.join(ev, "programs", "lifecycle", "extra.txt"), "w").close()
        for change in (append, remove, add):
            with self.subTest(change.__name__):
                ev = self.evidence()
                change(ev)
                self.expect(3, "is not the file the run bound", ev)

    def test_a_record_of_another_run_is_refused(self):
        def put(*path):
            def change(d):
                *way, last, value = path
                for p in way:
                    d = d[p]
                d[last] = value
            return change
        header = "boringtun/src/wireguard_ffi.h"
        for change, text in (
                (put("host_abi", "v1"), "host_abi"), (put("suite", "v1"), "suite"),
                (put("features", ["hints", "echo"]), "features"),
                (put("schema", True), "schema"), (put("candidate_tree", "0" * 40), "tree"),
                (put("identity", header, "0" * 64), "identity"),
                (put("binaries", "host", "reproduced_sha256", "0" * 64), "compiles to"),
                (put("binaries", "responder", "sha256", "0" * 64), "test service"),
                (put("binaries", "library", "sha256", None), "executables"),
                (put("binaries", "awg_go", "sha256", "0" * 64), "approved build"),
                (put("inputs", {}), "bound no evidence")):
            with self.subTest(text):
                ev = self.evidence()
                self.edit_json(ev, "run.json", change)
                self.expect(3, text, ev)

    def test_contradictory_results_or_cleanup_lose_the_pass(self):
        def verdict(d):
            next(iter(d["instances"].values()))["status"] = "INCOMPLETE"
        for name, change, text in (
                ("results.json", verdict, "recorded instances"),
                ("results.json", lambda d: d.update(exit=1), "recorded exit"),
                ("results.json", lambda d: d.update(coverage=[]), "recorded coverage"),
                ("results.json", lambda d: d.update(run_sha256="0" * 64), "this run record"),
                ("final-cleanup.json", lambda d: d.update(host_state="changed"), "host verdict"),
                ("final-cleanup.json", lambda d: d.update(completed=1), "cleanup not completed"),
                ("final-cleanup.json", lambda d: d.update(matrix_exit=0.0), "not integers"),
                ("final-cleanup.json", lambda d: d.update(harness_exit=3), "disagree")):
            with self.subTest(text):
                ev = self.evidence()
                self.edit_json(ev, name, change)
                if name == "results.json":
                    self.close(ev, 0)
                self.expect(3, text, ev)
        for name in ("final-cleanup.json", "results.json", "run.json", "host-state-after.txt"):
            with self.subTest(name):
                ev = self.evidence()
                os.remove(os.path.join(ev, name))
                self.expect(3, "INCOMPLETE", ev)

    def resealed(self, program, edit):
        """Edited evidence with every binding made anew: only what the
        evidence itself says can take its PASS away."""
        ev = self.evidence()
        e = Evidence.__new__(Evidence)
        e.root, e.hosts = ev, dict(model())
        e.broken(program, edit)
        code = conf.seal(ev, dict(self.meta), MANIFEST)["exit"]
        self.close(ev, code)
        return ev

    def rebound(self, change=None, program=None, edit=None, files=None, name="case"):
        """The sealed run with something changed and every hash that binds
        it made anew, the old verdict kept: as a forger would leave it."""
        ev = self.evidence(name)
        if edit:
            path = os.path.join(ev, "programs", program, "host.jsonl")
            h = Host.__new__(Host)
            with open(path) as f:
                h.records = [json.loads(x) for x in f]
            h.name, h.files = program, {}
            notes = os.path.join(ev, "programs", program, "branch.jsonl")
            if os.path.exists(notes):
                with open(notes) as f:
                    h.files["branch"] = [json.loads(x) for x in f]
            edit(h)
            with open(path, "w", newline="\n") as f:
                f.writelines(json.dumps(r) + "\n" for r in h.records)
        for name, data in (files or {}).items():
            path = os.path.join(ev, *name.split("/"))
            if data is None:
                os.remove(path)
            else:
                with open(path, "wb") as f:
                    f.write(data)
        with open(os.path.join(ev, "run.json")) as f:
            meta = json.load(f)
        if change:
            change(meta)
        meta["inputs"] = conf.inputs_of(ev)
        with open(os.path.join(ev, "run.json"), "w") as f:
            json.dump(meta, f)
        with open(os.path.join(ev, "run.json"), "rb") as f:
            sha = digest(f.read())
        self.edit_json(ev, "results.json", lambda d: d.update(run_sha256=sha))
        self.close(ev, 0)
        return ev

    def refused(self, cases):
        """Each of [(name, exit, what `rebound` changes, text)] through the
        real command line, a few at a time: graded, and no passing verdict."""
        def one(n, change):
            ev = self.rebound(name="case-%d" % n, **change)
            try:
                return self.evaluate(ev)
            finally:
                shutil.rmtree(ev)
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            runs = [(name, want, text, pool.submit(one, n, change))
                    for n, (name, want, change, text) in enumerate(cases)]
            for name, want, text, run in runs:
                got, out = run.result()
                with self.subTest(name):
                    self.assertEqual(got, want, out[-3000:])
                    self.assertNotIn("Traceback", out)
                    self.assertNotIn("aborted", out)
                    self.assertNotRegex(out, r"(?m)^instances: ")
                    self.assertIn(text, out)

    def test_every_driver_ended_as_its_log_says(self):
        name = "responder-tunnel_host"

        def put(value):
            return lambda m: m["programs"].update({name: value})
        cases = {
            "nonzero": put({"driver_exit": 7}), "boolean": put({"driver_exit": False}),
            "text": put({"driver_exit": "0"}), "float": put({"driver_exit": 0.0}),
            "null": put({"driver_exit": None}), "signal": put({"driver_exit": -9}),
            "timeout": put({"driver_exit": "stopped after 150 s"}), "empty": put({}),
            "error": put({"error": "SetupError: no route"}), "list": put([0]),
            "extra field": put({"driver_exit": 0, "note": "x"}),
            "one less": lambda m: m["programs"].pop(name),
            "one more": lambda m: m["programs"].update(other={"driver_exit": 0}),
            "none": lambda m: m.pop("programs"), "no table": lambda m: m.update(programs=[]),
            "empty table": lambda m: m.update(programs={})}

        def ended(value):
            return lambda h: h.records[-1].update(exit=value)
        self.refused([(what, 3, dict(change=change), "driver" if what not in (
            "one more", "none", "no table") else "programs") for what, change in cases.items()] + [
                (("terminal record", value), 3, dict(program=name, edit=ended(value)),
                 "the driver did not end normally") for value in (3, False, None, "0")] + [
                ("the two disagree", 3, dict(program=name, edit=ended(3)),
                 "the driver exited 0, its log ends with 3"),
                ("both say failure", 3, dict(program=name, edit=ended(7),
                                             change=put({"driver_exit": 7})),
                 "the driver exited 7, its log ends with 7")])

    def test_executables_are_the_ones_that_ran(self):
        """A digest of the right shape is no identity: the archived bytes,
        what each process was seen to run and the approved pins are."""
        other = digest(b"another build")

        def put(*path):
            def change(d):
                *way, last, value = path
                for p in way:
                    d = d[p]
                d[last] = value
            return change

        def both(m):
            m["binaries"]["host"].update(sha256=other, reproduced_sha256=other)
        cases = [(("another digest", n), 3, dict(change=put("binaries", n, "sha256", other)), "")
                 for n in ("awg_go", "host", "library", "v1_host", "responder")]
        cases += [
            ("another driver, twice", 3, dict(change=both), "archived host"),
            ("another path", 3, dict(change=put("binaries", "library", "path",
                                                "/other/libboringtun.so")), "did not load"),
            ("another revision", 3, dict(change=put(
                "awg_go_version", "vcs.modified=false vcs.revision=" + "0" * 40)),
             "approved build"),
            ("a changed source", 3, dict(change=put(
                "awg_go_version", "vcs.modified=true vcs.revision=" + conf.AWG_GO_REVISION)),
             "approved build"),
            ("no version", 3, dict(change=lambda m: m.pop("awg_go_version")), "approved build")]
        cases += [(("archive", n, data), 3, dict(files={"binaries/" + n: data}), "archived " + n)
                  for n in ("host", "library", "v1_host") for data in (b"another build", None)]

        def seen(program, role, field, value):
            d = processes(program)
            if field:
                d[role][field] = value
            else:
                del d[role]
            return {"programs/%s/processes.json" % program: json.dumps(d).encode()}
        cases += [(x, 3, dict(files=seen(*x)), x[0]) for x in (
            ("responder-tunnel_host", "driver", "exe", other),
            ("responder-tunnel_host", "driver", "library", other),
            ("responder-tunnel_host", "driver", "library", None),
            ("responder-tunnel_host", "driver", "pid", 77),
            ("responder-tunnel_host", "peer", "exe", other),
            ("responder-tunnel_host", "peer", None, None),
            ("responder-tunnel_host", "service", "script", other),
            ("responder-tunnel_host", "service", "pid", 78),
            ("hint-report", "peer", "exe", other), ("hint-report", "peer", "library", other),
            ("hint-report", "branch", "script", other))]
        path = "programs/responder-tunnel_host/processes.json"
        cases += [(("record", data), 3, dict(files={path: data}), "processes that ran")
                  for data in (None, b"[]", b"{", b'{"driver": 1}')]
        self.refused(cases)

    def test_replay_needs_no_build_tree(self):
        """Every recorded path may be gone: what is judged is in the copy."""
        for b in self.meta["binaries"].values():
            self.assertFalse(os.path.exists(b["path"]))
        self.expect(0, "offline evaluation exit 0", self.sealed)

    REVIEWED = "responder-tunnel_host"

    def reviewed_cases(self):
        """The independent review's altered copies of a passing run:
        {name: (exit, what `rebound` changes)}."""
        def last(h):
            return calls(h, READ, disposition=1)[0]

        def first(h):
            return calls(h, READ, disposition=2)[0]

        def both_arms(h, n):
            return calls(h, POLL, kind=1, event_flags=32 | conf.EV_PROBE)[n]

        def recredit(h):
            carrier(h, last(h), first(h)["src"]["bytes"])

        def replacement_event(h):
            after(h, both_arms(h, 2), api=EVENT).update(record="missing", api="missing")

        def on(edit, program=self.REVIEWED):
            return dict(program=program, edit=edit)
        report = "hint-report"
        return {
            "driver-nonzero": (3, dict(change=lambda m: m["programs"][self.REVIEWED].update(
                driver_exit=7))),
            "no-programs": (3, dict(change=lambda m: m.pop("programs"))),
            "peer-hash": (3, dict(change=lambda m: m["binaries"]["awg_go"].update(
                sha256="0" * 64))),
            "library-hash": (3, dict(change=lambda m: m["binaries"]["library"].update(
                sha256="0" * 64))),
            "no-process": (3, on(lambda h: [r.pop("process_id") for r in h.records])),
            "recredit-ready-as-base": (1, on(recredit)),
            "wrong-ready-tier": (1, on(lambda h: poke(after(h, first(h), api=STATUS)["out"],
                                                      "status2", tier=3))),
            "no-read-inputs": (3, on(lambda h: last(h).pop("inputs"))),
            "base-read-wrong-version": (1, on(lambda h: last(h).update(api_version=1))),
            "control-in-positive": (1, on(lambda h: last(h).update(control=True))),
            "missing-output-body": (3, on(lambda h: after(h, last(h), api=STATUS)["out"].update(
                before="00" * 16, after="00" * 16, declared=16))),
            "actual-1471": (1, on(lambda h: event_word(after(h, both_arms(h, 1), api=EVENT),
                                                       actual_u=1471), report)),
            "no-sent": (1, on(lambda h: event_word(after(h, both_arms(h, 1), api=EVENT), kind=2),
                              report)),
            "no-replacement-event": (3, on(replacement_event, report)),
            "immediate-replacement": (1, on(lambda h: both_arms(h, 2).update(
                now=held_answer(h)["now"]), report)),
            "wrong-binding": (1, on(lambda h: poke(after(h, held_answer(h), api=STATUS)["out"],
                                                  "status2", path=999), report))}

    def second_review_cases(self):
        """The second review's altered copies, chosen by meaning."""
        def probe(h, n):
            return calls(h, POLL, kind=1, event_flags=32 | conf.EV_PROBE)[n]

        def reads(h):
            return calls(h, READ, disposition=2)[0], calls(h, READ, disposition=1)[0]

        def lent(pick):
            def edit(h):
                pick(h).update(case="setup", subcase=h.name, fixture="default", tier="none",
                               attempt_id="setup", control=False)
            return edit

        def header_only(pick, n):
            def edit(h):
                x = pick(h)["inputs"][n]
                x.update(before=x["before"][:32], after=x["after"][:32])
            return edit

        def polled(h):
            return [r for r in calls(h, POLL, kind=1, event_flags=32 | conf.EV_SECONDARY
                                     | conf.EV_PROBE) if h.records.index(r)
                    < h.records.index(reads(h)[1])][-1]

        def noted(program, change):
            rows = copy.deepcopy(model()[program].files["branch"])
            change(next(b for b in rows if b["event"] == "held"))
            return dict(files={"programs/%s/branch.jsonl" % program: "".join(
                json.dumps(b) + "\n" for b in rows).encode()})

        def on(program, edit):
            return dict(program=program, edit=edit)
        out, report, control = {}, "hint-report", "hint-control"
        for name, program, pick in (
                ("request-send", report, lambda h: after(h, probe(h, 1), "send")),
                ("request-sent", report, lambda h: after(h, probe(h, 1), api=EVENT)),
                ("answer-reception", report, lambda h: received(h, held_answer(h))),
                ("second-sent", report, lambda h: after(h, held_answer(h), api=EVENT)),
                ("replacement-send", report, lambda h: after(h, probe(h, 2), "send")),
                ("replacement-sent", report, lambda h: after(h, probe(h, 2), api=EVENT)),
                ("control-sent", control, lambda h: after(h, probe(h, 1), api=EVENT)),
                ("control-reception", control, lambda h: received(h, held_answer(h)))):
            out["as-setup-" + name] = 3, on(program, lent(pick)), "is not of this attempt"
        for program in (report, control):
            out["held-length-" + program] = (1, noted(program, lambda b: b.update(len=1)),
                                             "the branch held another datagram")
            out["no-held-length-" + program] = (3, noted(program, lambda b: b.pop("len")),
                                                "note of a datagram is not whole")
        for program in ("responder-tunnel_host", "echo-tunnel_host"):
            for name, pick, n in (("rx", lambda h: reads(h)[1], 0),
                                  ("limits", polled, 0)):
                out["header-only-%s-%s" % (name, program)] = (
                    3, on(program, header_only(pick, n)), "input %s is not shown whole" % name)
            out["ready-status-before-" + program] = (1, on(program, lambda h: after(
                h, reads(h)[0], api=STATUS).update(now=h.records[1]["now"])), "was admitted at")
            out["base-status-before-" + program] = (1, on(program, lambda h: after(
                h, reads(h)[1], api=STATUS).update(now=reads(h)[0]["now"])), "was admitted at")
        return out

    def test_the_second_reviews_copies_lose_the_pass(self):
        self.refused([(name, want, change, text) for name, (want, change, text)
                      in self.second_review_cases().items()])

    def test_the_reviewed_copies_lose_the_pass(self):
        self.refused([(name, want, change, "")
                      for name, (want, change) in self.reviewed_cases().items()])
        self.expect(0, "offline evaluation exit 0", self.rebound())

    def third_review_cases(self):
        """The third review's altered copies of complete inputs, chosen by
        meaning: ({name: (exit, change, text)}, {name: change that is none})."""
        def reads(h):
            return calls(h, READ, disposition=2)[0], calls(h, READ, disposition=1)[0]

        def base_read(h):
            return reads(h)[1]

        def polled(h, kind=conf.EV_PROBE):
            return calls(h, POLL, kind=1, event_flags=32 | conf.EV_SECONDARY | kind)[0]

        def ready_poll(h):
            return polled(h, conf.EV_CONTROL)

        def on(pick, name, at, value, *more, program=self.REVIEWED):
            def edit(h):
                if value is not None:
                    word(pick(h), name, at, value)
                for f in more:
                    f(pick(h))
            return dict(program=program, edit=edit)

        def cut(name, n):
            return lambda r: short(r, name, n)
        source, limit = "another source, size or path", "over its call's"
        echo = "echo-tunnel_host"
        refused = {
            "nested-size": (on(base_read, "rx", 16, 999), "path_size"),
            "nested-size-I": (on(base_read, "rx", 16, 999, program=echo), "path_size"),
            "rx-version": (on(base_read, "rx", 4, 999), "abi_version"),
            "rx-reserved": (on(base_read, "rx", 12, 1), "header_reserved"),
            "rx-extension": (on(base_read, "rx", 0, None, lambda r: extended(
                r, "rx", b"\1\0\0\0")), "extension"),
            "limits-version": (on(polled, "limits", 4, 999), "abi_version"),
            "limits-reserved": (on(polled, "limits", 28, 1), "reserved"),
            "rx-source-family": (on(base_read, "rx", 72, 6), source),
            "rx-profile": (on(base_read, "rx", 40, 999), source),
            "rx-retired": (on(base_read, "rx", 100, 2), source),
            "report-profile": (on(held_answer, "rx", 40, 999, program="hint-report"), source),
            "control-profile": (on(held_answer, "rx", 40, 999, program="hint-control"), source),
            "candidate-1199": (on(polled, "limits", 24, 1199), limit),
            "candidate-1199-I": (on(polled, "limits", 24, 1199, program=echo), limit),
            "candidate-1": (on(polled, "limits", 24, 1), limit),
            "candidate-0": (on(polled, "limits", 24, 0), "candidate_u"),
            "control-207": (on(ready_poll, "limits", 20, 207), limit),
            "cut-and-version": (on(base_read, "rx", 4, 2, cut("rx", 16)), "abi_version"),
            "cut-and-ceiling": (on(polled, "limits", 24, 1199, cut("limits", 28)), limit),
            "cut-and-changed": (on(base_read, "rx", 0, None, cut("rx", 16), lambda r: input_at(
                r, "rx").update(unchanged=False)), "input rx changed")}
        kept = {
            "candidate-1200": on(polled, "limits", 24, 1200),
            "control-208": on(ready_poll, "limits", 20, 208),
            "control-1-beside-Base": on(polled, "limits", 20, 1),
            "candidate-1-beside-readiness": on(ready_poll, "limits", 24, 1),
            "zero-extension": on(base_read, "rx", 0, None, lambda r: extended(r, "rx", bytes(4)))}
        return {n: (1, change, text) for n, (change, text) in refused.items()}, kept

    def test_the_third_reviews_copies_lose_the_pass(self):
        refused, kept = self.third_review_cases()
        self.assertEqual((len(refused), len(kept)), (20, 5))
        self.refused([(name, *rest) for name, rest in refused.items()])
        for name, change in kept.items():
            with self.subTest(name):
                self.expect(0, "offline evaluation exit 0", self.rebound(**change))

    def test_a_failure_wins_over_missing_identity(self):
        def edit(h):
            poke(after(h, calls(h, READ, disposition=2)[0], api=STATUS)["out"], "status2", tier=3)
        self.refused([(n, 1, dict(change=change, program=self.REVIEWED, edit=edit), "FAIL")
                      for n, change in enumerate((
                          lambda m: m.pop("programs"),
                          lambda m: m["programs"][self.REVIEWED].update(driver_exit=7),
                          lambda m: m["binaries"]["library"].update(sha256="0" * 64)))])

    def test_resealed_contradictions_lose_the_pass(self):
        def code(h):
            of(h, "V2-04", "S4.flags", record="create")[0]["return"] = 0

        def library(h):
            h.records[0]["library"] = "/usr/lib/libboringtun.so"

        def cut(h):
            del h.records[-1]
        for program, edit, want in (("fixtures", code, 1), ("lifecycle", library, 3),
                                    ("lifecycle", cut, 3)):
            with self.subTest(edit.__name__):
                self.expect(want, "offline evaluation exit %d" % want,
                            self.resealed(program, edit))

    def test_the_cross_clause_needs_its_own_idle_polls(self):
        """The setup's idle polls do not stand in for the clause's."""
        def notice(h):  # what the lab of b804f84 recorded
            r = of(h, "V2-03", "S1", api="poll")[0]
            r["return"] = 0
            poke(r["out"], "result1", kind=5)

        def lent(h):
            of(h, "V2-03", "S1", api="poll")[0].update(case="setup", subcase=h.name,
                                                       attempt_id="setup", control=False)

        def dropped(h):
            drop(h, of(h, "V2-03", "S1", api="poll")[:1])
        first = of(model()["cross"], "V2-03", "S1")[0]
        self.assertTrue([r for r in calls(model()["cross"], "wireguard_pmtu_poll_v1")
                         if r["case"] == "setup" and r["return"] == 1 and r["seq"] < first["seq"]])
        for edit in (notice, lent, dropped):
            with self.subTest(edit.__name__):
                self.expect(3, "V2-03.S1/none/default: no poll through both versions",
                            self.resealed("cross", edit))


# The driver's own source and a library that does what it is told: status and
# poll follow the mode, every packet is answered once, nothing waits.
SCRIPTED = r"""
#define main driver_main
#include "%s"
#undef main

static int live, notices, replies, asked, extra;
static const char *mode;
static int far[2];

static int is(const char *name) { return strcmp(mode, name) == 0; }

static void blank(void *p, int kind, uint32_t len, struct wgp_u64 now)
{
    struct wgp_result_v1 *r = p;
    memset((uint8_t *)p + 16, 0, r->hdr.struct_size - 16);
    r->kind = (uint32_t)kind;
    r->output_len = len;
    r->path_generation = r->profile_generation = u64v(1);
    r->next_deadline_ms = u64v(u64g(now) + 10000);
}

static int packet(void *p, uint8_t *dst, int reply, struct wgp_u64 now)
{
    static uint64_t handle;
    blank(p, WGP_RESULT_NETWORK, 116, now);
    ((struct wgp_result_v1 *)p)->handle = u64v(++handle);
    memset(dst, 0x5a, 116);
    replies = reply;
    return WGP_OK;
}

static int fake_poll(uint8_t *dst, void *p, struct wgp_u64 now)
{
    asked++;
    if (!live && !strstr(mode, "status-first"))
        live = notices = 1; // the poll itself shows the change
    if (live && is("error") && !notices)
        return blank(p, 0, 0, now), WGP_E_BUSY;
    if (live && is("endless"))
        notices = 1;
    if (live && is("held"))
        W.held = 1;
    if (notices) {
        notices = 0;
        blank(p, WGP_RESULT_STATUS_CHANGED, 0, now);
        return WGP_OK;
    }
    if (live && strstr(mode, "output") && !extra++)
        return packet(p, dst, 0, now);
    blank(p, 0, 0, now);
    return WGP_NO_OUTPUT;
}

static int fake_status(void *p, struct wgp_u64 now)
{
    struct wgp_status_v1 *s = p;
    if (!live && asked)
        live = notices = 1; // this status shows the change, its notice waits
    memset((uint8_t *)p + 16, 0, s->hdr.struct_size - 16);
    s->state = live ? 4 : 3;
    s->confirmed_u = 1472;
    s->value_flags = WGP_VAL_CONFIRMED | WGP_VAL_NEXT_DEADLINE;
    s->next_deadline_ms = u64v(u64g(now) + 10000);
    return WGP_OK;
}

static int fake_read(uint8_t *dst, void *p, struct wgp_u64 now)
{
    blank(p, WGP_RESULT_INNER_IPV4, PING, now);
    memset(dst, 0x45, PING);
    return WGP_OK;
}

#define CTX wireguard_pmtu_v1 *c
#define LIM const struct wgp_limits_v1 *l
#define DST uint8_t *d, uint32_t dn
#define SRC const uint8_t *s, uint32_t sn
#define NOW struct wgp_u64 t
#define NOT_USED (void)c, (void)l, (void)dn

int32_t wireguard_pmtu_poll_v1(CTX, LIM, NOW, DST, struct wgp_result_v1 *r)
{ NOT_USED; return fake_poll(d, r, t); }
int32_t wireguard_pmtu_poll_v2(CTX, LIM, NOW, DST, struct wgp_result_v2 *r)
{ NOT_USED; return fake_poll(d, r, t); }
int32_t wireguard_pmtu_status_v1(CTX, NOW, struct wgp_status_v1 *r)
{ (void)c; return fake_status(r, t); }
int32_t wireguard_pmtu_status_v2(CTX, NOW, struct wgp_status_v2 *r)
{ (void)c; return fake_status(r, t); }
int32_t wireguard_pmtu_write_v1(CTX, SRC, const struct wgp_inner_v1 *i, LIM, NOW, DST,
                                struct wgp_result_v1 *r)
{ NOT_USED, (void)s, (void)sn, (void)i; return packet(r, d, 1, t); }
int32_t wireguard_pmtu_write_v2(CTX, SRC, const struct wgp_inner_v1 *i, LIM, NOW, DST,
                                struct wgp_result_v2 *r)
{ NOT_USED, (void)s, (void)sn, (void)i; return packet(r, d, 1, t); }
int32_t wireguard_pmtu_read_v1(CTX, SRC, const struct wgp_rx_v1 *x, LIM, NOW, DST,
                               struct wgp_result_v1 *r)
{ NOT_USED, (void)s, (void)sn, (void)x; return fake_read(d, r, t); }
int32_t wireguard_pmtu_read_v2(CTX, SRC, const struct wgp_rx_v1 *x, LIM, NOW, DST,
                               struct wgp_result_v2 *r)
{ NOT_USED, (void)s, (void)sn, (void)x; return fake_read(d, r, t); }
int32_t wireguard_pmtu_event_v1(CTX, const struct wgp_event_v1 *e, NOW)
{
    uint8_t reply[116] = {4};
    (void)c, (void)e, (void)t;
    if (replies && send(far[1], reply, sizeof reply, 0) != (ssize_t)sizeof reply)
        return WGP_E_BUSY;
    replies = 0;
    return WGP_OK;
}
int32_t wireguard_pmtu_create_v1(const struct wireguard_tunnel *w, const struct wgp_config_v1 *f,
                                 const struct wgp_path_v1 *p, NOW, wireguard_pmtu_v1 **o)
{
    (void)w, (void)f, (void)p, (void)t;
    *o = (wireguard_pmtu_v1 *)(void *)far;
    return WGP_OK;
}
void wireguard_pmtu_destroy_v1(CTX) { (void)c; }
struct wireguard_tunnel *new_tunnel_with_awg_params(const char *a, const char *b, const char *k,
                                                    uint16_t keep, uint32_t n,
                                                    const struct wireguard_awg_params *p,
                                                    const char *i)
{
    (void)a, (void)b, (void)k, (void)keep, (void)n, (void)p, (void)i;
    return (struct wireguard_tunnel *)(void *)far;
}
void tunnel_free(struct wireguard_tunnel *w) { (void)w; }

int main(int argc, char **argv)
{
    mode = argc > 1 ? argv[1] : "";
    H.program = "cross";
    H.run_id = "scripted";
    H.program_tier = "none";
    H.log = stdout;
    H.tun = open("/dev/null", O_WRONLY);
    H.peer.sin_family = AF_INET;
    H.delivered = 1; // discovery and the traffic before it are done
    alarm(20);
    if (H.tun < 0 || socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0, far))
        return 9;
    H.sock = far[0];
    setup();
    cross();
    return asked ? 0 : 9;
}
"""


@unittest.skipUnless(sys.platform == "linux" and shutil.which("gcc"),
                     "the driver is a Linux program built with gcc")
class CrossSetupTest(unittest.TestCase):
    """The order in which the driver's cross program makes its calls."""
    FIRST = "    // The status that showed completion"
    CLAUSE = '    clause("V2-03", "S1", "none", "default");\n'
    # One round trip of the clause as (what, return, kind of result), as in
    # both labs that reached it; its poll comes last.
    TRIP = [("write", 0, 1), "send", ("event", 0, None), "recv", ("read", 0, 2), "tun",
            ("status", 0, None)]
    IDLE, NOTICE = ("poll", 1, 0), ("poll", 0, 5)

    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp()
        cls.addClassCleanup(shutil.rmtree, cls.dir)
        with open(os.path.join(HERE, "pmtu", "task7_ffi_v2_host.c"), encoding="utf-8") as f:
            now = f.read()
        head, block = now.split(cls.FIRST)
        tail = cls.CLAUSE + block.split(cls.CLAUSE)[-1]
        cls.driver = {}
        for name, text in (("without", head + tail), ("with", now)):
            source, unit = (os.path.join(cls.dir, name + x) for x in ("-driver.c", ".c"))
            with open(source, "w", encoding="utf-8") as f:
                f.write(text)
            with open(unit, "w", encoding="utf-8") as f:
                f.write(SCRIPTED.replace("%s", source))
            cls.driver[name] = os.path.join(cls.dir, name)
            subprocess.run(["gcc", "-std=c11", "-Wall", "-Wextra", "-Wpedantic", "-Werror", unit,
                            "-I", os.path.join(HERE, "..", "boringtun", "src"),
                            "-Wl,--unresolved-symbols=ignore-all", "-o", cls.driver[name]],
                           check=True)

    def drive(self, name, mode):
        """The exit status and the records after the subject's creation."""
        run = subprocess.run([self.driver[name], mode], stdout=subprocess.PIPE, timeout=60)
        rows = [json.loads(x) for x in run.stdout.splitlines()]
        return run.returncode, rows[[r["record"] for r in rows].index("create") + 1:]

    @staticmethod
    def order(rows):
        out = []
        for r in rows:
            if r["record"] != "call":
                out.append(r["record"])
                continue
            op = r["api"].split("_")[2]
            kind = conf.body_of(r)["kind"] if op in ("write", "read", "poll") else None
            out.append((op, r["return"], kind))
        return out

    def judged(self, rows):
        j = conf.Judge()
        conf.judge_cross(j, instance("V2-03", "S1"), None, rows, None)
        return j.status(), j.fails + j.missing

    def halves(self, name, mode):
        code, rows = self.drive(name, mode)
        self.assertEqual(code, 0, rows[-2:])
        clause = [r for r in rows if r["case"] == "V2-03"]
        before = rows[:rows.index(clause[0])]
        self.assertEqual({r["case"] for r in before}, {"setup"})
        self.assertEqual({r["subject"] for r in rows if r["record"] == "call"}, {"ctx-1"})
        return self.order(before), self.order(clause), self.judged(clause)

    def clause(self, first):
        return self.TRIP + [first] + self.TRIP + [self.IDLE] + [("status", 0, None)] * 2

    def test_a_notice_queued_by_the_last_status_is_served_in_setup(self):
        """The lab of b804f84: the status that ended the setup changed the
        state itself, and its notice reached the clause's first poll."""
        status = ("status", 0, None)
        before, clause, verdict = self.halves("without", "status-first")
        self.assertEqual(before, [self.IDLE, status])
        self.assertEqual(clause, self.clause(self.NOTICE))
        self.assertEqual(verdict, (conf.INCOMPLETE, ["no poll through both versions"]))
        before, clause, verdict = self.halves("with", "status-first")
        self.assertEqual(before, [self.IDLE, status, self.NOTICE, self.IDLE])
        self.assertEqual(clause, self.clause(self.IDLE))
        self.assertEqual(verdict, (conf.PASS, []))

    def test_an_idle_setup_only_gains_one_idle_poll(self):
        """The lab of d223ca4: a poll of the setup had taken the notice."""
        served = [self.NOTICE, self.IDLE, ("status", 0, None)]
        for name, more in (("without", []), ("with", [self.IDLE])):
            before, clause, verdict = self.halves(name, "poll-first")
            self.assertEqual(before, served + more)
            self.assertEqual(clause, self.clause(self.IDLE))
            self.assertEqual(verdict, (conf.PASS, []))

    def test_an_output_that_waits_is_sent_by_the_setup(self):
        before, clause, verdict = self.halves("with", "status-first, output")
        self.assertEqual(before, [self.IDLE, ("status", 0, None), self.NOTICE, ("poll", 0, 1),
                                  "send", ("event", 0, None), self.IDLE])
        self.assertEqual((clause, verdict), (self.clause(self.IDLE), (conf.PASS, [])))

    def test_the_setup_stops_the_driver_when_it_cannot_finish(self):
        for mode, what, polls in (("error", "the setup did not run out of work", None),
                                  ("endless", "the setup did not run out of work", 32),
                                  ("held", "the setup held an output", 1)):
            with self.subTest(mode):
                code, rows = self.drive("with", mode)
                self.assertEqual((code, rows[-2]["record"], rows[-2]["what"], rows[-1]["exit"]),
                                 (3, "error", what, 3))
                self.assertEqual({r["case"] for r in rows}, {"setup"})
                last = max(n for n, r in enumerate(rows) if r.get("api", "").find("status") > 0)
                n = len([r for r in rows[last:] if r.get("api", "").find("poll") > 0])
                self.assertEqual(n, polls or n)
                self.assertGreater(n, 0)


if __name__ == "__main__":
    unittest.main()
