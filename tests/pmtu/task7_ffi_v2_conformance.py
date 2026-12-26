#!/usr/bin/env python3
# Copyright (c) 2026 Vadim Smirnov (doing business as WireSock). All rights reserved.
# SPDX-License-Identifier: BSD-3-Clause
"""Conformance of a C host on the version 2 PMTU entry points (stage 7.F).

    python3 -B tests/pmtu/task7_ffi_v2_conformance.py --validate --scenarios FILE
    python3 -B tests/pmtu/task7_ffi_v2_conformance.py --evaluate --candidate SHA \\
        --base SHA --repo DIR --host-abi v2 --features hints,echo,responder \\
        --scenarios FILE --evidence-dir DIR

`task7_ffi_v2_conformance.sh` runs the lab (`--run`, namespaces only) and then
evaluates it. The evaluator reads the driver's log
(`programs/<name>/host.jsonl`), the captures and the peers' own records, and
derives every verdict from the bytes they hold: which rule an input breaks is
computed here from the input (contract S1-D13 section 13.4), what a record must
look like after a call from the record before it, and what crossed the tunnel
from full captures. Nothing the driver says about a verdict is read.

A mandatory instance is one (case, subcase, tier, fixture) of the scenario
file. PASS needs its trigger, its order and every observation. An observed
contradiction is FAIL even when something else is missing; a missing one is
INCOMPLETE. Exit status: 0 every mandatory instance passed; 1 a FAIL; 3
anything else, a run that is not this candidate's included.
"""

import argparse
import base64
import hashlib
import ipaddress
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import task6_pcap  # noqa: E402
import task7_matrix as matrix  # noqa: E402
import task7_vectors as codec  # noqa: E402

FEATURES = ("hints", "echo", "responder")
TIER_FEATURE = {"I": "echo", "R": "responder"}
TIER_CODE = {"none": 0, "R": 2, "I": 3}
PASS, FAIL, INCOMPLETE = "PASS", "FAIL", "INCOMPLETE"

# ---------------------------------------------------------------- the records
# Offsets and widths from the contract's tables (sections 13.2 and R3 6), not
# from the C header or the library.

HDR = {"struct_size": (0, 4), "abi_version": (4, 4), "flags": (8, 4), "header_reserved": (12, 4)}


def _layout(size, fields):
    out, at = dict(HDR), 16
    for name, width in fields:
        out[name] = (at, width)
        at += width
    assert at == size, (at, size)
    return {"size": size, "fields": out}


def _u32(*names):
    return [(n, 4) for n in names]


def _u64(*names):
    return [(n, 8) for n in names]


_RESULT = (_u32("kind", "code") + _u64("handle", "path", "session", "profile", "evidence")
           + _u32("output_len", "required_len", "allowed_len", "consumed") + _u64("deadline")
           + _u32("event_flags", "reason"))
_STATUS = (_u32("state", "tier", "capability", "reason")
           + _u64("path", "session", "profile", "evidence")
           + _u32("operational_u", "configured_u", "hinted_u", "confirmed_u", "inner_mps", "upper_u")
           + _u64("confirmation_age", "deadline")
           + _u32("value_flags", "attempts", "queued", "pending")
           + _u64("confirmation_due", "evidence_expiry", "activation", "readiness")
           + _u32("scope", "upper_provenance", "operational_provenance", "observed_u",
                  "outstanding", "inbound_base_seen") + [("reserved0", 16)])
RECORDS = {
    "config2": _layout(120, _u32("policy", "family", "base_u", "floor_u", "maximum_u",
                                 "fallback_u", "bootstrap_u", "receive_max_u", "host_features",
                                 "profile_id", "tier", "scope", "inner_family", "port")
                       + [("target", 16), ("source", 16)] + _u32("hint_features")
                       + [("reserved", 12)]),
    "config1": _layout(64, _u32("policy", "family", "base_u", "floor_u", "maximum_u",
                                "fallback_u", "bootstrap_u", "receive_max_u", "host_features",
                                "profile_id") + [("reserved", 8)]),
    "path1": _layout(56, _u64("path", "profile") + _u32("hard_u", "ip_header", "qualification",
                                                        "family") + [("reserved", 8)]),
    "secondary2": _layout(80, _u32("mask", "tier", "scope", "inner_family", "port")
                          + [("target", 16), ("source", 16), ("reserved", 12)]),
    "hint2": _layout(96, _u32("origin", "icmp_type", "icmp_code", "kind", "mtu")
                     + _u64("path", "received_at") + _u32("dst_family", "dst_port")
                     + [("dst_address", 16)] + _u32("quote_flags") + [("reserved", 16)]),
    "limits1": _layout(32, _u32("transport_u", "control_u", "candidate_u") + [("reserved", 4)]),
    "inner1": _layout(64, [("ipv4", 4), ("ipv6", 16)] + _u32("address_flags")
                      + [("reserved", 24)]),
    "event1": _layout(64, _u32("kind", "code") + _u64("handle", "accepted", "path", "profile")
                      + _u32("actual_u", "limit_u")),
    "rx1": _layout(104, _u32("path_size", "path_version", "path_flags", "path_header_reserved")
                   + _u64("path", "profile")
                   + _u32("hard_u", "ip_header", "qualification", "family")
                   + [("path_reserved", 8)] + _u32("source_family", "source_port")
                   + [("source_address", 16)] + _u32("original_u", "receive_flags")),
    "update1": _layout(48, _u32("mask", "padding_mtu", "keepalive_low", "keepalive_high")
                       + _u64("new_profile") + [("reserved", 8)]),
    "result1": _layout(96, _RESULT),
    "result2": _layout(112, _RESULT + _u32("disposition") + [("reserved", 12)]),
    "status1": _layout(192, _STATUS),
    "status2": _layout(272, _STATUS + _u32("outcome", "rr_upper_u", "local_bound_u", "os_hint_u",
                                           "os_hint_grade", "value_flags2")
                       + _u64("os_hint_age", "secondary_generation")
                       + _u32("reverse_envelope_u", "hints_applied", "hints_ignored",
                              "claimed_unmatched", "scope_asserted", "search_bound_u",
                              "l_hint_cap_u") + [("reserved", 12)]),
}
CREDENTIAL_SIZE = 64
MAX_RECORD = 1024
API = "wireguard_pmtu_%s_v%d"
# Which output record a call publishes.
OUT_RECORD = {API % (n, v): "%s%d" % ("status" if n == "status" else "result", v)
              for n in ("write", "read", "poll", "status") for v in (1, 2)}
CODE_ONLY = {API % x for x in (("path", 1), ("update", 1), ("event", 1), ("secondary", 2),
                               ("hint", 2))}
# The input records of every entry point, in its own argument order.
INPUTS = {API % (n, v): x for n, vs, x in (
    ("write", (1, 2), ("inner", "limits")), ("read", (1, 2), ("rx", "limits")),
    ("poll", (1, 2), ("limits",)), ("status", (1, 2), ()), ("event", (1,), ("event",)),
    ("path", (1,), ("path",)), ("update", (1,), ("update",)), ("destroy", (1,), ()),
    ("secondary", (2,), ("update",)), ("hint", (2,), ("hint",)),
    ("create", (1, 2), ("config", "path"))) for v in vs}
INPUT_RECORD = {(API % (n, v), x): x + "%d" % k for n, v, x, k in (
    ("create", 1, "config", 1), ("create", 2, "config", 2),
    ("create", 1, "path", 1), ("create", 2, "path", 1),
    ("path", 1, "path", 1), ("write", 1, "inner", 1), ("write", 2, "inner", 1),
    ("write", 1, "limits", 1), ("write", 2, "limits", 1), ("read", 1, "rx", 1),
    ("read", 2, "rx", 1), ("read", 1, "limits", 1), ("read", 2, "limits", 1),
    ("poll", 1, "limits", 1), ("poll", 2, "limits", 1), ("event", 1, "event", 1),
    ("update", 1, "update", 1), ("hint", 2, "hint", 2))}
INPUT_RECORD[API % ("secondary", 2), "update"] = "secondary2"
KNOWN = {k: RECORDS[x]["size"] for k, x in INPUT_RECORD.items()}
EV_REQUEST, EV_SECONDARY, EV_CONSUMED, EV_PROBE, EV_CONTROL = 32, 512, 1024, 64, 128
EV_ACCEPTED, EV_ADOPTED, EV_APPLICATION = 3, 4, 256  # accepted from the authenticated peer
SENT, WOULD_BLOCK, REFUSED, UNKNOWN, WRITABLE = 1, 2, 3, 4, 5
T_START = 16000
PACE = 1000  # R3: at least max(1 s, SRTT) between two requests of one peer
HAS_DEADLINE = 128  # value_flags: a next deadline is present
KEY_ID, NEW_KEY_ID = 7, 8
# The one stock amneziawg-go this stage is approved to run against.
AWG_GO_SHA256 = "b36fcc9a5fba12595f1a7e3142e0fbd075409ff978b7b6062a1c222e1bd6906d"
AWG_GO_REVISION = "b5928efb6ca19f0153958460c3d141f04abc5c2e"


def pack(record, **values):
    """The bytes of `record` with the given fields, every other one zero."""
    lay = RECORDS[record]
    out = bytearray(lay["size"])
    values.setdefault("struct_size", lay["size"])
    values.setdefault("abi_version", int(record[-1]))
    for name, v in values.items():
        at, width = lay["fields"][name]
        out[at:at + width] = v if isinstance(v, (bytes, bytearray)) else int(v).to_bytes(
            width, "little")
    return bytes(out)


def unpack(record, raw):
    """{field: value} of a record's known part; None when `raw` is shorter."""
    lay = RECORDS[record]
    if raw is None or len(raw) < lay["size"]:
        return None
    return {n: raw[a:a + w] if w > 8 or n in ("ipv4", "reserved", "ipv6")
            else int.from_bytes(raw[a:a + w], "little") for n, (a, w) in lay["fields"].items()}


HEX = re.compile(r"^(?:[0-9a-f]{2}|xx)*$")


def unhex(text):
    """The bytes of a logged hex string (a withheld byte, `xx`, reads as 0),
    or None when it is not one."""
    if not isinstance(text, str) or not HEX.match(text):
        return None
    return bytes.fromhex(text.replace("xx", "00"))


def credential(program, key_id):
    """The disposable TEST-ONLY secret of key `key_id` in one program's lab:
    derived, so the evidence never has to hold it."""
    return hashlib.sha256(b"BTPMTUR1 TEST-ONLY v2 host|%s|%d" % (program.encode(),
                                                                 key_id)).digest()


def tunnel_key(program, side):
    """The disposable tunnel key of one end, derived for the same reason."""
    return hashlib.sha256(b"BTPMTU TEST-ONLY v2 tunnel|%s|%s" % (program.encode(),
                                                                 side.encode())).digest()


# ---------------------------------------------------------------- the manifest


def load(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def key_of(r):
    return (r.get("case"), r.get("subcase"), r.get("tier"), r.get("fixture"))


def name_of(key):
    return "%s.%s/%s/%s" % key


RESULT_CONTROLS = ("exact", "extended", "tail", "version", "flags", "reserved", "short",
                   "oversize", "null", "misaligned")


def mandatory(features):
    """The exact instances plan section 7 requires for `features`, written
    out here so a shortened scenario file cannot shorten the run."""
    out = [("V2-01", s, "none", "default") for s in ("S1", "S2", "S3")]
    out += [("V2-01", "S4", "none", "%s-%s" % (r, c)) for r in ("result", "status")
            for c in RESULT_CONTROLS if (r, c) != ("status", "exact")]
    out += [("V2-01", "S4", "none", f) for f in ("result-overlap", "result-overlap+version",
                                                  "semantic-write")]
    out += [("V2-02", "S1", "none", f) for f in ("write", "read", "poll")]
    out += [("V2-02", "S2", "none", "default")]
    out += [("V2-02", "S3", "none", f) for f in ("path", "update", "event")]
    out += [("V2-03", "S1", "none", "default"), ("V2-04", "S1", "none", "default")]
    out += [("V2-04", s, "none", "default") for s in (
        "S3.pointer", "S3.pointer.record-misaligned", "S3.pointer.out-null",
        "S3.pointer.out-misaligned", "S3.overlap", "S3.overlap.tail", "S4.version.shared",
        "S4.version.v2", "S4.tail", "S4.header-reserved", "S4.reserved", "S4.flags", "S4.attach")]
    out += [("V2-04", "S3.overlap.tail", "none", "overlap.tail+tail"),
            ("V2-04", "S4.version.v2", "none", "version+unknown-flag")]
    out += [("V2-13", "S%d" % n, "none", "default") for n in range(1, 6)]
    tiers = [t for t in ("I", "R") if TIER_FEATURE[t] in features]
    for t in tiers:
        out += [("V2-04", "S1", t, "default"), ("V2-04", "S2.target", t, "default"),
                ("V2-04", "S2.target", t, "target+host"), ("V2-04", "S2.host", t, "default"),
                ("V2-04", "S2.host", t, "host+size-admission"),
                ("V2-04", "S4.size-admission", t, "default"),
                ("V2-04", "S4.size-admission", t, "size-admission+required"),
                ("V2-05", "S1", t, "default"), ("V2-05", "S2", t, "default"),
                ("V2-05", "S2", t, "required+field")]
        out += [("V2-11", s, t, "default") for s in (
            "S1", "S2", "S3", "S4", "S5.clock", "S5.pointer", "S5.overlap", "S5.feature",
            "S5.kind", "S5.size-admission")]
        out += [("V2-11", "S5.pointer", t, "misaligned"),
                ("V2-11", "S5.overlap", t, "overlap+version"),
                ("V2-11", "S5.size-admission", t, "target+size-admission"),
                ("V2-11", "S5.size-admission", t, "size-admission+clock")]
    if "I" in tiers:
        out += [("V2-04", "S4.presence.unexpected", "I", f)
                for f in ("default", "unexpected-credential+target")]
        out += [("V2-06", "S1", "I", f) for f in ("tunnel_host", "beyond_peer")]
        out += [("V2-08", "S1", "I", "default")]
    if "R" in tiers:
        out += [("V2-04", "S2.key-id", "R", "default"), ("V2-04", "S3.pointer", "R", "pointer+size"),
                ("V2-04", "S4.flags", "R", "flags+missing-credential")]
        out += [("V2-04", "S3.size", "R", f) for f in ("default", "size+overlap", "size+version")]
        out += [("V2-04", "S4.presence.missing", "R", f)
                for f in ("default", "missing-credential+target")]
        out += [("V2-07", "S1", "R", f) for f in ("tunnel_host", "beyond_peer")]
        out += [("V2-08", s, "R", "default") for s in ("S2", "S3", "S4")]
        out += [("V2-11", "S1", "R", "unknown-mask+missing-credential"),
                ("V2-11", "S5.short-r", "R", "default"), ("V2-11", "S5.short-r", "R", "size+version"),
                ("V2-11", "S5.r-target", "R", "default"),
                ("V2-11", "S5.r-target", "R", "r-target+clock"), ("V2-12", "S1", "R", "default")]
    if "hints" in features:
        out += [("V2-09", "S1", "none", f) for f in ("report", "no-hint-control")]
        out += [("V2-10", "S%d" % n, "none", "default") for n in range(1, 6)]
    return out


CONTROLS = {("V2-03", "S1"), ("V2-10", "S5"), ("V2-11", "S5.kind")}
INSTANCE_FIELDS = {"case", "subcase", "tier", "fixture", "program", "span", "subject", "features",
                   "expect", "control", "alias"}


def validate(manifest):
    """Why `manifest` is not the stage's inventory; [] when it is."""
    errors = []
    if not isinstance(manifest, dict) or manifest.get("schema") != 1 \
            or manifest.get("suite") != "v2":
        return ["not a schema-1 inventory of suite v2"]
    if tuple(manifest.get("features") or ()) != FEATURES:
        errors.append("the features are not exactly %s" % ",".join(FEATURES))
    rows = manifest.get("instances")
    if not isinstance(rows, list) or not all(isinstance(r, dict) for r in rows):
        return errors + ["no instance list"]
    seen = {}
    for r in rows:
        key = key_of(r)
        if key in seen:
            errors.append("%s: listed twice" % name_of(key))
        seen[key] = r
        if set(r) - INSTANCE_FIELDS or not isinstance(r.get("expect"), dict):
            errors.append("%s: unknown or missing fields" % name_of(key))
        if r.get("span") not in ("attempt", "program") or not r.get("program"):
            errors.append("%s: no program or span" % name_of(key))
        if r.get("subject") not in ("none", "create_v1", "create_v2"):
            errors.append("%s: no subject provenance" % name_of(key))
        if bool(r.get("control")) != (key[:2] in CONTROLS):
            errors.append("%s: a control must be marked, and nothing else" % name_of(key))
        if (r.get("subject") == "create_v1") != (key[:2] in CONTROLS):
            errors.append("%s: only a control has a version 1 subject" % name_of(key))
        need = {TIER_FEATURE[key[2]]} if key[2] in TIER_FEATURE else set()
        if key[0] in ("V2-09", "V2-10"):
            need.add("hints")
        if set(r.get("features") or ()) != need:
            errors.append("%s: features %r, not %r" % (name_of(key), r.get("features"),
                                                       sorted(need)))
    want = set(mandatory(FEATURES))
    errors += ["%s: mandatory, not listed" % name_of(k) for k in sorted(want - set(seen))]
    errors += ["%s: not in the plan's inventory" % name_of(k)
               for k in sorted(set(seen) - want, key=str)]
    return errors


# ---------------------------------------------------------------- the evidence


class Refused(Exception):
    """Evidence that is no run of this suite at all."""


def _int(x):
    return isinstance(x, int) and not isinstance(x, bool)


def _count(x):
    return _int(x) and x >= 0


def _text(x):
    return isinstance(x, str) and bool(x)


def _flag(x):
    return isinstance(x, bool)


def _hexed(x):
    return unhex(x) is not None


def pointer(x):
    """A pointer the driver recorded whole, or None."""
    return x if isinstance(x, str) and re.match(r"^0x[0-9a-f]{16}$", x) else None


def _fields(kind, *names):
    return dict.fromkeys(names, kind)


# What every record holds, and what each kind holds besides.
ENVELOPE = dict(_fields(_text, "run_id", "process_id", "role", "case", "subcase", "tier",
                        "fixture", "attempt_id", "record"),
                **_fields(_count, "seq", "t", "wall"), control=_flag)
_CALL = dict(_fields(_text, "api", "subject", "subject_created_by"),
             api_version=_int, now=_count)
SHAPES = {
    "start": dict(_fields(_text, "program", "abi", "library", "sentinel"), slack_ms=_count),
    "end": {"exit": _int},
    "create": dict(_CALL, s4=_int, attached=_flag, **{"return": _int}),
    "call": _CALL,
    "send": dict(_fields(_int, "handle", "len", "n", "errno", "accepted"), bytes=_hexed),
    "recv": {"len": _int, "truncated": _flag, "from": _text, "bytes": _hexed},
    "tun": {"dir": _text, "bytes": _hexed},
    "wake": dict(_fields(_int, "at", "until"), reason=_text),
    "mark": {"edge": _text},
    "errqueue": dict(_fields(_int, "errno", "origin", "type", "code", "info"),
                     **{"from": _text, "to": _text, "quote": _hexed}),
    "error": {"what": _text},
}
# A record without one of these says only who wrote it: it stays readable.
LABELS = {"run_id", "process_id", "role", "case", "subcase", "tier", "fixture", "attempt_id",
          "control", "api_version", "subject", "subject_created_by", "credential"}
PLACE = {"case", "subcase", "tier", "fixture", "subject"}
CELL = dict(_fields(_text, "program", "tier", "source", "target", "new_target", "outer_a",
                    "outer_b"), **_fields(_int, "port", "key_id", "new_key_id"))


def shape_faults(r):
    """The fields of a driver record that are absent or of another type."""
    kind = r.get("record")
    shape = SHAPES.get(kind) if isinstance(kind, str) else None
    if shape is None:
        return ["record"]
    out = [n for n, ok in list(ENVELOPE.items()) + list(shape.items()) if not ok(r.get(n))]
    if kind == "call":
        nothing = r.get("api") == API % ("destroy", 1)
        if "return" not in r or not (r["return"] is None if nothing else _int(r["return"])):
            out.append("return")
    if not credential_shown(r.get("credential")):
        out.append("credential")
    return out


def unshown(r):
    """The arguments of a call or a creation its record does not hold at
    all. An argument that was NULL is held, as an absent view."""
    api = r.get("api")
    if r.get("record") not in ("call", "create") or api not in INPUTS:
        return []
    op, made = op_of(r), r["record"] == "create"
    want = {"inputs": (list, INPUTS[api]), "out": (dict, made or api in OUT_RECORD),
            "dst": (dict, op in ("write", "read", "poll")), "src": (dict, op in ("write", "read")),
            "live": (list, made), "probe": (dict, made and r.get("return") == 0)}
    return [n for n, (kind, due) in want.items() if due and not isinstance(r.get(n), kind)]


def datagram_cut(r):
    """A socket or tunnel line that shows less than the datagram it is of."""
    raw = _bytes(r, "bytes") or b""
    if r["record"] == "tun":
        v4 = raw[:1] and raw[0] >> 4 == 4
        return len(raw) < 20 or len(raw) < (struct.unpack("!H", raw[2:4])[0] if v4 else
                                            40 + struct.unpack("!H", raw[4:6])[0])
    return r["record"] in ("send", "recv") and len(raw) < r["len"]


def argument_gaps(r):
    """What the arguments a call or a creation does show always say of
    themselves, and here do not: "out.align", ..."""
    if r.get("record") not in ("call", "create") or r.get("api") not in INPUTS:
        return []
    made, out = r["record"] == "create", []

    def lacks(arg, x, *fields, **typed):
        if isinstance(x, dict):
            out.extend("%s.%s" % (arg, k) for k in fields if not _int(x.get(k)))
            out.extend("%s.%s" % (arg, k) for k, ok in typed.items() if not ok(x.get(k)))

    def placed(name, x):
        if isinstance(x, dict) and ("of" in x) != ("offset" in x):
            out.append("%s.%s" % (name, "offset" if "of" in x else "of"))
    for x in _views(r):
        lacks("input", x, name=_text, view=_text)
        if x.get("view") != "absent":
            lacks("input %s" % x.get("name"), x, "declared", "align", unchanged=_flag)
    x = r.get("out") if isinstance(r.get("out"), dict) else {"view": "absent", "name": "none"}
    lacks("out", x, view=_text)
    if not made:
        lacks("out", x, name=_text)
        lacks("out", x if x.get("view") != "absent" else None, "declared", "align")
        lacks("out", x if x.get("view") == "backing" else None, "offset")
    elif x.get("view") == "backing":
        lacks("out", x, "align", "offset", "width", of=_text)
    elif x.get("view") != "absent":
        lacks("out", x, sentinel=pointer)
    lacks("dst", r.get("dst"), "len")
    lacks("src", r.get("src"), "len")
    lacks("probe", r.get("probe"), "now", "return", api=_text, pointer=pointer)
    if made and isinstance(r.get("probe"), dict):
        lacks("probe.out", r["probe"].get("out"), name=_text, view=_text)
    placed("dst", r.get("dst"))
    placed("credential", r.get("credential"))
    return out


def told(r):
    """The record with the names its call implies where it lacks them: the
    gap stays one, but it does not hide what the rest contradicts."""
    if r.get("record") not in ("call", "create") or r.get("api") not in INPUTS:
        return r

    def named(x, **name):
        if not isinstance(x, dict):
            return x
        x = dict({k: v for k, v in name.items() if not _text(x.get(k))}, **{
            k: v for k, v in x.items() if k not in name or _text(v)})
        if not _text(x.get("view")) and ("before" in x or "after" in x):
            x["view"] = "backing" if "of" in x or "offset" in x else "slot"
        return x
    r, given = dict(r), INPUTS[r["api"]]
    if isinstance(r.get("inputs"), list) and len(r["inputs"]) == len(given):
        r["inputs"] = [named(x, name=n) for x, n in zip(r["inputs"], given)]
    r["out"] = named(r.get("out"))
    if r["record"] == "create":
        r["probe"] = named(r.get("probe"), api=API % ("status", int(r["api"][-1])))
        if isinstance(r["probe"], dict):
            r["probe"]["out"] = named(r["probe"].get("out"))
    return r


def hidden(r, usable):
    """What a record that is not shown whole may be besides what it shows:
    "output" and "report" of a handle, or any call of its kind. A record that
    does not even say its kind may be anything."""
    api, ret = r.get("api"), r.get("return")
    if r.get("record") not in SHAPES or r["record"] == "call" and api not in INPUTS:
        return {"any"}, None
    if r["record"] != "call":
        return ({r["record"]} if not usable else set()), None
    op, b = op_of(r), {}
    out = set() if usable else {op, "call"}
    if op == "event":
        b = shown_of(r, "event", "event1")
        if not usable or not {"handle", "kind"} <= set(b):
            out.add("report")
    elif op in ("write", "read", "poll"):
        b = shown_result(r)
        dst = r.get("dst") if isinstance(r.get("dst"), dict) else {}
        if b.get("kind", 1) == 1 and (ret == 0 or not _int(ret)) and not (
                usable and body_of(r) and _bytes(dst, "output")):
            out.add("output")
    if OUT_RECORD.get(api) and not body_of(r):
        out |= {op, "call"}
    return out, b.get("handle")


CREDENTIAL = dict(_fields(_int, "declared", "backing", "version", "align", "key_id"),
                  **_fields(_flag, "secret_zero", "clean", "unchanged"))


def credential_shown(x):
    """A credential's public facts: none was given, or all are known."""
    return x is None or isinstance(x, dict) and all(ok(x.get(k)) for k, ok in CREDENTIAL.items())


class Program:
    """One driver process: its log, its cell record and its witness files.
    `broken` says what its evidence lacks. A record that cannot be read is
    not among `records`; `holes` says what it may have been, as it does for an
    input or a result cut short: [(line, clause, what, handle)]. A number that
    such a hole may change is not disproven."""

    def __init__(self, ev, name):
        self.name, self.dir = name, os.path.join(ev, "programs", name)
        self.broken, self.records, self.cell, self.view = [], [], {}, None
        self.holes, self.exit, self.process_id = [], None, None
        try:
            with open(os.path.join(self.dir, "host.jsonl"), "rb") as f:
                raw = f.read()
        except OSError:
            self.broken.append("no driver log")
            return
        lines = raw.split(b"\n")
        if lines[-1] != b"":
            self.broken.append("the driver log ends in a partial line")
            self.hole(len(lines))
        for n, line in enumerate(lines[:-1]):
            try:
                rec = json.loads(line)
            except ValueError:
                rec = None
            if not isinstance(rec, dict):
                self.broken.append("line %d is no record" % (n + 1))
                self.hole(n)
                continue
            if rec.get("suite") != "v2":
                raise Refused("%s line %d: suite %r, not v2" % (name, n + 1, rec.get("suite")))
            self.records.append(rec)
        try:
            cell = load(os.path.join(self.dir, "cell.json"))
        except (OSError, ValueError):
            cell = None
        if not isinstance(cell, dict) or not all(ok(cell.get(k)) for k, ok in CELL.items()) \
                or cell["program"] != name:
            self.broken.append("no cell record")
        else:
            self.cell = cell
        self._structure()

    def hole(self, line, r=None, usable=False):
        what, handle = hidden(r, usable) if r else ({"any"}, None)
        if what:
            self.holes.append((line, key_of(r or {}), what, handle))

    def hides(self, what, keys=None, handle=None, before=None, after=-1):
        """Whether a hole may be one of `what`: of the clauses `keys`, about
        `handle`, and between two lines. What the hole does not say of itself
        may be anything."""
        def clause(key):
            return keys is None or any(all(a in (None, b) for a, b in zip(key, k)) for k in keys)
        return any(kinds & (what | {"any"}) and clause(key)
                   and (handle is None or h in (None, handle))
                   and after < n and (before is None or n < before)
                   for n, key, kinds, h in self.holes)

    def _structure(self):
        rs = self.records
        if not rs or rs[0].get("record") != "start":
            self.broken.append("the log does not begin with its start record")
        elif rs[0].get("abi") != "v2" or rs[0].get("program") != self.name:
            raise Refused("%s: the start record is of abi %r, program %r" % (
                self.name, rs[0].get("abi"), rs[0].get("program")))
        if rs and rs[-1].get("record") == "end":
            self.exit = rs[-1].get("exit")
        else:
            self.hole(len(rs))
        if not _int(self.exit) or self.exit != 0:
            self.broken.append("the driver did not end normally")
        if [r.get("seq") for r in rs] != list(range(len(rs))):
            self.broken.append("the log's sequence numbers are not 0..n")
            there = {r["seq"] for r in rs if _count(r.get("seq"))}
            for n in set(range(min(max(there, default=0), 2 * len(rs)))) - there:
                self.hole(n)
        ids = {str(r.get("process_id")) for r in rs}
        if len(ids) > 1:
            self.broken.append("records of more than one process")
        elif not re.match(r"^%s:[1-9][0-9]*$" % re.escape(self.name), "".join(ids)):
            self.broken.append("the records name no process of this program")
        else:
            self.process_id = ids.pop()
        if any(r.get("role") != "driver" for r in rs):
            self.broken.append("a record that is not the driver's")
        self.records = []
        for n, r in enumerate(rs):
            bad = shape_faults(r)
            if bad:
                self.broken.append("line %d has no valid %s" % (n + 1, ", ".join(bad)))
            usable = set(bad) <= LABELS
            for arg in unshown(r) + argument_gaps(r) if usable else ():
                self.broken.append("%s at %s shows no %s" % (r["api"], r.get("seq"), arg))
            if not bad and datagram_cut(r):
                self.broken.append("line %d does not show its datagram whole" % (n + 1))
            r = told(dict({k: x for k, x in r.items() if k not in bad},
                          **{k: None for k in bad if k != "credential"}))
            # Without its own clause or context it is missing from either.
            self.hole(r["seq"] if _count(r.get("seq")) else n, r, usable and not set(bad) & PLACE)
            if usable:
                self.records.append(r)

    def attempts(self, keys):
        """Every record is the setup's or an instance's of this program, and
        an attempt belongs to one of them."""
        owner = {}
        for r in self.records:
            key = key_of(r)
            if key[0] == "setup":
                if key != ("setup", self.name, self.cell.get("tier", key[2]), "default") \
                        or r.get("attempt_id") != "setup":
                    self.broken.append("a setup record of another program or attempt")
                    break
            elif key not in keys:
                self.broken.append("records of %s, no instance of this program" % name_of(key))
                break
            elif owner.setdefault(r.get("attempt_id"), key) != key \
                    or r.get("attempt_id") == "setup":
                self.broken.append("attempt %s is not one instance's" % r.get("attempt_id"))
                break

    def path(self, name):
        return os.path.join(self.dir, name)


class Run:
    def __init__(self, ev, manifest):
        self.ev, self.manifest = ev, manifest
        self.meta = load(os.path.join(ev, "run.json"))
        if not isinstance(self.meta, dict):
            raise Refused("the run record is no record")
        self.errors = binary_errors(ev, self.meta)
        ran = self.meta.get("programs")
        self.ran = ran if isinstance(ran, dict) else {}
        if set(self.ran) != set(PROGRAMS):
            self.errors.append("the run's programs are not exactly this stage's")
        self.programs = {n: self.program(n)
                         for n in sorted({r["program"] for r in manifest["instances"]})}

    def program(self, name):
        """The evidence of one program, held against the run's record."""
        p = Program(self.ev, name)
        if any(r.get("run_id") != self.meta.get("run_id") for r in p.records):
            raise Refused("%s: records of another run" % name)
        p.attempts({key_of(i) for i in self.manifest["instances"] if i["program"] == name})
        p.broken += process_errors(self.meta, p, self.ran.get(name))
        return p


ARCHIVED = ("host", "library", "v1_host")
ARCHIVE = "binaries"


def recorded(meta, name):
    """The digest `run.json` records for one executable, or None."""
    bins = meta.get("binaries")
    b = bins.get(name) if isinstance(bins, dict) else None
    sha = b.get("sha256") if isinstance(b, dict) else None
    return sha if isinstance(sha, str) and matrix.SHA256_HEX.match(sha) else None


def binary_errors(ev, meta):
    """Why the run's executables are not established. A digest in the run
    record is a claim: the driver, the version 1 host and the library must be
    the archived files, the service the candidate's, amneziawg-go the
    approved build. No path of the machine that ran is opened."""
    bins = meta.get("binaries")
    if not isinstance(bins, dict) or sorted(bins) != sorted(BINARIES) \
            or not all(recorded(meta, n) for n in BINARIES):
        return ["the run recorded no identity of its executables"]
    out = []
    for name in ARCHIVED:
        try:
            sha = matrix.sha256_file(os.path.join(ev, ARCHIVE, name))
        except OSError:
            sha = None
        if sha != recorded(meta, name):
            out.append("the archived %s is not the one the run recorded" % name)
    if recorded(meta, "host") != bins["host"].get("reproduced_sha256"):
        out.append("the driver is not what the candidate's source compiles to")
    ident = meta.get("identity") if isinstance(meta.get("identity"), dict) else {}
    if recorded(meta, "responder") != ident.get(RESPONDER):
        out.append("the test service is not the candidate's")
    version = str(meta.get("awg_go_version")).split()
    if recorded(meta, "awg_go") != AWG_GO_SHA256 or "vcs.modified=false" not in version \
            or "vcs.revision=" + AWG_GO_REVISION not in version:
        out.append("the amneziawg-go peer is not the approved build")
    return out


def expected_processes(meta, name):
    """{role: what the lab must have seen it run} of one program."""
    ident = meta.get("identity") if isinstance(meta.get("identity"), dict) else {}
    library = recorded(meta, "library")
    out = {"driver": {"exe": recorded(meta, "host"), "library": library}}
    peer, keys, _ = PROGRAMS[name]
    if peer == "v1":
        out["peer"] = {"exe": recorded(meta, "v1_host"), "library": library}
    elif peer == "awg":
        out["peer"] = {"exe": recorded(meta, "awg_go")}
    if keys:
        out["service"] = {"script": ident.get(RESPONDER)}
    if name == "retarget-R":
        out["service-new"] = {"script": ident.get(RESPONDER)}
    if name.startswith("hint-"):
        out["branch"] = {"script": ident.get(EVALUATOR)}
    return out


def process_errors(meta, p, ended):
    """Why the processes of one program are not established: how the driver
    ended, by its parent and by its own last record, and what each process
    was seen to run while it ran."""
    out = []
    code = ended.get("driver_exit") if isinstance(ended, dict) and set(ended) == {"driver_exit"} \
        else None
    if not _int(code):
        out.append("the driver has no recorded exit status (%s)" % json.dumps(ended)[:120])
    elif not _int(p.exit) or code != p.exit or code != 0:
        out.append("the driver exited %d, its log ends with %s" % (code, json.dumps(p.exit)))
    try:
        seen = load(p.path("processes.json"))
    except (OSError, ValueError):
        seen = None
    want = expected_processes(meta, p.name)
    if not isinstance(seen, dict) or set(seen) != set(want) or not all(
            isinstance(x, dict) and _int(x.get("pid")) for x in seen.values()):
        return out + ["no record of the processes that ran"]
    for role, facts in sorted(want.items()):
        for what, sha in sorted(facts.items()):
            if sha is None or seen[role].get(what) != sha:
                out.append("the %s's %s is not the recorded one" % (role, what))
    if p.process_id != "%s:%d" % (p.name, seen["driver"]["pid"]):
        out.append("the driver's log is not of the process that ran")
    for role in sorted(set(want) - {"driver", "peer"}):
        rows = View(p).rows(role)
        if not rows or rows[0].get("event") != "start" or rows[0].get("pid") != seen[role]["pid"]:
            out.append("the %s's log is not of the process that ran" % role)
    return out


class Judge:
    """Collects one instance's contradictions and missing observations."""

    def __init__(self):
        self.fails, self.missing = [], []

    def fail(self, why):
        self.fails.append(why)
        return False

    def lack(self, why):
        self.missing.append(why)
        return False

    def check(self, ok, why):
        """An observation that must hold."""
        return bool(ok) or self.fail(why)

    def need(self, ok, why):
        """An observation that must exist."""
        return bool(ok) or self.lack(why)

    def count(self, ok, gap, why):
        """A number or an order that must hold. Where a `gap` in the log may
        be what is not counted, it is not proven wrong."""
        return bool(ok) or (self.lack(why) if gap else self.fail(why))

    def status(self):
        return FAIL if self.fails else INCOMPLETE if self.missing else PASS


def evaluate(manifest, run, features):
    """{instance name: {status, why, control}} and the exit status."""
    out = {}
    for inst in manifest["instances"]:
        if not set(inst["features"]) <= set(features):
            continue
        j = Judge()
        try:
            judge_instance(j, inst, run)
        except Exception as e:  # what cannot be read proves nothing by itself
            j.lack("unreadable evidence: %s: %s" % (type(e).__name__, e))
        out[name_of(key_of(inst))] = {"status": j.status(), "control": bool(inst.get("control")),
                                      "why": (j.fails + j.missing)[:12]}
    states = {v["status"] for v in out.values()}
    code = 1 if FAIL in states else 0 if states == {PASS} else 3
    return {"instances": out, "exit": code,
            "coverage": sorted(k for k, v in out.items() if v["status"] == PASS
                               and not v["control"])}


# ---------------------------------------------------------------- reading a program


def _bytes(rec, name):
    return unhex(rec.get(name)) if isinstance(rec, dict) else None


def _views(r):
    """The input records of a call that are records at all."""
    x = r.get("inputs")
    return [i for i in x if isinstance(i, dict)] if isinstance(x, list) else []


def body_of(r):
    """The decoded known part of the record a call left, or None."""
    name = OUT_RECORD.get(r["api"]) if _text(r.get("api")) else None
    out = r.get("out")
    if name is None or not isinstance(out, dict) or out.get("view") != "slot":
        return None
    return unpack(name, _bytes(out, "after"))


def input_of(r, name, record):
    """An input record of a call as it was before the call, decoded."""
    for x in _views(r):
        if x.get("name") == name:
            return unpack(record, _bytes(x, "before"))
    return None


def shown_bytes(x):
    """The bytes of an input on the side that shows more of them."""
    return max(_bytes(x, "before") or b"", _bytes(x, "after") or b"", key=len)


def shown_fields(record, raw):
    """{field: value} of the fields that `raw` covers whole."""
    whole = unpack(record, raw.ljust(RECORDS[record]["size"], b"\0"))
    return {n: whole[n] for n, (at, width) in RECORDS[record]["fields"].items()
            if at + width <= len(raw)}


def allowed(part, width, legal):
    """Whether the first bytes `part` of a little-endian value of `width`
    bytes belong to one of the `legal` values: None when they may and the
    rest is not shown."""
    if len(part) == width:
        return int.from_bytes(part, "little") in legal
    if not part or any(v.to_bytes(width, "little").startswith(part) for v in legal):
        return None
    return False


class Shown(dict):
    """What `raw` shows of a record: the fields it covers whole, and of one
    cut short whether it could still be a legal value."""

    def __init__(self, record, raw):
        dict.__init__(self, shown_fields(record, raw))
        self.raw, self.at = raw, RECORDS[record]["fields"]

    def part(self, name):
        at, width = self.at[name]
        return self.raw[at:at + width]

    def allows(self, name, legal):
        return allowed(self.part(name), self.at[name][1], legal)

    def said(self, name):
        """The field as a reason names it."""
        if name in self:
            return "%s %s" % (name, self[name])
        return "%s beginning %s" % (name, self.part(name).hex())


def broken(*allows):
    """Whether any of these checks fails, as a rule asks it: one that cannot
    be decided leaves the rule open unless another one fails."""
    if False in allows:
        return True
    if None in allows:
        raise LookupError("not shown")
    return False


def size_allowed(x, known):
    """Whether the library takes a record of the size an input gives itself:
    the one the driver noted, else the record's own first word."""
    n, sizes = x.get("declared"), range(known, MAX_RECORD + 1)
    return n in sizes if _int(n) else allowed(shown_bytes(x)[:4], 4, sizes)


def shown_of(r, name, record):
    """What an input record shows, decoded. A record cut short still tells
    the fields its bytes cover."""
    return next((shown_fields(record, shown_bytes(x)) for x in _views(r)
                 if x.get("name") == name), {})


def shown_result(r):
    """What the result a call published shows, decoded, cut short or not."""
    name, out = OUT_RECORD.get(r["api"]) if _text(r.get("api")) else None, r.get("out")
    if name is None or not isinstance(out, dict) or out.get("view") != "slot" \
            or not published(name, r.get("return")):
        return {}
    return shown_fields(name, _bytes(out, "after") or b"")


def src_size(r, unsaid):
    """The size of the datagram a call was given: as said, or `unsaid`, and
    no less than what is shown of it."""
    src = r.get("src") if isinstance(r.get("src"), dict) else {}
    size = src.get("len")
    return max(len(_bytes(src, "bytes") or b""), size if _int(size) else unsaid)


def agree(a, b, size):
    """Two byte strings that should be the same `size` bytes, either cut
    short: what both show is alike, and neither is longer."""
    a, b = a or b"", b or b""
    return max(len(a), len(b)) <= size and (a.startswith(b) or b.startswith(a))


def differing(record, raw, want):
    """The fields of `want` that the bytes `raw` contradict: a field shown
    in part contradicts with that part."""
    out = []
    for k, v in want.items():
        at, width = RECORDS[record]["fields"][k]
        part = raw[at:at + width]
        v = v if isinstance(v, bytes) else v.to_bytes(width, "little")
        if part != v[:len(part)]:
            out.append(k)
    return out


def op_of(r):
    """write, read, poll, status, secondary, ... of a call record."""
    return r["api"].split("_")[2] if r.get("record") == "call" and r["api"] in INPUTS else None


class View:
    """Decoded views of one program, each computed once."""

    def __init__(self, p):
        self.p, self._pcap, self._out, self._exposed = p, {}, None, None
        self._flows, self._rows, self._facts = {}, {}, None

    def of(self, key):
        return [r for r in self.p.records if key_of(r) == key]

    def packets(self, name):
        """[(microseconds, IP bytes)] of a complete full capture, else None."""
        if name not in self._pcap:
            try:
                got = []
                for ts, link, frame in task6_pcap.frames(self.p.path(name + ".pcap"), full=True):
                    ip = task6_pcap.ip_of(link, frame)
                    if ip:
                        got.append((int(round(ts * 1e6)), bytes(ip)))
            except task6_pcap.CaptureError:
                got = None
            self._pcap[name] = got
        return self._pcap[name]

    def datagrams(self, name, outward):
        """[(microseconds, UDP payload)] of the tunnel's own flow in one
        direction, or None without the capture."""
        flows = self.flows(name)
        return None if flows is None else [(ts, x) for ts, ends, x in flows
                                           if ends == self.ends(outward)]

    def ends(self, outward):
        """(source, destination) of the tunnel's own flow in one direction."""
        ends = (self.p.cell.get("outer_a", ":0"), self.p.cell.get("outer_b", ":0"))
        return ends if outward else ends[::-1]

    def flows(self, name):
        """[(microseconds, (source, destination), payload)] of every UDP
        datagram of a capture, or None without it."""
        if name not in self._flows:
            pkts = self.packets(name)
            self._flows[name] = None if pkts is None else [
                (ts, d[:2], d[2]) for ts, d in ((ts, outer_udp(ip)) for ts, ip in pkts) if d]
        return self._flows[name]

    def one_clock(self):
        """Whether the driver's two clocks ran together: its log and the
        captures can then be put in one order."""
        gap = [r["wall"] - r["t"] * 1000 for r in self.p.records]
        return bool(gap) and max(gap) - min(gap) <= 50_000

    def rows(self, name):
        """The records of a peer's own JSON-lines file, or None."""
        if name not in self._rows:
            try:
                with open(self.p.path(name + ".jsonl"), "rb") as f:
                    raw = f.read()
                out = [json.loads(x) for x in raw.split(b"\n") if x.strip()]
            except (OSError, ValueError):
                out = None
            self._rows[name] = out if out is not None and all(
                isinstance(x, dict) for x in out) else None
        return self._rows[name]

    def facts(self, r):
        """The path facts the context of the call `r` is bound to: those of
        its creation, as every accepted change before the call left them."""
        if self._facts is None:
            self._facts, now = {}, {}
            for x in self.p.records:
                who, op = str(x.get("subject")), op_of(x) or x.get("record")
                self._facts[id(x)] = now.get(who, {})
                if op in ("create", "path") and x.get("return") == 0:
                    v = shown_of(x, "path", "path1")
                    now[who] = {k: v[k] for k in FACTS if k in v}
                elif op == "update" and x.get("return") == 0:
                    now[who] = dict(now.get(who, {}))
                    now[who].pop("profile", None)
                    v = shown_of(x, "update", "update1")
                    now[who].update({"profile": v["new_profile"]} if "new_profile" in v else {})
                elif op == "read" and (body_of(x) or {}).get("event_flags", 0) & EV_ADOPTED \
                        and _int(x.get("return")) and x["return"] >= 0:
                    v = shown_of(x, "rx", "rx1")
                    now[who] = {k: v[k] for k in FACTS if k in v}
        return self._facts[id(r)]

    def outputs(self):
        """Every network output, in order, with the reports and sends made of
        its handle."""
        if self._out is None:
            self._out, by = [], {}
            for r in self.p.records:
                b = body_of(r)
                if r.get("record") == "call" and b and "kind" in b and r.get("return") == 0 \
                        and b["kind"] == 1 and _bytes(r.get("dst"), "output") is not None:
                    o = {"handle": b["handle"], "u": b["output_len"], "flags": b["event_flags"],
                         "deadline": b["deadline"], "raw": _bytes(r.get("dst"), "output"),
                         "rec": r, "seq": r["seq"], "now": r["now"], "events": [], "sends": []}
                    by[r.get("subject"), o["handle"]] = o
                    self._out.append(o)
                elif op_of(r) == "event":
                    e = shown_of(r, "event", "event1")
                    o = by.get((r.get("subject"), e.get("handle"))) or next(
                        (o for o in reversed(self._out) if o["handle"] == e.get("handle")
                         and None in (o["rec"].get("subject"), r.get("subject"))), None)
                    if o:
                        e = dict(dict.fromkeys(RECORDS["event1"]["fields"]), **e)
                        o["events"].append(dict(e, ret=r.get("return"), seq=r["seq"],
                                                now=r["now"], rec=r))
                elif r.get("record") == "send":
                    o = next((o for o in reversed(self._out) if o["handle"] == r.get("handle")),
                             None)
                    if o:
                        o["sends"].append(r)
        return self._out

    def exposed(self):
        """The witness files of this program that show a credential or a key
        derived from one, raw or in hex."""
        if self._exposed is None:
            needles = []
            for key in (tunnel_key(self.p.name, "a"), tunnel_key(self.p.name, "b")):
                needles += [key, key.hex().encode(), base64.b64encode(key)]
            for key_id in {KEY_ID, NEW_KEY_ID} | {
                    self.p.cell.get(k) for k in ("key_id", "new_key_id")} - {None}:
                secret = credential(self.p.name, key_id)
                for n in (secret,) + codec.r_keys(secret, key_id):
                    needles += [n, n.hex().encode()]
            self._exposed = []
            for name in sorted(os.listdir(self.p.dir)):
                with open(self.p.path(name), "rb") as f:
                    data = f.read()
                if any(n in data or n in data.lower() for n in needles):
                    self._exposed.append(name)
        return self._exposed


def outer_udp(ip):
    """(source, destination, payload) of an unfragmented IPv4 UDP packet;
    the header's own lengths bound the payload."""
    if len(ip) < 28 or ip[0] >> 4 != 4 or ip[9] != 17 or ip[6] & 0x3F or ip[7]:
        return None
    at, end = (ip[0] & 15) * 4, struct.unpack("!H", ip[2:4])[0]
    sport, dport, length = struct.unpack("!HHH", ip[at:at + 6])
    if at + length != end or end > len(ip):
        return None
    dot = [".".join(map(str, ip[a:a + 4])) for a in (12, 16)]
    return "%s:%d" % (dot[0], sport), "%s:%d" % (dot[1], dport), ip[at + 8:end]


# ---------------------------------------------------------------- admission, from the input


def ready_u(tier, s4, family=4):
    """Section 4.4: the readiness size on the 8-byte grid."""
    raw = {(3, 4): 60, (3, 6): 80, (2, 4): 172, (2, 6): 192}[tier, family] + 32 + s4
    return raw + -raw % 8


def unicast4(raw):
    a = ipaddress.IPv4Address(raw[:4])
    return not (any(raw[4:]) or a.is_multicast or a.is_unspecified or a.is_loopback
                or raw[:4] == b"\xff" * 4)


class Rules:
    """The rules one call's own inputs break, in the order of section 13.4:
    `found` is [(phase, fault, code)]. A rule about a part that is not shown
    is neither broken nor kept, and `whole` is then false."""

    def __init__(self):
        self.found, self.whole = [], True

    def rule(self, phase, code, fault, broken):
        try:
            if broken():
                self.found.append((phase, fault, code))
        except (LookupError, TypeError):
            self.whole = False

    def rules(self, phase, code, *pairs):
        for fault, broken in pairs:
            self.rule(phase, code, fault, broken)

    @property
    def names(self):
        return [f for _, f, _ in self.found if f]


def some(v, *names):
    """Whether any of these fields is not zero; one that is not shown whole
    leaves it open only while no byte of any is."""
    if any(any(v.part(n)) for n in names):
        return True
    if not set(names) <= set(v):
        raise KeyError(names)
    return False


def _record_rules(found, name, x, record, checks=(), tail=True):
    """The record phase of one input record."""
    raw = shown_bytes(x)
    v, size = Shown(record, raw), RECORDS[record]["size"]

    def extension():
        n = x["declared"]
        return any(raw[size:n]) or size < n and not raw[n - 1:n] and raw[n]
    found.rules(
        "record", -2,
        (name + "-version", lambda: broken(v.allows("abi_version", (int(record[-1]),)))),
        (name + "-flags", lambda: some(v, "flags")),
        (name + "-header-reserved", lambda: some(v, "header_reserved")),
        *[(name + "-reserved", lambda: some(v, "reserved"))]
        * ("reserved" in RECORDS[record]["fields"]),
        *[(fault, lambda bad=bad: bad(v)) for fault, bad in checks],
        *[(name + "-tail", extension)] * tail)
    return v


def _credential_rules(found, c):
    if c:
        found.rules("record", -2, ("credential-version", lambda: c["version"] != 2),
                    ("credential-reserved", lambda: not c["clean"]))


def _target_rules(found, phase, v, tier):
    """The address, port and scope rules of a tier's own fields (C2/U4)."""
    found.rules(
        phase, -3,
        ("scope", lambda: broken(v.allows("scope", (1, 2)), v.allows("inner_family", (4,)))),
        ("target", lambda: not unicast4(v["target"]) or v["target"] == v["source"]),
        ("source", lambda: not unicast4(v["source"])),
        ("port", lambda: broken(v.allows("port", (0,) if tier == 3 else range(1, 65536)))))


def _key_rules(found, phase, c):
    found.rules(phase, -3, ("key-id", lambda: c["key_id"] == 0),
                ("secret", lambda: c["secret_zero"]))


def _size_bound(v):
    return min(v["floor_u"] or 548, v["bootstrap_u"] or 548)


def create_faults(r):
    """Every rule of `create_v2` this attempt's own inputs break."""
    x, found = {i.get("name"): i for i in _views(r)}, Rules()
    cfg, pth, out = x.get("config"), x.get("path"), r.get("out")
    if not cfg or not pth or not isinstance(out, dict) or "credential" not in r:
        found.whole = False
    cfg, pth, cr = cfg or {}, pth or {}, r.get("credential")
    out = out if isinstance(out, dict) else {}
    given = [("config", cfg, 120)] + [("credential", cr, 64)] * bool(cr) + [("path", pth, 56)]
    absent = [name for name, i, _ in given if i.get("view") == "absent"]
    for name, i, _ in given + [("out", out, 0)]:
        found.rule("M1", -1, name + "-null",
                   lambda: name != "credential" and i["view"] == "absent")
        if i.get("view") != "absent" and (name != "out" or i.get("view") != "slot"):
            found.rule("M1", -1, name + "-misaligned",
                       lambda: i["align"] % (8 if name == "out" else 4))
    for name, i, known in given:
        if name not in absent:
            found.rule("M2", -1, name + "-size", lambda: broken(size_allowed(i, known)))
    if out.get("view") == "backing":
        found.rule("M3", -1, "overlap", lambda: out["of"] in x
                   and 0 <= out["offset"] < x[out["of"]]["declared"])
    c = _record_rules(found, "config", cfg, "config2", (
        ("hint-flags", lambda v: broken(v.allows("hint_features", range(2)))),
        ("profile", lambda v: broken(v.allows("profile_id", (1,))))))
    _credential_rules(found, cr)
    p = {} if "path" in absent else _record_rules(found, "path", pth, "path1")
    if "credential" in r:
        found.rules("C1", -1, ("credential-missing", lambda: not cr and c["tier"] == 2),
                    ("credential-unexpected", lambda: cr and broken(c.allows("tier", (2,)))))
    found.rule("C2", -3, "value", lambda: broken(
        c.allows("policy", range(3)), c.allows("family", (4, 6)), c.allows("tier", (0, 2, 3))))
    if "path" not in absent:
        found.rule("C2", -3, "path-value", lambda: not p.get("path", 1) or not p.get("profile", 1)
                   or broken(p.allows("family", (c["family"],))) or not p["path"]
                   or not p["profile"]
                   or p["hard_u"] + p["ip_header"] + 8 > 1500)
    if c.get("tier") == 0:
        found.rule("C2", -3, "inactive-field", lambda: some(
            c, "scope", "inner_family", "port", "target", "source"))
    elif "tier" in c:
        _target_rules(found, "C2", c, c["tier"])
        if cr and c["tier"] == 2:
            _key_rules(found, "C2", cr)
        found.rule("C3", -10, "host", lambda: c["host_features"] & 15 != 15)
    found.rule("C3", -10, "hint-host", lambda: c["hint_features"] & 1
               and c["host_features"] & 7 != 7)
    if c.get("tier"):
        found.rules("C4", -10, ("size-admission", lambda: ready_u(
            c["tier"], r.get("s4") or 0) > _size_bound(c)) if c["tier"] in (2, 3)
            else ("size-admission", bool))
        found.rule("C5", -10, "required", lambda: c["policy"] == 2)
    if not found.found and found.whole:
        found.found.append(("C5", "disabled", 1) if c["policy"] == 0 else ("attach", None, 0))
    return found


def update_faults(r, subject, clock):
    """As `create_faults`, for one `secondary_v2` call on `subject` (its
    creation record), whose owner clock stands at `clock`."""
    up, found = next((i for i in _views(r) if i.get("name") == "update"), None), Rules()
    cr = r.get("credential")
    if up is None or "credential" not in r:
        found.whole = False
    up = up or {}
    found.rule("M1", -1, "update-null", lambda: up["view"] == "absent")
    if found.found:
        return found
    found.rule("M1", -1, "update-misaligned", lambda: up["align"] % 4)
    if cr:
        found.rule("M1", -1, "credential-misaligned", lambda: cr["align"] % 4)
    found.rule("M2", -1, "update-size", lambda: broken(size_allowed(up, 80)))
    if cr:
        found.rule("M2", -1, "credential-size",
                   lambda: not CREDENTIAL_SIZE <= cr["declared"] <= MAX_RECORD)
        found.rule("M3", -1, "overlap", lambda: ("of" in cr or "offset" in cr)
                   and cr["of"] == "update" and cr["offset"] < up["declared"])
    # In a shared allocation the extension is the credential's own header.
    shared = bool(cr and ("of" in cr or "offset" in cr))
    v = _record_rules(found, "update", up, "secondary2",
                      (("unknown-mask", lambda v: broken(v.allows("mask", range(8)))),),
                      tail="credential" in r and not shared)
    _credential_rules(found, cr)
    mask = v.get("mask")
    if "credential" in r:
        found.rules("U1", -1, ("credential-missing", lambda: not cr and mask & 2),
                    ("credential-unexpected", lambda: cr and not mask & 2))
    if str(subject.get("api")).endswith("_v1"):
        found.found.append(("U2", "kind", -10))
        return found
    cfg = next((i for i in _views(subject) if i.get("name") == "config"), {})
    cfg = Shown("config2", shown_bytes(cfg))
    if mask is None:
        found.whole = False
        return found
    mask &= 7
    tier = v.get("tier") if mask & 1 else cfg.get("tier")
    if mask & 3:
        found.rule("U2", -10, "feature", lambda: cfg["host_features"] & 15 != 15
                   and tier in (2, 3))
        found.rule("U3", -10, "required", lambda: cfg["policy"] == 2)
    found.rule("U4", -3, "mask-combination", lambda: mask == 0 or mask & 4 and mask & 3)
    if mask == 4:
        found.rule("U4", -3, "nothing-configured", lambda: not cfg["tier"])
    if mask & 1:
        found.rule("U4", -3, "value", lambda: broken(v.allows("tier", (2, 3))))
        if tier in (2, 3):
            _target_rules(found, "U4", v, tier)
        found.rule("U4", -3, "r-target-only", lambda: not mask & 2 and v["tier"] == 2)
    else:
        found.rule("U4", -3, "inactive-field", lambda: some(
            v, "tier", "scope", "inner_family", "port", "target", "source"))
    if mask & 2 and cr:
        found.rule("U4", -3, "credential-tier",
                   lambda: broken((v if mask & 1 else cfg).allows("tier", (2,))))
        _key_rules(found, "U4", cr)
    if mask & 3 and tier in (2, 3):
        found.rule("U5", -10, "size-admission",
                   lambda: ready_u(tier, subject.get("s4") or 0) > _size_bound(cfg))
    found.rule("U6", -3, "clock", lambda: r["now"] < clock)
    return found


def check_trigger(j, found, e):
    """The observed inputs break exactly the fixture's rule (and its named
    second one, and one its setup cannot avoid), and the first decides the
    return."""
    want = [e["fault"]] + [e[k] for k in ("also", "inherent") if k in e]
    real = [f for f in want if f]
    got = found.found and found.names if want == [None] else [f[1] for f in found.found]
    if not j.need(found.whole, "the attempt does not hold its inputs"):
        j.check(set(got) <= set(real), "the inputs break %s, not %s" % (got, want))
        return
    j.check((got or [None]) == want, "the inputs break %s, not %s" % (got, want))
    first = found.found[0] if found.found else (None, None, None)
    j.check((first[0], first[2]) == (e["phase"], e["return"]),
            "phase %s gives %s, not %s and %d" % (first[0], first[2], e["phase"], e["return"]))


# ---------------------------------------------------------------- what every call must show


MAX_U = 65507
ENTERED = (-7, -8, -14)  # refused, but only after the call's time was taken
FACTS = ("path", "profile", "hard_u", "ip_header", "qualification", "family")
IP_HEADERS = {4: range(20, 61, 4), 6: range(40, 1281, 8)}
RESERVED = ("path_header_reserved", "reserved", "path_reserved")
BITS = {"qualification": 31, "receive_flags": 3, "address_flags": 3, "hint_features": 1,
        "quote_flags": 1}
# The fields an event of each kind uses besides its handle and binding.
EVENT_USES = {SENT: ("accepted", "actual_u"), WOULD_BLOCK: (), REFUSED: ("code", "limit_u"),
              UNKNOWN: (), WRITABLE: (), 6: ()}


def header_faults(record, raw, declared):
    """What the shown bytes of a record break of the rules every record has:
    its own version, no flags, and an extension of zeros."""
    v = Shown(record, raw)
    return [v.said(k) for k, own in (("abi_version", int(record[-1])), ("flags", 0))
            if v.allows(k, (own,)) is False] \
        + ["header_reserved bytes"] * any(raw[12:16]) \
        + ["an extension that is not zero"] * any(raw[RECORDS[record]["size"]:declared])


def body_faults(record, raw):
    """And of its own record rules: reserved bytes, unknown bits and, inside
    a reception, the embedded path's header."""
    v = Shown(record, raw)
    out = ["%s bytes" % k for k in RESERVED if k in v.at and any(v.part(k))]
    legal = dict({k: range(b + 1) for k, b in BITS.items()}, path_version=(1,), path_flags=(0,),
                 mask=range(8 if record == "secondary2" else 4))
    return out + [v.said(k) for k in legal if k in v.at and v.allows(k, legal[k]) is False]


def value_faults(record, raw):
    """And of the values the call checks before it does anything."""
    v, out, sizes = Shown(record, raw), [], range(1, MAX_U + 1)

    def bad(k, legal):
        if v.allows(k, legal) is False:
            out.append(v.said(k))

    def zero(k):
        if v.get(k) == 0:
            out.append(v.said(k))
    if record == "limits1":
        for k in ("transport_u", "control_u", "candidate_u"):
            bad(k, sizes)
    if record in ("path1", "rx1"):
        zero("path")
        zero("profile")
        bad("hard_u", sizes)
        either = [*IP_HEADERS[4], *IP_HEADERS[6]]
        bad("ip_header", IP_HEADERS.get(v.get("family"), either))
    if record in ("path1", "rx1", "config1"):
        bad("family", (4, 6))
    if record == "rx1":
        bad("source_family", [f for f in (4, 6) if f == v.get("family")])
        bad("source_port", range(1, 65536))
        if v.get("source_family") == 4 and any(raw[84:96]):
            out.append("source_address beyond IPv4")
    if record == "config1":
        bad("policy", range(3))
    if record == "inner1" and v.part("address_flags"):
        # The two known bits are in the first byte.
        out += ["%s its flags do not name" % k for k, bit in (("ipv4", 1), ("ipv6", 2))
                if any(v[k]) and not v.part("address_flags")[0] & bit]
    if record == "update1" and "mask" in v:
        for k, bit in (("padding_mtu", 1), ("keepalive_low", 2), ("keepalive_high", 2)):
            if not v["mask"] & bit:
                bad(k, (0,))
    if record == "event1":
        bad("kind", EVENT_USES)
        for k in ("code", "accepted", "actual_u", "limit_u"):
            if k not in EVENT_USES.get(v.get("kind"), (k,)):
                bad(k, (0,))
        if v.get("kind") == 6:
            bad("handle", (0,))
        elif "kind" in v:
            zero("handle")
    return out


def input_faults(api, ret, name, x):
    """The rules of section 13.4 that an input breaks although the call's
    return shows it passed them. Version 1 calls check a record at a time:
    their refusals prove less."""
    record, raw = INPUT_RECORD.get((api, name)), shown_bytes(x)
    if record is None or not _int(ret):
        return []
    v2 = api.endswith("_v2")
    headers = ret not in (-1, -2)
    memory, bodies = (ret != -1, headers) if v2 else (headers, headers and ret != -3)
    out, n = [], x.get("declared")
    if memory and not _int(n) and size_allowed(x, KNOWN[api, name]) is False:
        out.append("at %s bytes" % (int.from_bytes(raw[:4], "little") if len(raw) > 3
                                    else "a size beginning " + raw[:4].hex()))
    if memory and _int(x.get("align")) and x["align"] % 4:
        out.append("with a misaligned address")
    if (memory if v2 else bodies) and record == "rx1":
        v = Shown(record, raw)
        out += ["with " + v.said("path_size")] * (v.allows("path_size", (56,)) is False)
    more = []
    if headers:
        more += header_faults(record, raw, n if _int(n) else len(raw))
    if bodies:
        more += body_faults(record, raw)
    if ret >= 0 or ret in ENTERED:
        more += value_faults(record, raw)
    return out + ["with " + why for why in more]


def input_whole(x):
    """An input's record holds every byte the call may read, before and
    after: the declared record with its extension, or only the header when the
    declared size itself is refused. A header is no evidence of a body."""
    a, b, n = _bytes(x, "before"), _bytes(x, "after"), x.get("declared")
    return a is not None and b is not None and _int(n) and len(a) == len(b) \
        and len(a) >= (n if 16 <= n <= MAX_RECORD else 16)


def bytes_shown(j, raw, n, what):
    """`raw` is all `n` bytes: fewer are not shown, more contradict."""
    if j.need(raw is not None and _int(n) and len(raw) >= n, "%s are not shown whole" % what):
        return j.check(len(raw) == n, "%s: %d for %d" % (what, len(raw), n))
    return False


def check_inputs(j, r):
    """The call is of the entry point it names, and shows each of its
    arguments: the bytes before and after, or that it was NULL, which only a
    pointer refusal may show."""
    api, ret = r.get("api"), r.get("return")
    where = "%s at %s" % (api, r.get("seq"))
    if not j.need(api in INPUTS, "%s: no entry point of this library" % where):
        return
    if j.need(_int(r.get("api_version")), "%s: no version" % where):
        j.check(api.endswith("_v%d" % r["api_version"]), "%s: said to be version %d" % (
            where, r["api_version"]))
    got = _views(r)
    names = [i.get("name") for i in got]
    j.need(tuple(names) == INPUTS[api] and isinstance(r.get("inputs"), list),
           "%s: the inputs shown are %s" % (where, names))
    for i in got:
        if i.get("view") == "absent":
            j.check(ret == -1, "%s: accepted no %s" % (where, i.get("name")))
            continue
        # What is shown may contradict, however much is not.
        a, b, raw = _bytes(i, "before") or b"", _bytes(i, "after") or b"", shown_bytes(i)
        what, n = "%s: input %s" % (where, i.get("name")), i.get("declared")
        j.check(i.get("unchanged") is not False and (b.startswith(a) or a.startswith(b)),
                "%s changed" % what)
        j.check(not _int(n) or allowed(raw[:4], 4, (n,) if 0 <= n < 1 << 32 else ()) is not False,
                "%s declares another size" % what)
        j.check(ret == -1 or not _int(n) or KNOWN.get((api, i.get("name")), 16) <= n
                <= MAX_RECORD, "%s was taken at %s bytes" % (what, n))
        for why in input_faults(api, ret, i.get("name"), i):
            j.fail("%s was taken %s" % (what, why))
        j.need(input_whole(i) and i.get("view") in ("slot", "backing")
               and _int(i.get("align")) and _flag(i.get("unchanged")),
               "%s is not shown whole" % what)
    if api in (API % ("create", 2), API % ("secondary", 2)):
        if j.need("credential" in r, "%s: the credential argument is not shown" % where) \
                and r["credential"]:
            j.check(r["credential"]["unchanged"], "%s: the credential changed" % where)
    for name, ops_ in (("src", ("write", "read")), ("quote", ("hint",))):
        if api.split("_")[2] in ops_:
            x = r.get(name)
            bytes_shown(j, _bytes(x, "bytes"), x.get("len") if isinstance(x, dict) else None,
                        "%s: the %s bytes" % (where, name))


def check_reception(j, p, r, what, claimed=True):
    """The facts a read was given are those of the peer's datagram, on the
    path its context is bound to, and its result names that path. A `claimed`
    receipt rests on all of them; otherwise the library accepted the
    datagram, which it also does for one cut short and for a candidate
    path's."""
    x = next((x for x in _views(r) if x.get("name") == "rx"), {})
    raw, facts = shown_bytes(x), p.view.facts(r)
    v = shown_fields("rx1", raw)
    size = v.get("original_u", 0)
    j.need(set(FACTS) <= set(facts), "%s: the path of its context is not shown" % what)
    host, port = p.cell.get("outer_b", "0.0.0.0:0").rsplit(":", 1)
    want = dict(facts, source_family=4, source_port=int(port), receive_flags=0,
                source_address=bytes(map(int, host.split("."))) + bytes(12),
                original_u=src_size(r, size))
    if claimed:
        b = shown_result(r)
        j.check(all(b[k] == facts[k] for k in ("path", "profile") if k in b and k in facts),
                "%s: the read's result is not of the path in use" % what)
    else:
        if v.get("path", 0) > facts.get("path", v.get("path", 0)):
            for k in set(FACTS) - {"profile"}:
                want.pop(k, None)
        if v.get("receive_flags", 0) & 1:
            want.update(receive_flags=1, original_u=max(want["original_u"], size))
    for k in differing("rx1", raw, want):
        j.fail("%s: the read was given another source, size or path (%s)" % (what, k))


CLASS = {EV_PROBE: "candidate_u", EV_CONTROL: "control_u", EV_APPLICATION: "transport_u"}


def check_ceiling(j, p, r):
    """A network output is of one class and no larger, as a whole UDP
    payload, than that class's cap of the very call that produced it."""
    b, dst = shown_result(r), _bytes(r.get("dst"), "output") or b""
    if op_of(r) not in ("write", "read", "poll") or r.get("return") != 0 \
            or b.get("kind") != 1 or "event_flags" not in b:
        return
    where = "%s at %s" % (r["api"], r["seq"])
    cls = [c for bit, c in CLASS.items() if b["event_flags"] & bit]
    if not j.check(len(cls) == 1, "%s: an output not of one class" % where):
        return
    s4, u = creation(p, r).get("s4") or 0, max(len(dst), b["output_len"])
    if cls == ["control_u"] and u == 32 + s4 and b"\4\0\0\0".startswith(dst[s4:s4 + 4]):
        # A keepalive: no control datagram, no application's either. Without
        # its type it may be a control datagram: only both caps bind.
        cls = ["transport_u"] + cls * (len(dst) < s4 + 4)
    limits = Shown("limits1", next((shown_bytes(x) for x in _views(r)
                                    if x.get("name") == "limits"), b""))
    j.check(any(limits.allows(c, range(u, MAX_U + 1)) is not False for c in cls),
            "%s: an output of U %d over its call's %s" % (
                where, u, " and ".join(limits.said(c) for c in cls)))


def published(name, ret):
    """Whether a call returning `ret` writes its output record's body."""
    return ret == 0 if name.startswith("status") else ret not in (-1, -2)


def check_output(j, r, probe=False):
    """Section 13.4's byte regions for one call: what may be written is
    complete, everything else is the byte it was."""
    api, ret, out = r.get("api"), r.get("return"), r.get("out")
    where = "%s at %s" % (api, r.get("seq"))
    if not probe:
        check_inputs(j, r)
    name = OUT_RECORD.get(api)
    if name is None:
        j.check(out is None, "%s: a code-only call with an output record" % where)
        return
    if not j.need(isinstance(out, dict) and out.get("view") in ("slot", "backing", "absent"),
                  "%s: no output evidence" % where):
        return
    j.check(out.get("name") in (None, name), "%s: the record is a %s" % (where, out.get("name")))
    if out.get("view") == "absent":
        j.check(ret == -1 and "after" not in out, "%s: an absent record was read" % where)
    else:
        a, b = _bytes(out, "before"), _bytes(out, "after")
        size, off = RECORDS[name]["size"], out.get("offset", 0)
        n = min(len(a or b""), len(b or b""))  # what both sides show may contradict
        if n and not published(name, ret):
            j.check(a[:n] == b[:n], "%s: returned %s and wrote" % (where, ret))
        elif n:
            j.check(a[:min(n, 16)] == b[:min(n, 16)] and a[size:n] == b[size:n],
                    "%s: the header or the extension changed" % where)
        if not j.need(a is not None and b is not None and len(a) == len(b)
                      and _int(out.get("declared")) and _int(off) and _int(out.get("align"))
                      and len(a) >= off + max(out["declared"], size),
                      "%s: the output record is not shown whole" % where):
            return
        if published(name, ret):
            j.check(out["view"] == "slot", "%s: published through a refused argument" % where)
            j.need(set(a[16:size]) == {0xA5}, "%s: the body was not marked before" % where)
            check_body(j, where, name, ret, unpack(name, b))
    if name.startswith("status") and ret == 0:
        j.check(deadline_valid(r), "%s: the next deadline is not one" % where)
    dst = r.get("dst")
    if name.startswith("status") or not j.need(isinstance(dst, dict) and _int(dst.get("len")),
                                               "%s: no destination" % where):
        return
    body = body_of(r) or {}
    if "of" in dst:
        return
    if "output" in dst:
        raw = _bytes(dst, "output")
        n = body.get("output_len", 0) if published(name, ret) else 0
        if not j.need(raw is not None and _flag(dst.get("clean")),
                      "%s: no destination bytes" % where):
            return
        # A read decrypts in place and leaves the rest of dst unspecified
        # (contract 5.1a); a write or a poll owns its output alone.
        j.check(len(raw) <= n
                and (name.startswith("result") and op_of(r) == "read" or dst.get("clean") is True),
                "%s: the destination is not the %d bytes it owns" % (where, n))
        j.need(len(raw) >= n, "%s: the output is not shown whole" % where)
    elif j.need("before" in dst and "after" in dst, "%s: no destination bytes" % where):
        a, b = _bytes(dst, "before") or b"", _bytes(dst, "after") or b""
        j.check(ret == 0 or agree(a, b, dst["len"]),
                "%s: returned %s and wrote the destination" % (where, ret))
        j.need(len(a) == len(b) == dst["len"], "%s: the destination is not shown whole" % where)


def check_body(j, where, name, ret, v):
    for f in ("reserved", "reserved0"):
        j.check(not any(v.get(f, b"")), "%s: reserved bytes are not zero" % where)
    if not name.startswith("result"):
        return
    j.check(v["code"] == (-ret if ret < 0 else 0), "%s: code %d for return %d" % (
        where, v["code"], ret))
    if ret < 0 and not v["event_flags"] & 3:
        # Only -12 and -13 end the packet they refuse (DPLPMTUD_FFI.md, Results).
        fields = ("kind", "handle", "output_len") + (() if ret in (-12, -13) else ("consumed",))
        j.check(not any(v[f] for f in fields), "%s: a refusal with an output" % where)
    j.check(not v["event_flags"] & ~2047 and v.get("disposition", 0) <= 7,
            "%s: undefined flags" % where)


def verify_creation(j, c):
    """A token stands for a context only when the creation shows it: return
    0, a new pointer in a valid slot, and a status call on that pointer."""
    where = "creation of %s" % c.get("subject")
    out, probe = c.get("out"), c.get("probe")
    out = out if isinstance(out, dict) else {}
    j.check(c.get("return") == 0, "%s: returned %s" % (where, c.get("return")))
    check_inputs(j, c)
    if c.get("api") == API % ("create", 2):
        found = create_faults(c)
        j.need(found.whole, "%s: its inputs are not shown" % where)
        j.check(not found.names, "%s: accepted although it breaks %s" % (where, found.names))
    j.need(out.get("view") == "slot" and isinstance(c.get("live"), list)
           and all(pointer(out.get(k)) for k in ("before", "after", "sentinel")),
           "%s: no slot evidence" % where)
    if out.get("view") == "slot":
        preset = {pointer(out.get(k)) for k in ("before", "sentinel")} - {None}
        new = pointer(out.get("after"))
        j.check(len(preset) < 2 and (new is None or int(new, 16) and new not in preset
                                     and new not in (c.get("live") or ())),
                "%s: no new pointer was published" % where)
    if j.need(isinstance(probe, dict), "%s: attachment was not verified" % where):
        api, at = probe.get("api"), {pointer(out.get("after")), pointer(probe.get("pointer"))}
        j.check(probe.get("return") in (None, 0) and len(at - {None}) < 2
                and (None in (api, c.get("api_version"))
                     or str(api).endswith("_status_v%s" % c["api_version"]))
                and probe.get("now") in (None, c["now"]),
                "%s: the attachment probe is not of this context" % where)
        if probe.get("return") == 0 and api in OUT_RECORD:
            check_output(j, dict(probe, seq=c.get("seq"), now=c["now"]), probe=True)


def mark_of(j, r):
    """The record is marked a control exactly when its own clause is one."""
    if j.need(_flag(r.get("control")), "record %s says not whether it is a control" % r["seq"]):
        j.check(r["control"] == ((r.get("case"), r.get("subcase")) in CONTROLS),
                "record %s: its control mark is not its clause's" % r["seq"])


def check_provenance(j, inst, p, rows):
    """E-2 to E-4 and E-7 for the actions in `rows`: each on one live context
    whose creation, the setup's or the clause's own, is evidence as well."""
    for r in rows:
        mark_of(j, r)
    ended = {r.get("subject"): r["seq"] for r in reversed(p.records) if op_of(r) == "destroy"}
    made = {}
    for c in p.records:
        if c.get("record") == "create" and c.get("subject") not in (None, "none"):
            made.setdefault(c["subject"], []).append(c)
    seen = set()
    for r in rows:
        if r.get("record") == "create" and r.get("subject") not in (None, "none"):
            token = r["subject"]
        elif r.get("record") == "call":
            token = r.get("subject")
        else:
            continue
        cs = made.get(token, [])
        if not j.need(cs, "%s has no creation record" % token):
            return
        c = cs[0]
        by = str(c.get("api")).split("wireguard_pmtu_")[-1]
        if token not in seen:
            seen.add(token)
            j.check(len(cs) == 1, "%s was created twice" % token)
            j.check(c.get("api_version") in (None, int(by[-1]))
                    and c.get("subject_created_by") in (None, by),
                    "%s: falsified constructor" % token)
            j.check(by == inst["subject"], "provenance_mismatch: %s is by %s, the clause takes %s"
                    % (token, by, inst["subject"]))
            mine = {key_of(x) for x in rows} | {("setup", p.name, None, "default")}
            j.check(c.get("case") == "setup" or any(
                all(None in (a, b) or a == b for a, b in zip(key_of(c), key)) for key in mine),
                    "%s was created by another clause" % token)
            verify_creation(j, c)
        j.check(r["seq"] <= ended.get(token, r["seq"]), "%s used after its end" % token)
        if j.need(_text(r.get("subject_created_by")), "record %s names no constructor" % r["seq"]) \
                and r["subject_created_by"] != by:
            j.fail("%s at %s: subject said to be by %s, created by %s" % (
                r.get("api"), r.get("seq"), r.get("subject_created_by"), by))
        j.check(r["seq"] >= c["seq"], "%s used before its creation" % token)


def check_clock(j, p, rows):
    """The time each context was entered at never goes back. A call that
    returned 0 or more, or a refusal that comes after the entry, took its
    `now`; every other refusal may name any time and moves nothing."""
    mine, last = {id(r) for r in rows}, {}
    for r in p.records:
        op, ret, was = op_of(r) or r.get("record"), r.get("return"), last.get(r.get("subject"))
        if op != "create" and (op_of(r) is None or op == "destroy") or not _int(ret) \
                or not (ret >= 0 or op != "create" and ret in ENTERED):
            continue
        if was and {id(was), id(r)} & mine:
            j.check(r["now"] >= was["now"], "%s at %d was admitted at %d, %s at %d before it"
                    " at %d" % (r["api"], r["seq"], r["now"], was["api"], was["seq"], was["now"]))
        if was is None or r["now"] >= was["now"]:
            last[r["subject"]] = r
        if op_of(r) == "status" and id(r) in mine:
            j.need(r["now"] <= r["t"], "%s at %d: its time is not the driver's" % (
                r["api"], r["seq"]))


def judge_instance(j, inst, run):
    p, key = run.programs[inst["program"]], key_of(inst)
    for why in run.errors + ["%s: %s" % (p.name, x) for x in p.broken]:
        j.lack(why)
    if not p.records:
        return
    if p.view is None:
        p.view = View(p)
    own = p.view.of(key)
    if inst["span"] == "program" and not own:
        own = p.records if inst["case"] in WHOLE_PROGRAM else []
    if not j.need(own, "no record of this instance"):
        return
    if own is not p.records:
        j.need(len({str(r.get("attempt_id")) for r in own}) == 1, "more than one attempt")
    rows = own
    # The setup's actions are the clause's too, where its context is theirs.
    made = {r.get("subject") for r in p.records
            if r.get("record") == "create" and r.get("case") == "setup"}
    if own is not p.records and (inst["span"] == "program" or made & {
            r.get("subject") for r in own if r.get("record") == "call"}):
        rows = [r for r in p.records if r.get("case") == "setup" or key_of(r) == key]
    lib = (run.meta.get("binaries") or {}).get("library") or {}
    j.need(lib.get("path") and p.records[0].get("library") == lib["path"],
           "the driver did not load the candidate's library")
    for name in p.view.exposed():
        j.fail("%s shows a credential" % name)
    check_provenance(j, inst, p, rows)
    check_clock(j, p, rows)
    for r in rows:
        if r.get("record") == "call":
            check_output(j, r)
            check_ceiling(j, p, r)
            flags = shown_result(r).get("event_flags", 0) if op_of(r) == "read" else 0
            if flags & (EV_ACCEPTED | EV_CONSUMED):
                check_reception(j, p, r, "%s at %d" % (r["api"], r["seq"]),
                                bool(flags & EV_CONSUMED))
        if r.get("record") == "error":
            j.lack("the driver reported: %s" % r.get("what"))
    CLAUSES[inst["case"], inst["subcase"].split(".")[0]](j, inst, p, own, run)


# ---------------------------------------------------------------- helpers of the clauses


def only(j, rows, what):
    """The one record of `rows`, or None with the reason recorded."""
    if not j.need(rows, "no " + what):
        return None
    j.need(len(rows) == 1, "%d records of %s" % (len(rows), what))
    return rows[0]


def ops(rows, *names, version=None):
    return [r for r in rows if op_of(r) in names
            and (version is None or r.get("api_version") == version)]


def statuses(rows):
    """[(record, decoded)] of every successful status call."""
    return [(r, body_of(r)) for r in ops(rows, "status") if r.get("return") == 0 and body_of(r)]


def around(j, rows, r, what="the call"):
    """The status right before and right after `r`, taken at one time."""
    before = [s for s in statuses(rows) if s[0]["seq"] < r["seq"]]
    after = [s for s in statuses(rows) if s[0]["seq"] > r["seq"]]
    if not j.need(before and after, "no status on both sides of " + what):
        return None, None
    return before[-1], after[0]


def deadline_valid(r):
    """A status call's next deadline: absent and zero, or present and not
    before the time the call was admitted at."""
    v = body_of(r)
    if not v or r["return"] != 0:
        return False
    return v["deadline"] >= r["now"] if v["value_flags"] & HAS_DEADLINE else v["deadline"] == 0


def same_status(a, b, end=None):
    """Two accepted status calls of one `now`, `a` before `b`, tell the same,
    byte for byte. One field may differ: a deadline present in both, where it
    is a WireGuard timer -- `now` plus the wait that timer has left on the
    library's own clock, rounded up. It can only have shrunk, by the real
    time between the calls, and never below `now`."""
    if not body_of(a) or not body_of(b):
        return True  # a gap, and named as one where the call itself is judged
    if a["now"] != b["now"] or not (deadline_valid(a) and deadline_valid(b)):
        return False
    one, two = (bytearray(_bytes(r["out"], "after")[16:end]) for r in (a, b))
    x, y = body_of(a), body_of(b)
    passed = b["wall"] - a["wall"]
    if x["value_flags"] & y["value_flags"] & HAS_DEADLINE and a["seq"] < b["seq"] \
            and 0 <= passed and 0 <= x["deadline"] - y["deadline"] <= passed // 1000 + 2:
        at, width = RECORDS["status2"]["fields"]["deadline"]
        one[at - 16:at - 16 + width] = two[at - 16:at - 16 + width] = bytes(width)
    return one == two


def unchanged(j, rows, r, what="the call"):
    a, b = around(j, rows, r, what)
    if a and j.need(a[0]["now"] == b[0]["now"], "the two status calls are not of one time"):
        j.check(same_status(a[0], b[0]), "%s changed the status" % what)
    return a, b


def creation(p, r):
    return next((c for c in p.records if c.get("record") == "create"
                 and c.get("subject") == r.get("subject") != "none"), {})


def config_of(p, r):
    cfg = next((i for i in _views(creation(p, r)) if i.get("name") == "config"), None)
    return unpack("config2", _bytes(cfg, "before")) or {}


def text4(raw):
    return ".".join(map(str, raw[:4]))


# ---------------------------------------------------------------- V2-01, V2-02, V2-03


def judge_lifecycle(j, inst, p, rows, run):
    e, v = inst["expect"], p.view
    setup = [o for o in v.outputs() if o["rec"].get("case") == "setup"]
    canceled = {b["handle"] for r in p.records for b in [body_of(r)] if b and b.get("kind") == 6}
    j.need(setup, "no network output")
    for o in setup:
        ends = [x for x in o["events"] if x["kind"] in (SENT, REFUSED, UNKNOWN)]
        j.check(len(ends) < 2, "handle %d has %d terminal reports" % (o["handle"], len(ends)))
        j.count(ends or o["handle"] in canceled, p.hides({"report", "output"}, None, o["handle"]),
                "handle %d has no terminal report" % o["handle"])
        j.check(all(s["accepted"] < o["deadline"] for s in o["sends"]),
                "handle %d was sent after its deadline" % o["handle"])
    done = [s for _, s in statuses(p.records) if s["confirmed_u"] and s["value_flags"] & 4]
    if j.need(done, "nothing was confirmed"):
        s = done[0]
        got = {k: s[k] for k in ("tier", "scope", "confirmed_u", "capability")}
        j.check(got == {k: e[k] for k in got}, "the first confirmation is %r" % got)
    peer = v.rows("peer")
    j.need(peer and any(x.get("create") == 0 for x in peer)
           and any(isinstance(x.get("status"), dict) and x["status"].get("confirmed", 0) >= 1200
                   for x in peer), "the version 1 peer shows no confirmed context")
    a, b = v.packets("tun-a"), v.packets("tun-b")
    if j.need(a is not None and b is not None, "no complete capture of both tunnels"):
        src, dst = p.cell.get("source"), p.cell.get("target")

        def echoes(pkts, kind, s, d):
            return {x[20:] for _, x in pkts if len(x) >= 28 and x[9] == 1 and x[20] == kind
                    and (text4(x[12:16]), text4(x[16:20])) == (s, d)}
        wrote = {(_bytes(r, "bytes") or b"")[20:] for r in p.records
                 if r.get("record") == "tun" and r.get("dir") == "write"}
        j.need(echoes(a, 8, src, dst) & echoes(b, 8, src, dst),
               "no application packet crossed from A to B")
        j.need(echoes(b, 0, dst, src) & echoes(a, 0, dst, src) & wrote,
               "no application packet crossed from B to A")


def ledger(j, p, rows):
    """`outstanding` and `pending` of every status against the outputs the
    host itself holds, from the calls alone."""
    held = {}
    for r in rows:
        if r.get("record") != "call":
            continue
        # A call at or after its deadline ends an unsent output.
        held = {h: d for h, d in held.items() if r["now"] < d}
        b = body_of(r)
        if op_of(r) in ("write", "read", "poll") and b and b["kind"] == 1:
            j.need(b["event_flags"] & 256, "discovery was not idle")
            held[b["handle"]] = b["deadline"]
        elif op_of(r) == "event":
            e = shown_of(r, "event", "event1")
            if e.get("kind") in (SENT, REFUSED, UNKNOWN) and r["return"] in (0, -14):
                held.pop(e.get("handle"), None)
        elif op_of(r) == "status" and b and r["return"] == 0:
            j.count((b["outstanding"], b["pending"]) == (len(held), 0),
                    p.hides({"report", "output"}, {key_of(x) for x in rows}, None, r["seq"]),
                    "status at %d: %d outstanding, %d pending; the host holds %d" % (
                        r["seq"], b["outstanding"], b["pending"], len(held)))


def own_action(j, rows, r, what):
    """The record is one of the attempt `rows`: neither the setup nor another
    clause lends an attempt what it has to show itself."""
    return j.need(any(r is x for x in rows), "%s is not of this attempt" % what)


def own_output(j, rows, o, what):
    """An attempt's output, with every send and report of its handle."""
    for x in [o["rec"]] + o["sends"] + [e["rec"] for e in o["events"]]:
        own_action(j, rows, x, "record %d of the %s" % (x["seq"], what))
    return o


def first_output(j, p, rows, what="output"):
    ids = {r["seq"] for r in rows}
    o = only(j, [o for o in p.view.outputs() if o["seq"] in ids][:1], what)
    return o and own_output(j, rows, o, what)


def judge_blocked(j, inst, p, rows, run):
    o = first_output(j, p, rows)
    if not o:
        return
    names = {SENT: "sent", WOULD_BLOCK: "would_block", WRITABLE: "writable"}
    got = [names.get(x["kind"]) for x in o["events"]]
    want = [x[0] for x in inst["expect"]["events"]]
    if j.need(got == want, "the reports are %s, not %s" % (got, want)):
        j.check([x["ret"] for x in o["events"]] == [x[1] for x in inst["expect"]["events"]],
                "a report was refused")
        s = only(j, o["sends"], "send")
        if s:
            j.check(o["events"][1]["seq"] < s["seq"] < o["events"][2]["seq"],
                    "it was not sent between Writable and Sent")
            same_bytes(j, s, o, "the bytes sent are not the bytes returned")
    j.need(len(statuses(rows)) >= 5, "no status around every step")
    ledger(j, p, rows)


def judge_wakes(j, inst, p, rows, run):
    slack = p.records[0].get("slack_ms", 0)
    j.check(0 < slack <= 100, "the declared slack is %r ms" % slack)
    advertised, said, held, ran, by_deadline = 0, -1, {}, 0, 0
    for r in p.records:
        b = body_of(r)
        if r.get("record") == "call":
            held = {h: d for h, d in held.items() if r["now"] < d}
            if op_of(r) == "event":
                e = shown_of(r, "event", "event1")
                if e.get("kind") in (SENT, REFUSED, UNKNOWN):
                    held.pop(e.get("handle"), None)
            elif b and b.get("kind") == 1:
                held[b["handle"]] = b["deadline"]
            elif b and published(OUT_RECORD[r["api"]], r["return"]) and r["return"] >= 0:
                advertised, said = b["deadline"], r["seq"]
        if r.get("record") != "wake":
            continue
        ran += 1
        j.check(r.get("limit") is None or r.get("case") == "V2-13",
                "a sleep outside the holding clauses has the driver's own limit")
        due = min([x for x in [advertised, r.get("limit")] + list(held.values()) if x],
                  default=None)
        j.count(r["until"] == due, p.hides({"report", "output"}, before=r["seq"])
                or p.hides({"call"}, before=r["seq"], after=said),
                "slept until %s, the library's next deadline is %s" % (r["until"], due))
        j.check(r["at"] <= r["until"] + slack, "woke %d ms after a deadline" % (
            r["at"] - r["until"]))
        by_deadline += r["reason"] == "deadline"
    j.need(ran and by_deadline, "no sleep ended by an advertised deadline")


def judge_region(j, inst, p, rows, run):
    e, f = inst["expect"], inst["fixture"]
    record, op = OUT_RECORD[e["api"]], e["api"].split("_")[2]
    tries = ops(rows, op, version=2)
    if op == "status":
        j.need(len(tries) == 3, "%d status calls, not the control between two" % len(tries))
        r = tries[1] if len(tries) == 3 else None
    else:
        r = only(j, tries, "%s call" % op)
    if r is None:
        return
    j.check(r["return"] == e["return"], "returned %s, not %d" % (r["return"], e["return"]))
    a, b = unchanged(j, rows, r)
    out = r.get("out")
    if not j.need(isinstance(out, dict), "the record is not shown") or not j.check(
            out.get("view") in (None, e.get("view", "slot")), "the record's view is %r"
            % out.get("view")) or out.get("view") is None:
        return
    size = RECORDS[record]["size"]
    if out["view"] != "absent":
        declared, off = e.get("declared", 116 if "overlap" in f else size), out.get("offset", 0)
        raw = _bytes(out, "before") or b""
        want = bytearray(struct.pack("<IIII", declared, 2, 0, 0) + bytes(size - 16)
                         + bytes(max(0, declared - size)))
        x = e.get("fault")
        if x:
            width = 4 if "word" in x else 1
            want[x["offset"]:x["offset"] + width] = x.get("word", x.get("byte")).to_bytes(
                width, "little")
        got = raw[off:off + len(want)] if _int(out.get("offset", 0)) \
            and (out["view"] == "slot" or "offset" in out) else b""
        j.check(want[:16].startswith(got[:16]) and got[size:] == want[size:len(got)]
                and out.get("declared") in (None, declared), "the record is not this control's")
        j.need(len(got) >= 16, "the record's header is not shown")
        j.need(set(got[16:size]) == {0xA5}, "the body was not marked before the call")
        j.check(not _int(out.get("align")) or bool(out["align"] % 4) == f.endswith("misaligned"),
                "wrong alignment")
        dst = r.get("dst")
        if op == "status" or j.need(isinstance(dst, dict), "the destination is not shown"):
            dst = dst or {}
            over = dst.get("of") == record and 0 <= dst.get("offset", -1) < declared
            j.check(over == ("overlap" in f) or ("of" in dst) != ("offset" in dst),
                    "the destination %s the record"
                    % ("overlaps" if over else "does not overlap"))
    if not a or "publish" not in e:
        return
    v = body_of(r)
    if not v:
        return
    if f == "semantic-write":
        inner = shown_of(r, "inner", "inner1")
        if j.need(inner, "no inner facts"):
            j.check(any(inner.get("ipv4", b"\1")) and not inner.get("address_flags", 0) & 1,
                    "the inner facts are not this control's")
        j.check(_bytes(out, "after")[16:size] == pack(record, code=e["code"])[16:],
                "an early refusal shows more than its code")
    elif op == "status":
        j.check(same_status(a[0], r, size),
                "the published status is not the same-time snapshot")
    else:
        s = a[1]
        want = dict({k: s[k] for k in ("path", "session", "profile", "evidence", "deadline",
                                       "reason")},
                    kind=0, handle=0, output_len=0, required_len=0, consumed=0, disposition=0)
        got = {k: v[k] for k in want}
        j.check(got == want, "the idle result is %r, the status says %r" % (got, want))


def judge_old_calls(j, inst, p, rows, run):
    e = inst["expect"]
    r = only(j, [r for r in rows if r.get("api") == e["api"]], e["api"])
    if not r:
        return
    j.check(r["return"] == e["return"], "returned %s, not %d" % (r["return"], e["return"]))
    if inst["subcase"] != "S3":
        unchanged(j, rows, r, "a refused version 1 call")
        if inst["fixture"] in ("write", "default"):
            j.need((r.get("out") or {}).get("declared", 0) > RECORDS[OUT_RECORD[e["api"]]]["size"],
                   "no extension was given")
        return
    a, b = around(j, rows, r)
    if not a:
        return
    a, b = a[1], b[1]
    if inst["fixture"] == "path":
        x = shown_of(r, "path", "path1")
        if j.need("path" in x, "the new path is not shown"):
            j.check(a["path"] != x["path"] == b["path"], "the new path is not in effect")
    elif inst["fixture"] == "update":
        x = shown_of(r, "update", "update1")
        if j.need("new_profile" in x, "the new profile is not shown"):
            j.check(a["profile"] != x["new_profile"] == b["profile"],
                    "the new profile is not in effect")
    else:
        o = first_output(j, p, rows)
        x = shown_of(r, "event", "event1")
        if o and j.need("handle" in x, "the event is not shown"):
            j.check((x["kind"], x["handle"]) == (SENT, o["handle"])
                    and b["outstanding"] == a["outstanding"] - 1, "Sent did not end the output")


def judge_cross(j, inst, p, rows, run):
    e = inst["expect"]
    shape = {"write": (1,), "read": (2, 3), "poll": (0,)}
    for op in ("write", "read", "poll", "status"):
        one, two = [[r for r in ops(rows, op, version=v) if op == "status"
                     or (body_of(r) or {}).get("kind") in shape[op]] for v in (1, 2)]
        if not j.need(one and two, "no %s through both versions" % op):
            continue
        if op == "status":  # one instant, seen through both versions
            one, two = next((([x], [y]) for x in one for y in two if x["now"] == y["now"]),
                            (one, two))
        a, b = body_of(one[0]), body_of(two[0])
        if not j.need(a and b, "no published %s record" % op):
            continue
        j.check(one[0]["return"] == two[0]["return"], "%s returns differ" % op)
        if op == "status":
            if j.need(one[0]["now"] == two[0]["now"], "the status calls are not of one time"):
                j.check(same_status(*sorted((one[0], two[0]), key=lambda r: r["seq"]), end=192),
                        "the common status differs")
            j.check(not any(_bytes(two[0]["out"], "after")[192:272]),
                    "the status extension is not zero")
            j.check(b["scope"] <= e["scope_max"], "scope %d" % b["scope"])
        else:
            j.check((a["kind"], a["output_len"]) == (b["kind"], b["output_len"]),
                    "%s outputs differ" % op)
    for r in ops(rows, "write", "read", "poll", version=2):
        b = body_of(r)
        if j.need(b, "no published record of %s" % r["api"]):
            j.check(b["reason"] <= e["reason_max"] and b["disposition"] == 0
                    and not b["event_flags"] & (EV_SECONDARY | EV_CONSUMED),
                    "%s shows a version 2 value" % r["api"])


# ---------------------------------------------------------------- V2-04, V2-05.S1


def judge_create(j, inst, p, rows, run):
    e, start = inst["expect"], p.records[0]
    c = only(j, [r for r in rows if r.get("record") == "create"], "creation")
    if not c:
        return
    j.check(c.get("api") == API % ("create", 2), "called %s" % c.get("api"))
    check_trigger(j, create_faults(c), e)
    j.check(c["return"] == e["return"], "returned %s, not %d" % (c["return"], e["return"]))
    cfg = shown_of(c, "config", "config2")
    if "tier" in cfg:
        j.check(cfg["tier"] == TIER_CODE[inst["tier"]], "the tier is %d" % cfg["tier"])
    if "policy" in cfg:
        j.check(cfg["policy"] == e.get("policy", cfg["policy"]), "policy %d" % cfg["policy"])
    check_inputs(j, c)
    token = (c.get("subject"), c.get("subject_created_by"))
    out = c.get("out")
    if not j.need(isinstance(out, dict), "the out argument is not shown"):
        return
    j.check(out.get("view") in (None, e["view"]),
            "the out argument's view is %r" % out.get("view"))
    if e["after"] == "new":
        j.check(token[0] != "none", "an attached context has no token")
        verify_creation(j, c)
        return
    j.check(set(token) <= {None, "none"}, "a refused attempt names a subject")
    if e["view"] == "absent":
        j.check("before" not in out and "after" not in out, "an absent slot was read")
    elif out.get("view") == e["view"]:
        j.need("before" in out and "after" in out, "the slot is not shown before and after")
        if e["view"] == "backing":
            a, b = _bytes(out, "before"), _bytes(out, "after")
            j.check(agree(a, b, max(len(a or b""), len(b or b""))),
                    "a refused argument's backing changed")
            j.need(a == b and a and _int(out.get("offset")) and _int(out.get("width"))
                   and len(a) >= out["offset"] + out["width"], "no backing bytes")
        else:
            preset = [pointer(x) for x in (out.get("before"), out.get("sentinel"),
                                           start.get("sentinel"))]
            known, now = sorted(set(preset) - {None}), pointer(out.get("after"))
            j.check(len(known) < 2 and "0x%016x" % 0 not in known, "the slot was not preset")
            want = {"sentinel": known[0] if known else None, "null": "0x%016x" % 0}[e["after"]]
            j.need(None not in preset and now, "the slot is not shown whole")
            j.check(None in (now, want) or now == want, "the slot holds %s, not %s" % (now, want))
    if (inst["case"], inst["subcase"]) == ("V2-04", "S1"):
        quiet(j, p, c)


def quiet(j, p, c):
    """No tunnel datagram left A between the attempt's two markers."""
    pkts = p.view.packets("ra")
    if not j.need(pkts is not None, "no complete capture of A's link"):
        return
    found = [(ts, outer_udp(ip)) for ts, ip in pkts]
    found = [(ts, d) for ts, d in found if d]
    at = {}
    for ts, d in found:
        for edge in ("begin", "end"):
            if d[2] == ("BTV2MARK %s %s" % (c["attempt_id"], edge)).encode():
                at[edge] = ts
    if j.need(len(at) == 2, "the attempt's window is not in the capture"):
        j.need(at["begin"] <= c["wall"] + 5000 and at["end"] - at["begin"] >= 200000,
               "the window does not cover the attempt")
        own = p.cell.get("outer_a")
        j.check(not any(at["begin"] < ts < at["end"] and d[0] == own for ts, d in found),
                "a disabled creation sent")


# ---------------------------------------------------------------- refused updates


def judge_update(j, inst, p, rows, run):
    e = inst["expect"]
    r = only(j, ops(rows, "secondary"), "secondary call")
    if not r:
        return
    j.check(r["return"] == e["return"], "returned %s, not %d" % (r["return"], e["return"]))
    a, _ = unchanged(j, rows, r, "a refused update")
    if not a:
        return
    clock = a[0]["now"]
    found = update_faults(r, creation(p, r), clock)
    check_trigger(j, found, e)
    v = shown_of(r, "update", "secondary2")
    if "mask" in v and e["mask"] is not None:
        j.check(v["mask"] == e["mask"], "mask %d, not %d" % (v["mask"], e["mask"]))
    if found.found and "clock" not in found.names:
        j.need(r["now"] > clock, "the call was not later than the status it must not move")
    j.check(not [o for o in p.view.outputs() if o["rec"] in rows and o["seq"] > r["seq"]],
            "a refused update produced an output")


def held_output(j, p, rows):
    o = first_output(j, p, rows, "held output")
    if o:
        j.need(o["flags"] & 256 and not o["sends"], "the output is not an unsent ordinary one")
    return o


def judge_atomic(j, inst, p, rows, run):
    sub = inst["subcase"]
    if sub == "S4":
        return judge_expiry(j, inst, p, rows)
    if sub != "S5.clock":
        return judge_update(j, inst, p, rows, run)
    o = held_output(j, p, rows)
    r = only(j, ops(rows, "secondary"), "secondary call")
    judge_update(j, inst, p, rows, run)
    if not o or not r:
        return
    a, b = around(j, rows, r)
    if a:
        j.check(r["now"] == a[0]["now"] - 1, "the call is at %d, the clock at %d" % (
            r["now"], a[0]["now"]))
        j.need(a[1]["outstanding"] == b[1]["outstanding"] >= 1 and a[0]["now"] < o["deadline"],
               "no live output was held across the call")


def judge_expiry(j, inst, p, rows):
    """The refusal at d leaves the clock at d-1; the next admitted call at d
    is the first to enter, and ends the held output."""
    e = inst["expect"]
    o = held_output(j, p, rows)
    r = only(j, ops(rows, "secondary"), "secondary call")
    if not o or not r:
        return
    d = o["deadline"]
    j.check(r["return"] == e["return"], "returned %s, not %d" % (r["return"], e["return"]))
    j.check(r["now"] == d, "the call is at %d, the output's deadline is %d" % (r["now"], d))
    snaps = ops(rows, "status")
    if not j.need(len(snaps) == 3 and snaps[0]["seq"] < r["seq"] < snaps[1]["seq"],
                  "not the three status calls of this trace"):
        return
    unchanged(j, rows, r, "a refused update")
    j.check(all(s["now"] == d - 1 for s in snaps), "the status calls are not at %d" % (d - 1))
    check_trigger(j, update_faults(r, creation(p, r), snaps[0]["now"]), e)
    v = shown_of(r, "update", "secondary2")
    if j.need("mask" in v, "the update is not shown"):
        j.check(v["mask"] == e["mask"], "not mask %d" % e["mask"])
    before = body_of(snaps[0])
    j.need(before and before["outstanding"] >= 1, "the output was not live before the call")
    w = [x for x in ops(rows, "write") if x["seq"] > snaps[1]["seq"]]
    w = only(j, w, "short write after the refusal")
    if w:
        b = body_of(w)
        if j.need(b and w.get("dst") and w.get("src"), "the short write is not shown whole"):
            j.check(w["return"] == -8 and w["now"] == d and b["required_len"] == 116
                    and w["dst"].get("len") in (None, 32) and w["src"].get("len") in (None, 84),
                    "the short write is not the trace's")
        j.check(w["seq"] < snaps[2]["seq"], "the last status is not after the short write")
    late = [x for x in o["events"] if w and x["seq"] > w["seq"]]
    late = only(j, late, "Sent of the expired handle")
    if late:
        j.check((late["kind"], late["ret"], late["now"]) == (SENT, -7, d),
                "Sent of the expired handle returned %s" % late["ret"])
    j.check(snaps[1]["return"] == 0 and snaps[2]["return"] == -3,
            "the clock moved too early or not at all")
    j.check(not any(b and b.get("kind") == 6 for b in map(body_of, rows)),
            "a local deadline was reported as a cancellation")


# ---------------------------------------------------------------- V2-13


def judge_short(j, inst, p, rows, run):
    e, w = inst["expect"], ops(rows, "write")
    if not j.need(w, "no write"):
        return
    short, retry = (w + [None])[:2]
    if len(w) == 1 and p.hides({"write"}, {key_of(inst)}):  # which one is left?
        size = (short.get("dst") or {}).get("len")
        short, retry = (short if size == e["dst_len"] else None,
                        short if size not in (None, e["dst_len"]) else None)
    if short:
        b, dst = shown_result(short), short.get("dst") or {}
        j.need({"required_len", "consumed"} <= set(b) and dst,
               "the short write is not shown whole")
        j.check(short["return"] == e["return"]
                and b.get("required_len", e["required_len"]) == e["required_len"]
                and not b.get("consumed") and dst.get("len") in (None, e["dst_len"]),
                "the short write is not refused as it must be")
    j.need(len(w) == 2, "no second write with room")
    if retry:
        o, b = first_output(j, p, rows), body_of(retry)
        j.check(retry["return"] == 0, "the retry was refused")
        if o and b:
            j.check(o["u"] == e["required_len"] and b["consumed"] == 1,
                    "the retry gave U %d, consumed %d" % (o["u"], b["consumed"]))
            sent_alone(j, p, inst, o, "the retry was not sent")


def sent_alone(j, p, inst, o, why):
    """The one report of `o` is an accepted Sent. A gap may be the report
    that is not there; it takes none away."""
    got = [(x["kind"], x["ret"]) for x in o["events"]]
    j.count(got == [(SENT, 0)],
            p.hides({"report"}, {key_of(inst)}, o["handle"]) and got in ([], [(None, 0)]), why)


def judge_retained(j, inst, p, rows, run):
    o = first_output(j, p, rows)
    s = only(j, o["sends"], "send") if o else None
    if s:
        j.need(s["t"] - o["rec"]["t"] >= 200, "the output was not held")
        same_bytes(j, s, o, "the bytes sent are not the bytes returned")
        sent_alone(j, p, inst, o, "Sent was not accepted once")
    ledger(j, p, rows)


def judge_short_sent(j, inst, p, rows, run):
    e, o = inst["expect"], first_output(j, p, rows)
    if o and j.need(len(o["events"]) == 2, "not the two reports of this trace"):
        a, b = o["events"]
        j.check(a["kind"] in (None, SENT) and a["actual_u"] in (None, o["u"] - 1)
                and a["ret"] == e["return"], "a short Sent returned %s" % a["ret"])
        j.need(a["actual_u"] is not None, "the short Sent is not shown whole")
        j.check(b["ret"] == e["then"], "a report of a finished handle returned %s" % b["ret"])


def judge_local_deadline(j, inst, p, rows, run):
    o = first_output(j, p, rows)
    if not o:
        return
    j.check(not o["sends"], "the output was sent")
    x = only(j, o["events"], "report")
    if x:
        past = [r for r in ops(rows, "poll", "status") if o["seq"] < r["seq"] < x["seq"]
                and r["now"] >= o["deadline"] and r["return"] >= 0]
        j.need(past, "no call at or after the output's deadline before the report")
        j.check((x["kind"], x["ret"]) == (SENT, inst["expect"]["return"]),
                "Sent of the expired handle returned %s" % x["ret"])


def judge_accounting(j, inst, p, rows, run):
    rows = []
    for sub in ("S1", "S2", "S3", "S4"):
        part = p.view.of(("V2-13", sub, "none", "default"))
        j.need(part, "no record of V2-13." + sub)
        rows += part
    acts = [r for r in rows if op_of(r) in ("write", "event")]
    after = {}
    for r in rows:
        if r in acts:
            last = r["seq"]
            after[last] = False
        elif op_of(r) == "status" and after:
            after[last] = True
    j.need(after and all(after.values()), "a call without a status after it")
    ledger(j, p, rows)


# ---------------------------------------------------------------- the secondary tiers


def e_requests(p, after, before):
    """The endpoint tier's own requests between two records: transport
    messages with no application or secondary flag, more than a keepalive."""
    return [o for o in p.view.outputs() if after < o["seq"] < before and o["raw"]
            and o["raw"][0] == 4 and o["u"] > 32 and not o["flags"] & (256 | EV_SECONDARY)]


BINDING = ("path", "session", "profile", "evidence")


def binding(b):
    return tuple(b[k] for k in BINDING)


def same_bytes(j, s, o, why):
    """The driver's send `s` is of the output `o`, byte for byte."""
    raw = _bytes(s, "bytes")
    if j.check(agree(raw, o["raw"], o["u"]), why):
        j.need(raw == o["raw"] and len(raw) == o["u"], why + ", or not shown whole")


def sent_once(j, o, what, before=None):
    """The acceptance time of `o`'s one full Sent, or None: the only report
    of its handle (before record `before`), for its own binding and size, of
    the one send of its exact bytes, inside its own deadline."""
    done = [x for x in o["events"] if before is None or x["seq"] < before]
    if not j.need(done, "%s was never reported" % what):
        return None
    x, b = done[0], body_of(o["rec"])
    want = dict(kind=SENT, code=0, ret=0, actual_u=o["u"])
    if not j.check(len(done) == 1 and all(x[k] in (None, v) for k, v in want.items()),
                   "%s has reports %s" % (what, [(x["kind"], x["ret"], x["actual_u"])
                                                 for x in done])):
        return None
    j.check(all(x[k] in (None, b[k]) for k in ("path", "profile")),
            "the Sent of %s is of another binding" % what)
    if not j.need(None not in x.values(), "the Sent of %s is not shown whole" % what):
        return None
    if j.need(o["sends"], "%s has no record of its send" % what):
        s = o["sends"][0]
        j.check(len(o["sends"]) == 1 and (s["len"], s["n"], s["errno"]) == (o["u"], o["u"], 0)
                and s["accepted"] == x["accepted"] and o["seq"] < s["seq"] < x["seq"],
                "the send of %s is not the one reported" % what)
        same_bytes(j, s, o, "the send of %s is of other bytes" % what)
    j.check(o["now"] <= x["accepted"] <= x["now"] and x["accepted"] < o["deadline"],
            "%s was accepted outside its time" % what)
    return x["accepted"]


def crossing(j, p, side, raw, outward, what):
    """When the datagram `raw` crossed a link: its one appearance there, on
    the tunnel's own flow. None when that is not established."""
    flows = p.view.flows(side)
    if not j.need(flows is not None, "no complete capture %s" % side):
        return None
    at = [(ts, ends) for ts, ends, x in flows if x == raw]
    if not j.need(at, "%s is not in capture %s" % (what, side)):
        return None
    if not j.check(len(at) == 1 and at[0][1] == p.view.ends(outward),
                   "%s crossed %s %d times or on another flow" % (what, side, len(at))):
        return None
    return at[0][0]


def ordered(j, p, what, marks):
    """The established steps of `marks`, [(name, microseconds or None)],
    happened in this order."""
    marks = [m for m in marks if m[1] is not None]
    for (a, x), (b, y) in zip(marks, marks[1:]):
        if x > y:
            why = "%s: %s came before %s" % (what, b, a)
            j.fail(why) if p.view.one_clock() else j.lack(why)


def outward(j, p, o, what):
    """The steps of a request from the library to B's link."""
    return [("the request", o["rec"]["wall"])] + [
        ("its datagram on %s" % side, crossing(j, p, side, o["raw"], True, what))
        for side in ("ra", "rb")]


def received(j, p, rows, r, what):
    """The steps of the datagram behind the read `r` from B's link to the
    library: one carrier, crossed, received and read once, in the attempt
    `rows`."""
    raw = _bytes(r.get("src"), "bytes")
    if not j.need(raw, "%s: the read shows no datagram" % what):
        return []
    marks = [("its answer on %s" % side, crossing(j, p, side, raw, False, "the answer to " + what))
             for side in ("rb", "ra")]
    got = [x for x in p.records if x["record"] == "recv" and _bytes(x, "bytes") == raw]
    if j.need(got, "%s: the answer was never received" % what):
        x = got[0]
        own_action(j, rows, x, "the reception of the answer to " + what)
        last = [y for y in p.records if y["record"] == "recv" and y["seq"] < r["seq"]]
        j.check(len(got) == 1 and last and last[-1] is x and not x["truncated"]
                and x["len"] == len(raw) and x["from"] == p.cell.get("outer_b")
                and r["src"].get("len") in (None, len(raw)),
                "%s: the read is not of one datagram just received from the peer" % what)
        marks.append(("its reception", x["wall"]))
    j.check(sum(_bytes(x.get("src"), "bytes") == raw for x in ops(p.records, "read")) == 1,
            "%s: one datagram was read more than once" % what)
    check_reception(j, p, r, what)
    j.need(r["now"] <= r["t"], "%s: the read's time is not the driver's" % what)
    return marks + [("its read", r["wall"])]


def on_wire(j, p, o, what):
    ordered(j, p, what, outward(j, p, o, what))


def e_failed_first(j, p, after, o, what):
    """Three unanswered requests of the endpoint tier, then `o`."""
    caps = e_requests(p, after, o["seq"])
    if j.count(len(caps) == 3, p.hides({"output", "read"}, before=o["seq"], after=after),
               "%s follows %d endpoint requests, not 3" % (what, len(caps))):
        at = [sent_once(j, c, "an endpoint request") for c in caps]
        if None not in at:
            j.check(all(b - a >= T_START for a, b in zip(at, at[1:] + [o["now"]])),
                    "%s came before the third request's timeout" % what)


def tier_packets(j, p, tier):
    """The tier's own packets at B's tunnel: (requests, replies), each
    [(microseconds, IP bytes, payload)]."""
    pkts = p.view.packets("tun-b")
    if not j.need(pkts is not None, "no complete capture of B's tunnel"):
        return None, None
    src, reqs, reps = p.cell.get("source"), [], []
    for ts, x in pkts:
        if len(x) < 28 or x[0] >> 4 != 4:
            continue
        ends = text4(x[12:16]), text4(x[16:20])
        if tier == "I" and x[9] == 1 and x[28:36] == b"BTPMTUI1":
            (reqs if x[20] == 8 and ends[0] == src else reps).append((ts, x, x[20:]))
        elif tier == "R" and x[9] == 17:
            ports = struct.unpack("!HH", x[20:24])
            if p.cell.get("port") not in ports:
                continue
            out = ends[0] == src and ports[1] == p.cell["port"]
            d = codec.udp_parts(x, offload=not out)
            if not d:
                j.fail("a damaged datagram of the responder's port")
                continue
            (reqs if out else reps).append((ts, x, d["payload"]))
    return reqs, reps


def check_request(j, p, tier, o, req, key_id, target, what):
    """The inner packet of one secondary output, independently decoded."""
    _, x, payload = req
    j.check(len(x) == o["u"] - 32, "%s: L %d for U %d" % (what, len(x), o["u"]))
    j.check(text4(x[16:20]) == target and x[6] & 0x40 and not x[6] & 0x3F and not x[7],
            "%s: to %s, not one unfragmented packet to %s" % (what, text4(x[16:20]), target))
    if tier == "I":
        j.check(codec.checksums_ok(x), "%s: checksum" % what)
        return
    f = codec.r_fields(payload)
    if not j.check(f and f["key_id"] == key_id, "%s: key %s, not %s" % (
            what, f and f["key_id"], key_id)):
        return
    k_req, _ = codec.r_keys(credential(p.name, key_id), key_id)
    why = codec.r_request_error(payload, k_req, o["u"], len(x))
    j.check(why is None, "%s: %s" % (what, why))


def replies_to(p, tier, req, reps, key_id):
    if tier == "I":
        def same(y):
            return y[20] == 0 and y[24:] == req[1][24:] and y[12:16] == req[1][16:20]
        return [r for r in reps if same(r[1])]
    _, k_ack = codec.r_keys(credential(p.name, key_id), key_id)
    return [r for r in reps if codec.r_ack_error(r[2], req[2], k_ack) is None]


def service_accepted(j, p, name, req, ack, what):
    """When the service took the request, by its own log; None when that is
    not established."""
    rows = p.view.rows(name)
    if not j.need(rows and rows[-1].get("event") == "stop", "no complete %s log" % name):
        return None
    sha = hashlib.sha256(req[2]).hexdigest()
    got = [r for r in rows if r.get("event") == "datagram" and r.get("sha256") == sha]
    if j.need(got, "%s is not in the service's log" % what):
        j.check(len(got) == 1 and got[0].get("verdict") == "accepted" and got[0].get("ack_sha256")
                == (hashlib.sha256(ack[2]).hexdigest() if ack else got[0].get("ack_sha256")),
                "the service did not answer %s once" % what)
        j.check((got[0].get("src"), got[0].get("sport"), got[0].get("len")) == (
            text4(req[1][12:16]), struct.unpack("!H", req[1][20:22])[0], len(req[2])),
            "the service took %s from another sender" % what)
        t = got[0].get("t_in")
        if j.need(isinstance(t, float), "the %s log has no time of %s" % (name, what)):
            return int(t * 1e6) + 1
    return None


def exchange(j, inst, p, secs, k, end, what, target, packets):
    """Request `k` and its answer as one chain on one context: admitted,
    sent once in full, over both links, out of B's tunnel, answered there by
    the target, back over both links in one datagram, received and read once
    before its deadline, and shown by the statuses on both sides."""
    e, tier, v, o = inst["expect"], inst["tier"], p.view, secs[k]
    code, key_id = TIER_CODE[tier], p.cell.get("key_id")
    first = body_of(o["rec"])
    want = EV_REQUEST | EV_SECONDARY | (EV_PROBE if k else EV_CONTROL)
    j.check(o["flags"] == want, "%s has flags %d, not %d" % (what, o["flags"], want))
    accepted = sent_once(j, o, what)
    marks = outward(j, p, o, what)
    # The tunnel's packets of this request's own time, up to the next one.
    since = o["rec"]["wall"]
    until = secs[k + 1]["rec"]["wall"] if k + 1 < len(secs) else float("inf")
    reqs, reps = packets
    reply, carried = None, None
    mine = [q for q in reqs or () if since <= q[0] < until]
    if reqs is not None and j.need(mine, "%s did not leave B's tunnel" % what):
        req = mine[0]
        j.check(len(mine) == 1, "%s left B's tunnel %d times" % (what, len(mine)))
        check_request(j, p, tier, o, req, key_id, target, what)
        marks.append(("its packet at B's tunnel", req[0]))
        back = replies_to(p, tier, req, reps, key_id)
        if j.need(back or [y for y in reps if since <= y[0] < until],
                  "%s was not answered" % what) and j.check(
                      len(back) == 1, "%s has %d authentic replies" % (what, len(back))):
            reply = back[0]
            x, y = req[1], reply[1]
            j.check((y[12:16], y[16:20]) == (x[16:20], x[12:16]) and (
                tier == "I" or (y[20:22], y[22:24]) == (x[22:24], x[20:22])),
                "the reply to %s is not between its own ends" % what)
            carried = len(y) + -len(y) % 16 + 32
        if tier == "R":
            took = service_accepted(j, p, "service", req, reply, what)
            marks.append(("the service's answer", took))
        if reply:
            marks.append(("its reply at B's tunnel", reply[0]))
    got = [r for r in ops(p.records, "read") if o["seq"] < r["seq"] < end
           and (body_of(r) or {}).get("event_flags", 0) & EV_CONSUMED]
    if not j.need(got, "the subject received no reply to %s" % what):
        return ordered(j, p, what, marks)
    r, b = got[0], body_of(got[0])
    j.check(len(got) == 1, "%s was answered %d times" % (what, len(got)))
    j.check((r["return"], b["disposition"], b["kind"], b["output_len"], b["consumed"],
             b["handle"], b["event_flags"]) == (1, (2, 1)[k], 0, 0, 1, 0, EV_CONSUMED | 3),
            "the reply to %s returned %d with disposition %d, kind %d, flags %d" % (
                what, r["return"], b["disposition"], b["kind"], b["event_flags"]))
    if accepted is not None:
        j.check(accepted <= r["now"] < accepted + T_START,
                "the reply to %s came %d ms after its Sent" % (what, r["now"] - accepted))
    raw = _bytes(r.get("src"), "bytes")
    if carried:
        u = src_size(r, carried)
        j.check(u == carried, "the reply to %s was carried in U %d" % (what, u))
    marks += received(j, p, p.records, r, what)
    # The status right behind the read, and the last one before it.
    then = next((x for x in p.records if x["seq"] > r["seq"] and x["record"] == "call"), None)
    now = body_of(then) if then and op_of(then) == "status" and then["return"] == 0 else None
    was = [s for x, s in statuses(p.records) if o["seq"] < x["seq"] < r["seq"]]
    if j.need(now, "no status right after the reply to %s" % what):
        marks.append(("its status", then["wall"]))
    ordered(j, p, what, marks)
    if j.need(was, "no status while %s was pending" % what):
        j.check((was[-1]["pending"], was[-1]["state"], was[-1]["outcome"]) == (1, 1 + k, 1 + k),
                "%s was not pending before its reply" % what)
    seen = [s for x, s in statuses(p.records) if o["seq"] < x["seq"] < end]
    for s in [b] + seen:
        j.check(binding(s) == binding(first), "%s and its reply are not of one binding" % what)
    j.check(len({s["secondary_generation"] for s in seen}) <= 1,
            "the secondary target changed during %s" % what)
    j.check(all(s["tier"] == code for s in seen), "%s shows tier %s" % (
        what, sorted({s["tier"] for s in seen})))
    after = [s for x, s in statuses(p.records) if r["seq"] < x["seq"] < end]
    for s in after:
        j.check((s["pending"], s["state"], s["outcome"]) == (0, 2 + k, 2),
                "after the reply to %s: %d pending, state %d, outcome %d" % (
                    what, s["pending"], s["state"], s["outcome"]))
        j.check(not s["observed_u"] and not s["value_flags"] & 2048,
                "a request/response tier shows an observed size")
        if k:
            shown = {x: s[x] for x in ("tier", "scope", "confirmed_u")}
            j.check(shown == {x: e[x] for x in shown} and s["value_flags"] & 4,
                    "the Base reply gave %r" % shown)
    for s in was + (after if not k else []):
        j.check(not s["confirmed_u"] and not s["value_flags"] & 4 and not s["scope"],
                "U %d is confirmed without a Base reply" % s["confirmed_u"])


def judge_positive(j, inst, p, rows, run):
    """V2-06 and V2-07: readiness, then Base, each one request with its own
    reply at the subject, after the endpoint tier failed."""
    e, tier, v = inst["expect"], inst["tier"], p.view
    c = only(j, [r for r in p.records if r.get("record") == "create"], "creation")
    if not c:
        return
    cfg = shown_of(c, "config", "config2")
    target = {"tunnel_host": "10.77.0.1", "beyond_peer": "10.78.0.10"}[inst["fixture"]]
    if j.need(cfg, "the subject's configuration is not shown"):
        want = dict(policy=1, tier=TIER_CODE[tier], scope=1 + (inst["fixture"] == "beyond_peer"),
                    target=bytes(map(int, target.split("."))) + bytes(12))
        j.check(all(cfg.get(k, x) == x for k, x in want.items()),
                "the subject is not configured for this fixture")
    secs = [o for o in v.outputs() if o["flags"] & EV_SECONDARY]
    if not j.need(len(secs) >= 2, "%d secondary requests" % len(secs)):
        return
    j.check([o["u"] for o in secs[:2]] == [e["ready_u"], e["base_u"]],
            "the requests are of U %s" % [o["u"] for o in secs[:2]])
    e_failed_first(j, p, -1, secs[0], "readiness")
    packets = tier_packets(j, p, tier)
    ends = [o["seq"] for o in secs[1:]] + [len(p.records)]
    for k, what in enumerate(("the readiness request", "the Base request")):
        exchange(j, inst, p, secs, k, ends[k], what, target, packets)
    reqs, reps = packets
    key_id = p.cell.get("key_id")
    if reqs is None:
        return
    if tier == "R" and len(reqs) >= len(secs):
        known = [x for q in reqs for x in replies_to(p, tier, q, reps, key_id)]
        j.check(all(x in known for x in reps), "a reply that answers no request of this run")
    magic = b"BTPMTUI1" if tier == "I" else codec.R_MAGIC
    j.check(not any(magic in (_bytes(r, "bytes") or b"") for r in p.records
                    if r.get("record") == "tun"), "a secondary reply was delivered")
    own = v.packets("tun-a")
    if j.need(own is not None, "no complete capture of A's tunnel"):
        j.check(not any(magic in x for _, x in own), "a secondary reply was delivered")


def accepted_update(j, inst, p, rows):
    """The one admitted update of a clause: (call, status before, after)."""
    e = inst["expect"]
    r = only(j, ops(rows, "secondary"), "secondary call")
    if not r:
        return None, None, None
    j.check(r["return"] == 0, "the update returned %s" % r["return"])
    v = shown_of(r, "update", "secondary2")
    if j.need("mask" in v, "the update is not shown"):
        j.check(v["mask"] == e["mask"], "not mask %d" % e["mask"])
    a, b = around(j, rows, r, "the update")
    if not a:
        return r, None, None
    found = update_faults(r, creation(p, r), a[0]["now"])
    j.need(found.whole, "the update's inputs are not shown")
    j.check(not found.found, "the update breaks %s" % found.names)
    cr = r.get("credential")
    if e["mask"] & 2:
        if j.need(cr, "the new credential is not shown"):
            j.check(cr["key_id"] == p.cell.get("new_key_id"), "not the new credential")
    if "target" in v and e["mask"] & 1:
        j.check(text4(v["target"]) == p.cell.get("new_target") != text4(
            config_of(p, r).get("target", b"\0" * 4)), "not the new target")
    s, t = a[1], b[1]
    j.check((t["tier"], t["state"]) == (1, 1) and t["outcome"] != 2,
            "after the update: tier %d, state %d, outcome %d" % (t["tier"], t["state"],
                                                                 t["outcome"]))
    j.check(t["reason"] == e["reason"], "reason %d, not %d" % (t["reason"], e["reason"]))
    j.check(t["secondary_generation"] == s["secondary_generation"] + 1
            and t["evidence"] == s["evidence"] + 1, "not one step of both generations")
    j.check(not t["confirmed_u"] and not t["value_flags"] & 4, "a confirmation outlived it")
    return r, a, b


def restarted(j, inst, p, r):
    """After update `r`: E again until its third timeout, then readiness to
    the identity now configured."""
    tier, v = inst["tier"], p.view
    new = bool(inst["expect"]["mask"] & 1)
    target = p.cell.get("new_target" if new else "target")
    key_id = p.cell.get("new_key_id")
    later = [o for o in v.outputs() if o["seq"] > r["seq"] and o["flags"] & EV_SECONDARY]
    if not j.need(later, "no secondary request after the update"):
        return
    o, what = later[0], "the first request after the update"
    j.check(o["u"] == ready_u(TIER_CODE[tier], 0), "%s is of U %d" % (what, o["u"]))
    e_failed_first(j, p, r["seq"], o, what)
    sent_once(j, o, what)
    on_wire(j, p, o, what)
    reqs, reps = tier_packets(j, p, tier)
    if reqs is None:
        return
    mine = [q for q in reqs if q[0] >= o["rec"]["wall"]]
    if j.need(mine, "%s did not leave B's tunnel" % what):
        check_request(j, p, tier, o, mine[0], key_id, target, what)
        if tier == "R":
            back = replies_to(p, tier, mine[0], reps, key_id)
            service_accepted(j, p, "service-new" if new else "service", mine[0],
                             back[0] if back else None, what)


def judge_retarget(j, inst, p, rows, run):
    o = first_output(j, p, rows, "withheld request")
    r, a, _ = accepted_update(j, inst, p, rows)
    if not o or not r:
        return
    j.need(o["flags"] & EV_SECONDARY and o["seq"] < r["seq"], "no secondary request was pending")
    if a:
        j.need(a[1]["pending"] == 1, "the request was not pending at the update")
    for side in ("ra", "rb"):
        got = p.view.datagrams(side, True)
        if j.need(got is not None, "no complete capture %s" % side):
            j.check(not any(x == o["raw"] for _, x in got), "the withheld request was sent")
    then = [x for x in rows if x["seq"] > r["seq"]]
    polls, writes = ops(then, "poll"), ops(then, "write")
    end = polls[0]["seq"] if polls else len(p.records)
    writes = [w for w in writes if w["seq"] < end]
    if j.need(writes, "no write while the cancellation was unread"):
        b = body_of(writes[0])
        if j.need(b, "that write's result is not shown"):
            j.check(writes[0]["return"] == 2 and not b["handle"] and not b["consumed"]
                    and b["kind"] == 0, "a write passed the unread cancellation")
    if j.need(polls, "no poll after the update"):
        b = body_of(polls[0])
        if j.need(b, "that poll's result is not shown"):
            j.check(polls[0]["return"] == 0 and (b["kind"], b["handle"], b["reason"]) == (
                6, o["handle"], inst["expect"]["reason"]),
                "the first poll is not the cancellation: %r" % ((b["kind"], b["handle"],
                                                                 b["reason"]),))
        late = [x for x in o["events"] if x["seq"] > polls[0]["seq"]]
        if j.need(late, "no late Sent of the canceled handle"):
            j.check((late[0]["kind"], late[0]["ret"]) == (SENT, -7),
                    "a late Sent returned %s" % late[0]["ret"])
    restarted(j, inst, p, r)


def judge_recredential(j, inst, p, rows, run):
    if inst["subcase"] == "S4":
        return judge_update(j, inst, p, rows, run)
    if inst["subcase"] in ("S1", "S2") and inst["case"] == "V2-08":
        return judge_retarget(j, inst, p, rows, run)
    r, a, _ = accepted_update(j, inst, p, rows)
    if not r:
        return
    if a:
        j.need(a[1]["outcome"] == 2, "the old credential was not in use")
    restarted(j, inst, p, r)


def judge_rotation(j, inst, p, rows, run):
    judge_recredential(j, inst, p, rows, run)
    r = next(iter(ops(rows, "secondary")), None)
    if not r:
        return
    a, _ = around(j, rows, r, "the update")
    if a:
        j.need(a[1]["confirmed_u"] >= 1200 and a[1]["tier"] == 2, "nothing was confirmed before")
    old = [o for o in p.view.outputs() if o["flags"] & EV_SECONDARY and o["seq"] < r["seq"]]
    got = [x for x in ops(rows, "read") if x["seq"] > r["seq"]
           and (body_of(x) or {}).get("event_flags", 0) & EV_CONSUMED]
    if not j.need(old and got, "no old acknowledgement arrived after the update"):
        return
    # The last old request was answered in time, and not yet read.
    reqs, reps = tier_packets(j, p, "R")
    mine = [q for q in reqs or () if len(q[1]) == old[-1]["u"] - 32 and q[0] < r["wall"]]
    back = replies_to(p, "R", mine[-1], reps, p.cell.get("key_id")) if mine else []
    j.need(back and back[0][0] < r["wall"], "the old request was not answered before the update")
    raw = _bytes(got[0].get("src"), "bytes")
    j.need(raw and any(x["record"] == "recv" and _bytes(x, "bytes") == raw for x in rows),
           "the old acknowledgement was not received in this attempt")
    b = body_of(got[0])
    j.check(b["disposition"] in (3, 4) and b["kind"] == 0,
            "an old acknowledgement has disposition %d" % b["disposition"])
    after = [s for _, s in statuses(p.records) if _["seq"] > got[0]["seq"]]
    if j.need(after, "no status after the old acknowledgement"):
        j.check(not after[0]["confirmed_u"] and after[0]["tier"] == 1,
                "an old acknowledgement confirmed U %d" % after[0]["confirmed_u"])


# ---------------------------------------------------------------- V2-09, V2-10


def candidate(j, inst, p, rows, before=None):
    """The fully sent search request at the bottleneck, and the router's own
    report of it: (output, accepted, steps)."""
    o = first_output(j, p, rows, "search request")
    if not o:
        return None, None, []
    what, raw = "the search request", o["raw"]
    if not j.need(o["flags"] == EV_REQUEST | EV_PROBE and o["u"] == inst["expect"]["candidate_u"],
                  "the first request is of U %d, flags %d" % (o["u"], o["flags"])):
        return None, None, []
    accepted = sent_once(j, o, what, before)
    ra = crossing(j, p, "ra", raw, True, what)
    rb = p.view.flows("rb")
    if j.need(rb is not None, "no complete capture rb"):
        j.check(not any(x == raw for _, _, x in rb), "the request crossed the bottleneck")
    marks = [("the request", o["rec"]["wall"]), ("its datagram on ra", ra)]
    ptb = [x for x in reported(p, raw) if x[2] == BOTTLENECK]
    q = [r for r in rows if r["record"] == "errqueue" and o["seq"] < r["seq"]]
    if j.need(len(ptb) == 1, "the router sent %d reports of the request" % len(ptb)):
        marks.append(("the router's report", ptb[0][0]))
    if j.need(q, "the socket gave no size report"):
        x = q[0]
        quote = _bytes(x, "quote")
        j.check((x["errno"], x["origin"], x["type"], x["code"], x["info"])
                == (90, 2, 3, 4, BOTTLENECK)
                and x["to"] == p.cell.get("outer_b")
                and (not ptb or x["from"] == ptb[0][1]), "not this path's report")
        j.check(agree(quote, raw, o["u"]), "the report quotes another datagram")
        j.need(len(quote or b"") >= 32, "the report's quote is not shown")
        ordered(j, p, what, marks + [("the socket's report", x["wall"])])
    return o, accepted, marks[:2]


def reported(p, raw):
    """[(microseconds, router, next-hop MTU)] of every "fragmentation needed"
    on A's link that quotes the tunnel datagram `raw`."""
    out = []
    a, b = (e.rsplit(":", 1) for e in p.view.ends(True))
    for ts, x in p.view.packets("ra") or ():
        at = (x[0] & 15) * 4
        q = x[at + 8:]
        if x[9] != 1 or x[at:at + 2] != b"\3\4" or len(q) < 60 or text4(x[16:20]) != a[0]:
            continue
        inner = (q[0] & 15) * 4
        ports = struct.unpack("!HH", q[inner:inner + 4])
        if (text4(q[12:16]), str(ports[0]), text4(q[16:20]), str(ports[1])) == (*a, *b) \
                and raw.startswith(q[inner + 8:]):
            out.append((ts, text4(x[12:16]), struct.unpack("!H", x[at + 6:at + 8])[0]))
    return out


def noted(j, note, raw, why):
    """The branch's note names exactly the datagram `raw`. A digest or a
    length it does not hold is missing; one that differs contradicts."""
    sha, n = note.get("sha256"), note.get("len")
    known = isinstance(sha, str) and matrix.SHA256_HEX.match(sha)
    j.need(known and _int(n), "the branch's note of a datagram is not whole")
    j.check((not known or sha == hashlib.sha256(raw).hexdigest())
            and (not _int(n) or n == len(raw)), why)


def released(j, p, rows, o, accepted, marks, hint=None):
    """The read of the peer's held answer, timely, before any other search
    request; None when it is not established. The branch handed the peer the
    exact request once, held the peer's own answer and let it go once, after
    the report `hint` where there is one."""
    if not o or accepted is None:
        return None
    raw, branch = o["raw"], p.view.rows("branch") or []
    step = {e: [b for b in branch if b.get("event") == e] for e in ("forwarded", "held",
                                                                    "released")}
    alt = p.view.flows("alt")
    if not j.need(all(len(x) == 1 and isinstance(x[0].get("t"), float) for x in step.values()),
                  "the branch did not hand over, hold and release once"):
        return None
    step = {e: x[0] for e, x in step.items()}
    j.need(alt is not None and [(ends, x) for _, ends, x in alt] == [(p.view.ends(True), raw)],
           "the exact request was not handed to the peer once")
    what = "the search request"
    if j.need(step["forwarded"].get("sha256") == hashlib.sha256(raw).hexdigest(),
              "the branch handed over another datagram"):
        noted(j, step["forwarded"], raw, "the branch handed over another size than the request's")
    notes = {step[e].get("sha256") for e in ("held", "released")}
    got = [r for r in ops(rows, "read") if r["seq"] > o["seq"]
           and hashlib.sha256(_bytes(r.get("src"), "bytes") or b"").hexdigest() in notes]
    if not j.need(got, "the peer's held answer did not reach the subject"):
        return None
    r, b = got[0], body_of(got[0])
    ack = _bytes(r["src"], "bytes")
    j.check(len(ack) == ACK_U, "the answer is of U %d" % len(ack))
    for e in ("held", "released"):
        noted(j, step[e], ack, "the branch %s another datagram than the answer read, or notes"
                               " another size of it" % e)

    def us(e):
        return int(step[e]["t"] * 1e6) + 1
    back = received(j, p, rows, r, what)
    ordered(j, p, what, marks + [("its hand-over", alt[0][0] if alt else None),
                                 ("the branch's note of it", us("forwarded"))] + back[:1]
            + [("the hold", us("held"))] + back[1:])
    ordered(j, p, what, [("the hold", us("held")), ("the release", us("released")), back[-1]]
            if back else [])
    if hint and len(back) > 1:
        ordered(j, p, what, [("the size report", hint["wall"]), back[1]])
    if not j.need(accepted <= r["now"] < accepted + T_START, "the answer came after its deadline"):
        return None
    peer_answered(j, p, o, accepted, r)
    if j.need(b, "the read of the answer shows no result"):
        j.check((r["return"], b["kind"], b["handle"], b["output_len"], b["consumed"]) == (
            1, 0, 0, 0, 1) and b["event_flags"] & (EV_ACCEPTED | EV_CONSUMED) == EV_ACCEPTED,
            "the answer gave %s, kind %d, flags %d" % (r["return"], b["kind"], b["event_flags"]))
    j.need(not [x for x in p.view.outputs() if o["seq"] < x["seq"] < r["seq"]
                and x["flags"] & EV_PROBE], "another request was admitted before the answer")
    return r


def peer_answered(j, p, o, accepted, r):
    """The peer's own log: it received the request once, took it as its
    own, and then sent an acknowledgement, all before the answer was read."""
    peer = p.view.rows("peer") or []
    at = [n for n, x in enumerate(peer) if x.get("recv") == o["u"]]
    if not j.need(len(at) == 1, "the peer received %d datagrams of that size" % len(at)):
        return
    then = peer[at[0] + 1:]
    read = next((x for x in then if x.get("call") == "read"), {})
    sent = next((x for x in then if x.get("send") is not None), {})
    if j.need(peer[at[0]].get("from") == p.cell.get("outer_a")
              and (read.get("ret"), read.get("consumed")) == (1, 1)
              and (sent.get("len"), sent.get("result")) == (ACK_U, "sent")
              and _int(peer[at[0]].get("t")) and _int(sent.get("t")),
              "the peer did not accept and acknowledge the request"):
        j.check(accepted <= peer[at[0]]["t"] <= sent["t"] <= r["now"],
                "the peer's answer is not of this request's time")


BOTTLENECK = 1400
LEASE = ("confirmed_u", "operational_u", "confirmation_due", "evidence_expiry")


def beside(j, p, rows, r, step, what):
    """The attempt's own successful status next to `r` in the order the
    program made its calls: after it (`step` 1) or before it (-1). Only
    status calls of others, which change nothing, may stand between."""
    own = {id(x) for x in rows}
    near = [x for x in p.records if x["record"] == "call" and (x["seq"] - r["seq"]) * step > 0
            and (id(x) in own or op_of(x) != "status")]
    x = near[0 if step > 0 else -1] if near else {}
    b = body_of(x) if op_of(x) == "status" and x["return"] == 0 else None
    j.need(b, "no status right %s %s" % ("after" if step > 0 else "before", what))
    return b


def judge_report(j, inst, p, rows, run):
    e = inst["expect"]
    h = next(iter(ops(rows, "hint")), None)
    end = h or next(iter(ops(p.records, "hint")), None)  # not its own: no other proof is lost
    before = end and end["seq"]
    if not h and p.hides({"hint"}, {key_of(inst)}):
        # A second Sent that was refused is the one behind the missing report.
        seen = next((o["events"] for o in p.view.outputs() if o["rec"] in rows), [])
        before = next((x["seq"] for x in seen[1:2] if x["ret"] == -7
                       and x["kind"] in (None, SENT)), before)
    o, accepted, marks = candidate(j, inst, p, rows, before)
    bodies = [b for r in rows for b in [body_of(r)] if b]
    if o:
        j.need({r.get("subject") for r in rows if r["record"] == "call"}
               == {o["rec"].get("subject")}, "the attempt is not of one context")
        j.check(all(binding(b) == binding(body_of(o["rec"])) for b in bodies),
                "the binding changed during the attempt")
    if inst["fixture"] == "no-hint-control":
        j.check(not ops(p.records, "hint") and not any(
            s["hints_applied"] or s["os_hint_grade"] or s["value_flags2"] & 36
            for _, s in statuses(p.records)), "a report reached the control")
        r = released(j, p, rows, o, accepted, marks)
        sent = accepted is not None and beside(j, p, rows, o["events"][0]["rec"], 1, "the Sent")
        was = r and beside(j, p, rows, r, -1, "the answer")
        after = r and beside(j, p, rows, r, 1, "the answer")
        for s in filter(None, (sent, was)):
            j.check(s["pending"] == 1 and s["confirmed_u"] < o["u"],
                    "the request was not pending before its answer")
        if after:
            j.check((after["confirmed_u"], after["operational_u"], after["pending"])
                    == (e["confirmed_u"], e["confirmed_u"], 0),
                    "the answer confirmed U %d" % after["confirmed_u"])
        return
    control = next(i for i in run.manifest["instances"] if i["case"] == "V2-09"
                   and i["fixture"] == "no-hint-control")
    other = Judge()
    judge_instance(other, control, run)
    j.need(other.status() == PASS, "the control without a report did not succeed")
    if not o or not j.need(h, "no report was submitted"):
        return
    q = [r for r in rows if r["record"] == "errqueue" and o["seq"] < r["seq"] < h["seq"]]
    sent, v = _bytes(h.get("quote"), "bytes"), shown_of(h, "hint", "hint2")
    if j.need(q and sent is not None, "no size report before the submission"):
        quote = _bytes(q[-1], "quote") or b""
        j.check(agree(sent, quote, max(len(sent), len(quote))),
                "the submitted quote is not the socket's")
        j.need(sent and quote.startswith(sent), "the submitted quote is not shown")
    host, port = p.cell.get("outer_b", "0.0.0.0:0").rsplit(":", 1)
    want = dict(mtu=e["mtu"], origin=2, icmp_type=3, icmp_code=4, kind=1, dst_family=4,
                path=body_of(o["rec"])["path"], dst_port=int(port), quote_flags=1,
                dst_address=bytes(map(int, host.split("."))) + bytes(12))
    j.check(all(v.get(k, x) == x for k, x in want.items())
            and o["now"] <= v.get("received_at", o["now"]) <= h["now"],
            "the submitted report is not the socket's")
    j.check(h["return"] == 0, "the report returned %s" % h["return"])
    a, b = beside(j, p, rows, h, -1, "the report"), beside(j, p, rows, h, 1, "the report")
    if a:
        j.check(a["pending"] == 1, "the request was not pending before the report")
    if b:
        j.check(b["pending"] == 0, "the report did not retire the request")
        j.check((b["os_hint_grade"], b["os_hint_u"], b["search_bound_u"]) == (
            e["grade"], e["raw_u"], e["grid_u"]) and b["value_flags2"] & 36 == 36,
            "the report gave grade %d, raw %d, bound %d" % (
                b["os_hint_grade"], b["os_hint_u"], b["search_bound_u"]))
        j.check(b["confirmed_u"] == e["confirmed_u"], "the report changed the confirmation")
    if a and b:
        j.check((b["hints_applied"], b["hints_ignored"]) == (
            a["hints_applied"] + 1, a["hints_ignored"]), "the report was not counted once")
        j.check(all(a[k] == b[k] for k in LEASE), "the report changed the confirmation")
    r = released(j, p, rows, o, accepted, marks, h)
    if r:
        j.need(r["seq"] > h["seq"], "the answer was read before the report")
        c = beside(j, p, rows, r, 1, "the answer")
        if c:
            j.check(c["pending"] == 0, "a retired request's answer left it pending")
        after = [s for y, s in statuses(rows) if y["seq"] > r["seq"]]
        if b:
            j.check(all(s[k] == b[k] for s in after for k in LEASE + ("search_bound_u",)),
                    "a retired request's answer changed the confirmation")
    j.check(not any(x and x.get("kind") == 6 and x["handle"] == o["handle"]
                    for x in map(body_of, p.records)), "a fully sent request was canceled")
    dup = [x for x in o["events"] if x["seq"] > h["seq"]]
    if j.need(dup, "no second Sent of the retired handle"):
        j.check(all((x["kind"], x["ret"]) == (SENT, -7) for x in dup),
                "a second Sent returned %s" % [x["ret"] for x in dup])
        j.need(r and dup[0]["seq"] > r["seq"], "the second Sent was not after the answer")
    replaced(j, inst, p, rows, o, h)


def replaced(j, inst, p, rows, o, h):
    """The search goes on in the same attempt: one smaller request with a
    handle of its own, a whole pacing interval later, sent like any other."""
    more = [x for x in p.view.outputs() if x["seq"] > h["seq"]
            and x["flags"] == EV_REQUEST | EV_PROBE]
    if not j.need(more, "no replacement was admitted"):
        return
    m, e, what = more[0], inst["expect"], "the replacement"
    own_output(j, rows, m, "replacement")
    j.check(e["confirmed_u"] < m["u"] <= e["grid_u"], "the replacement is of U %d" % m["u"])
    j.check(m["handle"] not in {x["handle"] for x in p.view.outputs() if x["seq"] < m["seq"]},
            "the replacement reuses a handle")
    j.check(m["now"] - o["now"] >= PACE, "the replacement came %d ms after the request" % (
        m["now"] - o["now"]))
    j.need(m["now"] <= m["rec"]["t"], "the replacement's time is not the driver's")
    sent_once(j, m, what)
    on_wire(j, p, m, what)


def judge_hint(j, inst, p, rows, run):
    e = inst["expect"]
    h = only(j, ops(rows, "hint"), "report")
    if not h:
        return
    j.check(h["return"] == e["return"], "returned %s, not %d" % (h["return"], e["return"]))
    v, quote = input_of(h, "hint", "hint2"), _bytes(h.get("quote"), "bytes")
    if not j.need(v and quote is not None and len(quote) == h["quote"].get("len"),
                  "the report is not shown whole"):
        return
    if inst["subcase"] == "S1":
        first = next((r for r in ops(p.records, "hint") if r["seq"] < h["seq"]), None)
        if j.need(first, "no earlier report"):
            was, said = input_of(first, "hint", "hint2"), _bytes(first.get("quote"), "bytes")
            if j.need(was and said is not None and len(said) >= first["quote"].get("len", 0),
                      "the earlier report is not shown whole"):
                j.check(first["return"] == 0 and was == v and said == quote,
                        "not the same report")
        a, b = around(j, rows, h, "the report")
        if a and j.need(a[0]["now"] == b[0]["now"], "the two status calls are not of one time"):
            j.check(dict(a[1], hints_ignored=a[1]["hints_ignored"] + 1) == b[1],
                    "a duplicate changed more than its counter")
        return
    unchanged(j, rows, h, "a refused report")
    made, cfg, found = creation(p, h), config_of(p, h), []
    if made.get("api_version") == 1:
        found.append("kind")
    elif not j.need(cfg, "the context's configuration is not shown"):
        return
    elif not cfg["hint_features"] & 1:
        found.append("hints-off")
    if len(quote) > 1280:
        found.append("quote-length")
    if v["received_at"] > h["now"]:
        found.append("future-time")
    if (v["origin"], v["kind"], v["quote_flags"]) != (2, 1, 1) or not v["path"] \
            or v["dst_family"] != 4 or not v["dst_port"] or h["now"] < made.get("now", 0):
        found.append("value")
    j.check(found == [e["fault"]], "the report breaks %s, not %s" % (found, [e["fault"]]))


WHOLE_PROGRAM = ("V2-01", "V2-06", "V2-07", "V2-13")
CLAUSES = {
    ("V2-01", "S1"): judge_lifecycle, ("V2-01", "S2"): judge_blocked,
    ("V2-01", "S3"): judge_wakes, ("V2-01", "S4"): judge_region,
    ("V2-02", "S1"): judge_old_calls, ("V2-02", "S2"): judge_old_calls,
    ("V2-02", "S3"): judge_old_calls, ("V2-03", "S1"): judge_cross,
    ("V2-05", "S1"): judge_create, ("V2-05", "S2"): judge_update,
    ("V2-06", "S1"): judge_positive, ("V2-07", "S1"): judge_positive,
    ("V2-09", "S1"): judge_report, ("V2-12", "S1"): judge_rotation,
    ("V2-13", "S1"): judge_short, ("V2-13", "S2"): judge_retained,
    ("V2-13", "S3"): judge_short_sent, ("V2-13", "S4"): judge_local_deadline,
    ("V2-13", "S5"): judge_accounting,
}
CLAUSES.update({("V2-04", s): judge_create for s in ("S1", "S2", "S3", "S4")})
CLAUSES.update({("V2-08", s): judge_recredential for s in ("S1", "S2", "S3", "S4")})
CLAUSES.update({("V2-10", "S%d" % n): judge_hint for n in range(1, 6)})
CLAUSES.update({("V2-11", s): judge_atomic for s in ("S1", "S2", "S3", "S4", "S5")})


# ---------------------------------------------------------------- the lab (`--run`)
# Everything below runs only as root in the disposable lab, inside namespaces
# this run creates. It produces evidence and never a verdict.

ACK_U = 136  # the endpoint tier's acknowledgement with S4 = 0 (R3, vector C2)
WORKERS = 6
# Program: (peer, tier's service keys, limit in seconds). Peer `v1` is the
# unchanged version 1 host, `awg` the pinned stock amneziawg-go.
PROGRAMS = {
    "fixtures": (None, (), 60),
    "lifecycle": ("v1", (), 120), "cross": ("v1", (), 90),
    "expiry-I": ("v1", (), 120), "expiry-R": ("v1", (), 120),
    "regress-I": ("v1", (), 90), "regress-R": ("v1", (), 90),
    "hint-report": ("v1", (), 90), "hint-control": ("v1", (), 90),
    "echo-tunnel_host": ("awg", (), 150), "echo-beyond_peer": ("awg", (), 150),
    "responder-tunnel_host": ("awg", (KEY_ID,), 150),
    "responder-beyond_peer": ("awg", (KEY_ID,), 150),
    "retarget-I": ("awg", (), 200), "retarget-R": ("awg", (KEY_ID,), 200),
    "recredential-R": ("awg", (KEY_ID, NEW_KEY_ID), 200),
    "rotate-R": ("awg", (KEY_ID, NEW_KEY_ID), 240),
}


def private_file(path, text):
    with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
        f.write(text)
    return path


def build(repo, candidate, ev, work, host):
    """The candidate's library and both C hosts from an export of the exact
    commit; the driver given with `--host` must be what the candidate's
    source compiles to."""
    src, target = os.path.join(work, "src"), os.path.join(work, "target")
    matrix.export_candidate(repo, candidate, src)
    with open(os.path.join(ev, "build.log"), "w") as log:
        subprocess.run(["cargo", "+stable", "build", "--locked", "-p", "boringtun",
                        "--no-default-features", "--features", "ffi-bindings"], cwd=src,
                       env=dict(os.environ, CARGO_TARGET_DIR=target), stdout=log,
                       stderr=subprocess.STDOUT, check=True)
        lib = os.path.join(target, "debug", "libboringtun.so")

        def gcc(name, out, runpath):
            subprocess.run(["gcc", "-std=c11", "-Wall", "-Wextra", "-Wpedantic", "-Werror",
                            "tests/pmtu/" + name, "-Iboringtun/src", "-L" + os.path.dirname(lib),
                            "-Wl,-rpath," + runpath, "-lboringtun", "-o", out], cwd=src,
                           stdout=log, stderr=subprocess.STDOUT, check=True)
        dynamic = subprocess.run(["readelf", "-d", host], capture_output=True, text=True,
                                 check=True).stdout
        given = re.search(r"\((?:RUNPATH|RPATH)\)[^\[]*\[([^\]]*)\]", dynamic)
        again = os.path.join(work, "task7-ffi-v2-host")
        gcc("task7_ffi_v2_host.c", again, given.group(1) if given else os.path.dirname(lib))
        v1 = os.path.join(work, "task5-ffi-host")
        gcc("task5_ffi_host.c", v1, os.path.dirname(lib))
    os.mkdir(os.path.join(ev, ARCHIVE))
    for name, path in (("host", host), ("library", lib), ("v1_host", v1)):
        shutil.copyfile(path, os.path.join(ev, ARCHIVE, name))
    return {"host": {"path": host, "sha256": matrix.sha256_file(host),
                     "reproduced_sha256": matrix.sha256_file(again)},
            "library": {"path": os.path.realpath(lib), "sha256": matrix.sha256_file(lib)},
            "v1_host": {"path": v1, "sha256": matrix.sha256_file(v1)}}


def running(pid, path, library=False):
    """What process `pid` really runs, read through the kernel once it has
    become `path` (it starts as the tool that enters its namespace): the
    digest of its executable, and of the library mapped into it."""
    for _ in range(1000):
        if os.path.realpath("/proc/%d/exe" % pid) == os.path.realpath(path):
            break
        time.sleep(0.005)
    out = {"pid": pid, "exe": matrix.sha256_file("/proc/%d/exe" % pid)}
    if library:
        with open("/proc/%d/maps" % pid) as f:
            at = [x.split()[0] for x in f if "libboringtun" in x]
        out["library"] = matrix.sha256_file("/proc/%d/map_files/%s" % (pid, at[0]))
    return out


def running_script(pid, name):
    """The digest of the script a Python process was started with."""
    for _ in range(1000):
        with open("/proc/%d/cmdline" % pid, "rb") as f:
            argv = f.read().decode().split("\0")
        if "python" in os.path.basename(argv[0]):
            break
        time.sleep(0.005)
    path = next(x for x in argv[1:] if os.path.basename(x) == name)
    return {"pid": pid, "script": matrix.sha256_file(path)}


def make_lab(ev, src, args):
    """The lab object; its modules are imported here, so that evaluating
    evidence needs none of them."""
    import task6_lab
    import task7_responder_lab as responder

    class Cell(responder.Cell7R):
        def __init__(self, lab, name, k):
            super().__init__(lab, name, k)
            os.rmdir(self.dir)
            self.dir = os.path.join(lab.ev, "programs", name)
            os.makedirs(self.dir)
            for side in "ab":
                private = tunnel_key(name, side)
                public = task6_lab.x25519(private, (9).to_bytes(32, "little"))
                self.keys[side] = (private.hex(), public.hex())

        def file(self, name):
            return os.path.join(self.dir, name)

    class Lab(responder.Lab7R):
        def next_cell(self, name):
            with self.lock:
                self.k += 1
                return Cell(self, name, self.k)

        def program(self, name):
            peer, keys, limit = PROGRAMS[name]
            c = self.next_cell(name)
            hints, beyond = name.startswith("hint-"), name.endswith("beyond_peer")
            c.topology(mtu_rb=1400 if hints else 1500)
            if hints:
                # The one case whose router may report a size (plan 7, V2-09).
                c.ex("r", "nft", "delete", "table", "inet", "t6")
                self.alternate(c)
            if beyond:
                c.segment()
                # This stage needs the whole Base request at the target.
                c.ex("x", "ip", "link", "set", "xs", "mtu", "1500")
                c.ex("s", "ip", "link", "set", "eth0", "mtu", "1500")
            outer = {"a": "%s:%d" % (c.addr4["a"], task6_lab.WG_A),
                     "b": "%s:%d" % (c.addr4["b"], task6_lab.WG_B)}
            cell = {"program": name, "tier": name[-1] if name[-2] == "-" else
                    {"echo": "I", "responder": "R"}.get(name.split("-")[0], "none"),
                    "peer": peer, "source": c.inner4["a"], "new_target": "10.77.0.3",
                    "target": c.seg["s"] if beyond else c.inner4["b"], "port": 4797,
                    "outer_a": outer["a"], "outer_b": outer["b"], "key_id": KEY_ID,
                    "new_key_id": NEW_KEY_ID, "mtu": 1400 if hints else 1500}
            with open(c.file("cell.json"), "w") as f:
                json.dump(cell, f, indent=1, sort_keys=True)
            seen = {}
            for dev in ("ra", "rb"):
                c.full_capture("r", dev, dev)
            self.tun(c, "a")
            c.full_capture("a", c.ifname["a"], "tun-a")
            if peer == "v1":
                self.tun(c, "b")
                p = self.v1_peer(c, outer)
                seen["peer"] = running(p.pid, self.v1_host, True)
            elif peer == "awg":
                c.start("b", self.args.awg_go, kind="amneziawg-go")
                seen["peer"] = running(c.procs[-1].pid, self.args.awg_go)
                self.ipv4_only(c, "b")
                c.ex("b", "ip", "addr", "add", "10.77.0.3/24", "dev", c.ifname["b"])
                c.configure("b", 4)
            if peer:
                c.full_capture("b", c.ifname["b"], "tun-b")
            if keys:
                first = keys if name in ("recredential-R", "rotate-R") else keys[:1]
                seen["service"] = self.service(c, "service", "s" if beyond else "b",
                                               cell["target"], first)
            if name == "retarget-R":
                seen["service-new"] = self.service(c, "service-new", "b", cell["new_target"],
                                                   (NEW_KEY_ID,))
            hold = os.path.join(self.private, name + ".hold")
            os.mkfifo(hold, 0o600)
            driver = ["env", "LD_LIBRARY_PATH=" + os.path.dirname(self.library), self.args.host,
                      "--abi", "v2", "--program", name, "--run-id", self.args.run_id, "--log",
                      c.file("host.jsonl"), "--secrets", self.secrets(c, name), "--ifname", "eth0",
                      "--listen", outer["a"], "--peer", outer["b"], "--tun", c.ifname["a"],
                      "--force-wouldblock", "1", "--hold", hold]
            if hints:
                fifo, seen["branch"] = self.branch(c, outer)
                driver += ["--ctl", fifo]
            if peer:
                c.bg("a", ["ping", "-n", "-i", "1", "-s", "56", c.inner4["b"]], c.file("ping.log"))
            p = c.bg("a", driver, c.file("driver.log"))
            self.identify(c, p, seen, hold)
            try:
                code = p.wait(timeout=limit)
            except subprocess.TimeoutExpired:
                code = "stopped after %d s" % limit
            # What is still in flight reaches its capture before they stop.
            time.sleep(1.0)
            c.stop()
            return {"driver_exit": code}

        def identify(self, c, p, seen, hold):
            """The driver waits at `hold`, its library loaded and nothing
            called yet, until its executable and library are identified."""
            for _ in range(2000):
                try:
                    fd = os.open(hold, os.O_WRONLY | os.O_NONBLOCK)
                    break
                except OSError:  # it has not opened its end
                    if p.poll() is not None:
                        raise task6_lab.SetupError("the driver ended before its first call")
                    time.sleep(0.005)
            else:
                raise task6_lab.SetupError("the driver did not start")
            try:
                seen["driver"] = running(p.pid, self.args.host, True)
                write_json(c.file("processes.json"), seen)
            finally:
                os.close(fd)

        @staticmethod
        def ipv4_only(c, side):
            """No router solicitations of the kernel's among the packets."""
            c.ex(side, "sysctl", "-q", "-w",
                 "net.ipv6.conf.%s.disable_ipv6=1" % c.ifname[side])

        @staticmethod
        def tun(c, side):
            """A persistent TUN device, there before its process so that the
            capture on it misses nothing."""
            dev = c.ifname[side]
            c.ex(side, "ip", "tuntap", "add", "dev", dev, "mode", "tun")
            Lab.ipv4_only(c, side)
            c.ex(side, "ip", "addr", "add", c.inner4[side] + "/24", "dev", dev)
            c.ex(side, "ip", "link", "set", dev, "up")

        def v1_peer(self, c, outer):
            key = [base64.b64encode(bytes.fromhex(x)).decode()
                   for x in (c.keys["b"][0], c.keys["a"][1])]
            return c.bg("b", [self.v1_host, "--log", c.file("peer.jsonl"), "--family", "4",
                       "--connected", "1", "--ifname", "eth0", "--listen", outer["b"], "--peer",
                       outer["a"], "--key", key[0], "--peer-key", key[1], "--index", "2",
                       "--inner4", c.inner4["b"], "--tun", c.ifname["b"], "--duration-ms",
                       "600000"], c.file("peer.err"))

        def secrets(self, c, name):
            key = [base64.b64encode(bytes.fromhex(x)).decode()
                   for x in (c.keys["a"][0], c.keys["b"][1])]
            lines = ["private " + key[0], "peer " + key[1]]
            lines += ["credential %d %s" % (k, credential(name, k).hex())
                      for k in (KEY_ID, NEW_KEY_ID)]
            return private_file(os.path.join(self.private, name + ".secrets"),
                                "\n".join(lines) + "\n")

        def service(self, c, role, side, bind, keys):
            path = private_file(os.path.join(self.private, "%s.%s.json" % (c.name, role)),
                                json.dumps({"keys": [{"key_id": k, "secret_hex": credential(
                                    c.name, k).hex()} for k in keys]}))
            p = c.bg(side, ["python3", "-I", self.args.responder, "--bind", bind, "--port", "4797",
                            "--credentials", path, "--log", c.file(role + ".jsonl")],
                     c.file(role + ".err"))
            for _ in range(100):
                if os.path.exists(c.file(role + ".jsonl")):
                    return running_script(p.pid, os.path.basename(self.args.responder))
                time.sleep(0.05)
            raise task6_lab.SetupError("the %s did not start" % role)

        @staticmethod
        def alternate(c):
            """A second link from R to B that fits the candidate. Only the
            branch process uses it, with whole frames."""
            task6_lab.sh(["ip", "link", "add", "alt", "netns", c.ns["r"], "type", "veth", "peer",
                          "name", "alt", "netns", c.ns["b"]])
            for side in "rb":
                c.ex(side, "ip", "link", "set", "alt", "mtu", "1500", "up")
            c.ex("b", "sysctl", "-q", "-w", "net.ipv4.conf.all.rp_filter=0",
                 "net.ipv4.conf.alt.rp_filter=0")
            c.full_capture("r", "alt", "alt")

        def branch(self, c, outer):
            fifo = os.path.join(self.private, c.name + ".ctl")
            os.mkfifo(fifo, 0o600)

            def mac(side, dev):
                return c.ex(side, "cat", "/sys/class/net/%s/address" % dev).stdout.strip()
            p = c.bg("r", ["python3", "-B", os.path.abspath(__file__), "--branch", "--log",
                           c.file("branch.jsonl"), "--ctl", fifo, "--outer-a", outer["a"],
                           "--outer-b", outer["b"], "--mac-a", mac("a", "eth0"), "--mac-b",
                           mac("b", "alt")], c.file("branch.err"))
            for _ in range(100):
                if os.path.exists(c.file("branch.jsonl")):
                    return fifo, running_script(p.pid, os.path.basename(__file__))
                time.sleep(0.05)
            raise task6_lab.SetupError("the branch did not start")

        def one(self, name):
            try:
                return name, self.program(name)
            except Exception as e:  # its missing evidence is INCOMPLETE
                return name, {"error": "%s: %s" % (type(e).__name__, str(e)[:600])}

    lab = Lab(ev, src, args)
    lab.private = os.path.join(args.work_dir, "private")
    os.mkdir(lab.private, 0o700)
    return lab


def branch(args):
    """V2-09's branch on R. The bottleneck drops the candidate and reports
    it. This process saw the candidate on A's link and hands the peer that
    very datagram once, over the alternate link. The peer's acknowledgement
    is held and released once, on the driver's word; until then nothing of
    the peer's reaches A."""
    import select
    import socket
    log = open(args.log, "w")

    def note(event, **kw):
        log.write(json.dumps(dict(kw, event=event, t=time.time())) + "\n")
        log.flush()

    def nft(text):
        subprocess.run(["nft", "-f", "-"], input=text, text=True, check=True)

    def raw(dev):
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800))
        s.bind((dev, 0x0800))
        return s

    def give(sock, dev, mac, datagram, ends):
        """The same payload and addresses in a frame with a whole checksum:
        the captured one may have left that to the device."""
        (sip, sport), (dip, dport) = [e.rsplit(":", 1) for e in ends]
        pkt = codec.udp_packet(ipaddress.ip_address(sip).packed, ipaddress.ip_address(dip).packed,
                               int(sport), int(dport), datagram)
        own = open("/sys/class/net/%s/address" % dev).read().strip()
        sock.send(b"".join(bytes.fromhex(m.replace(":", "")) for m in (mac, own)) + b"\x08\0" + pkt)

    ra, rb, alt = raw("ra"), raw("rb"), raw("alt")
    ctl = os.open(args.ctl, os.O_RDWR | os.O_NONBLOCK)
    nft("table ip t7v2 {\n chain hold { type filter hook forward priority -30; policy accept; }\n}\n")
    note("start", pid=os.getpid())
    forwarded = held = None
    word = False
    while True:
        for s in select.select([ra, rb, ctl], [], [])[0]:
            if s is ctl:
                word = b"release" in os.read(ctl, 4096)
                continue
            frame, (_, _, kind, _, _) = s.recvfrom(65536)
            d = outer_udp(frame[14:]) if kind != socket.PACKET_OUTGOING else None
            if d is None or d[2][:1] != b"\x04":
                continue
            if s is ra and forwarded is None and d[1] == args.outer_b and len(d[2]) == 1472:
                nft('add rule ip t7v2 hold iifname "rb" meta l4proto udp drop\n')
                give(alt, "alt", args.mac_b, d[2], (args.outer_a, args.outer_b))
                forwarded = d[2]
                note("forwarded", sha256=hashlib.sha256(d[2]).hexdigest(), len=len(d[2]))
            elif s is rb and forwarded and held is None and d[1] == args.outer_a \
                    and len(d[2]) == ACK_U:
                held = d[2]
                note("held", sha256=hashlib.sha256(d[2]).hexdigest(), len=len(d[2]))
        # Once, when both the answer and the driver's word are here.
        if held and word:
            give(ra, "ra", args.mac_a, held, (args.outer_b, args.outer_a))
            note("released", sha256=hashlib.sha256(held).hexdigest(), len=len(held))
            nft("flush chain ip t7v2 hold\n")
            word = False


# ---------------------------------------------------------------- the run and its record

SCHEMA = 1
IDENTITY = tuple("tests/pmtu/" + n for n in (
    "task7_ffi_v2_conformance.py", "task7_ffi_v2_conformance.sh", "task7_ffi_v2_host.c",
    "task7_ffi_v2_scenarios.json", "task5_ffi_host.c", "task6_lab.py", "task6_pcap.py",
    "task7_echo_lab.py", "task7_matrix.py", "task7_matrix.sh", "task7_responder.py",
    "task7_responder_lab.py", "task7_vectors.py")) + ("boringtun/src/wireguard_ffi.h",)
SCENARIOS = "tests/pmtu/task7_ffi_v2_scenarios.json"
RESPONDER = "tests/pmtu/task7_responder.py"
EVALUATOR = "tests/pmtu/task7_ffi_v2_conformance.py"
BINARIES = ("awg_go", "host", "library", "responder", "v1_host")


def identity(repo, candidate):
    """({path: sha256 in the candidate}, errors): the files that make this
    evidence and judge it, and whether the ones running here are those."""
    ident, errors = {}, []
    root = os.path.dirname(os.path.dirname(HERE))
    for rel in IDENTITY:
        blob = matrix.candidate_blob(repo, candidate, rel)
        if blob is None:
            errors.append("%s is absent from the candidate" % rel)
            continue
        ident[rel] = hashlib.sha256(blob).hexdigest()
        try:
            mine = matrix.sha256_file(os.path.join(root, *rel.split("/")))
        except OSError:
            mine = None
        if mine != ident[rel]:
            errors.append("%s here is not the candidate's" % rel)
    return ident, errors


def inputs_of(ev):
    """{relative path: sha256} of every program's file and of the archived
    executables."""
    out = {}
    for top in ("programs", ARCHIVE):
        for root, _, names in os.walk(os.path.join(ev, top)):
            for n in names:
                path = os.path.join(root, n)
                out[os.path.relpath(path, ev).replace(os.sep, "/")] = matrix.sha256_file(path)
    return out


def source_errors(args, features):
    """(tree, identity, errors) of what the caller named."""
    tree, why = matrix.resolve_candidate(args.repo, args.candidate)
    if why:
        return None, {}, [why]
    errors = []
    try:
        matrix.git(args.repo, "merge-base", "--is-ancestor", args.base, args.candidate)
    except (OSError, subprocess.CalledProcessError):
        errors.append("the base %s is not an ancestor of the candidate" % args.base)
    ident, bad = identity(args.repo, args.candidate)
    if ident.get(SCENARIOS) != matrix.sha256_file(args.scenarios):
        bad.append("the scenario file is not the candidate's")
    if features != FEATURES:
        bad.append("the features %s are not this stage's" % ",".join(features))
    return tree, ident, errors + bad


def write_json(path, obj):
    with open(path + ".tmp", "w") as f:
        json.dump(obj, f, indent=1, sort_keys=True)
    os.replace(path + ".tmp", path)


def seal(ev, meta, manifest):
    """Bind the evidence to its run and derive the verdict from exactly it."""
    meta["inputs"] = inputs_of(ev)
    write_json(os.path.join(ev, "run.json"), meta)
    try:
        result = evaluate(manifest, Run(ev, manifest), FEATURES)
    except Refused as e:
        result = {"instances": {}, "coverage": [], "exit": 3, "refused": str(e)}
    result["run_sha256"] = matrix.sha256_file(os.path.join(ev, "run.json"))
    write_json(os.path.join(ev, "results.json"), result)
    return result


def report(result, loose=(), pending=""):
    """Print the verdict. Only a run with nothing missing around it gets a
    count of passes."""
    for name, v in sorted(result["instances"].items()):
        if v["status"] != PASS:
            print("%-11s%s: %s" % (v["status"], name, "; ".join(v["why"])[:700]))
    if "refused" in result:
        print("REFUSED: " + result["refused"])
    for e in loose:
        print("INCOMPLETE: " + e)
    if loose:
        print("NOT QUALIFIED: the record of this run does not hold together")
        return result["exit"] if result["exit"] == 1 else 3
    count = {s: sum(v["status"] == s for v in result["instances"].values())
             for s in (PASS, FAIL, INCOMPLETE)}
    print("%sinstances: %d PASS, %d FAIL, %d INCOMPLETE; %d count as version 2 coverage%s" % (
        "NOT QUALIFIED; " if result["exit"] else "", count[PASS], count[FAIL], count[INCOMPLETE],
        len(result["coverage"]), pending))
    return result["exit"]


def run(args, manifest):
    import concurrent.futures
    import uuid
    ev = args.evidence_dir
    tree, ident, errors = source_errors(args, FEATURES)
    for path in (args.host, args.awg_go, args.responder):
        if not os.path.isfile(path):
            errors.append("%s does not exist" % path)
        elif path == args.awg_go and matrix.sha256_file(path) != AWG_GO_SHA256:
            errors.append("%s is not the approved amneziawg-go build" % path)
    if errors:
        for e in errors:
            print("INCOMPLETE: " + e)
        return 3
    os.makedirs(args.work_dir, mode=0o700, exist_ok=True)
    args.run_id, args.tag = uuid.uuid4().hex, "t7v"
    args.host, args.responder = os.path.abspath(args.host), os.path.abspath(args.responder)
    binaries = build(args.repo, args.candidate, ev, args.work_dir, args.host)
    for key in ("awg_go", "responder"):
        path = getattr(args, key)
        binaries[key] = {"path": path, "sha256": matrix.sha256_file(path)}
    lab = make_lab(ev, os.path.join(args.work_dir, "src"), args)
    lab.library, lab.v1_host = binaries["library"]["path"], binaries["v1_host"]["path"]
    why = lab.oracle_provenance("awg_go")
    if why:
        print("INCOMPLETE: " + why)
        return 3
    names = [n for n in PROGRAMS if not args.only or n in args.only.split(",")]
    try:
        with concurrent.futures.ThreadPoolExecutor(WORKERS) as pool:
            programs = dict(pool.map(lab.one, names))
    finally:
        lab.cleanup()
        shutil.rmtree(lab.private, ignore_errors=True)
    for n, v in sorted(programs.items()):
        print("program %-24s %s" % (n, json.dumps(v)))
    meta = {"schema": SCHEMA, "suite": "v2", "run_id": args.run_id, "host_abi": args.host_abi,
            "features": list(FEATURES), "candidate": args.candidate, "candidate_tree": tree,
            "base": args.base, "identity": ident, "binaries": binaries, "programs": programs,
            "awg_go_version": lab.meta["awg_go"]["go_version_m"]}
    return report(seal(ev, meta, manifest), pending=" (before the final host check)")


def record_errors(meta, args, tree, ident, ev):
    """Why `run.json` is not a record of this candidate's run with exactly
    the evidence now in `ev`."""
    errors = []
    want = {"schema": SCHEMA, "suite": "v2", "host_abi": "v2", "features": list(FEATURES),
            "candidate": args.candidate, "candidate_tree": tree, "base": args.base,
            "identity": ident}
    for key, v in want.items():
        if not matrix._same_json(meta.get(key), v):
            errors.append("the run's %s is not this one's" % key)
    now, bound = inputs_of(ev), meta.get("inputs")
    if not isinstance(bound, dict) or not bound:
        errors.append("the run bound no evidence files")
    else:
        for name in sorted(set(now) | set(bound)):
            if now.get(name) != bound.get(name):
                errors.append("%s is not the file the run bound" % name)
    return errors


def evaluate_only(args, manifest):
    ev = args.evidence_dir
    try:
        meta = load(os.path.join(ev, "run.json"))
        old = load(os.path.join(ev, "results.json"))
    except (OSError, ValueError) as e:
        print("INCOMPLETE: no readable record of a run: %s" % e)
        return 3
    tree, ident, errors = source_errors(args, FEATURES)
    if not isinstance(meta, dict) or not isinstance(old, dict):
        errors.append("the record is malformed")
    if not errors:
        errors = record_errors(meta, args, tree, ident, ev)
    if errors:
        for e in errors:
            print("INCOMPLETE: " + e)
        print("INCOMPLETE: not a qualification of this candidate")
        return 3
    try:
        result = evaluate(manifest, Run(ev, manifest), FEATURES)
    except Refused as e:
        print("REFUSED: %s" % e)
        return 3
    code = result["exit"]
    loose = ["the recorded %s is not what the evidence gives" % k
             for k in ("instances", "coverage", "exit") if not matrix._same_json(
                 old.get(k), json.loads(json.dumps(result[k])))]
    if old.get("run_sha256") != matrix.sha256_file(os.path.join(ev, "run.json")):
        loose.append("the results are not of this run record")
    loose += matrix.cleanup_record_errors(ev, code)
    # A proven failure stays one; anything else needs the whole record.
    code = report(result, loose)
    print("offline evaluation exit %d" % code)
    return code


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    mode = ap.add_mutually_exclusive_group(required=True)
    for m in ("validate", "run", "evaluate", "branch"):
        mode.add_argument("--" + m, action="store_true")
    for name in ("scenarios", "candidate", "base", "repo", "host-abi", "features", "evidence-dir",
                 "work-dir", "host", "awg-go", "responder", "only", "log", "ctl", "outer-a",
                 "outer-b", "mac-a", "mac-b"):
        ap.add_argument("--" + name)
    args = ap.parse_args(argv)
    if args.branch:
        return branch(args)
    try:
        manifest = load(args.scenarios or os.path.join(HERE, "task7_ffi_v2_scenarios.json"))
        errors = validate(manifest)
    except (OSError, ValueError) as e:
        errors = [str(e)]
    if not args.validate:
        if args.host_abi != "v2":
            errors.append("--host-abi v2 is the only suite")
        if tuple((args.features or "").split(",")) != FEATURES:
            errors.append("--features must be exactly %s" % ",".join(FEATURES))
        need = ("scenarios", "candidate", "base", "repo", "evidence_dir") + (
            ("work_dir", "host", "awg_go", "responder") if args.run else ())
        errors += ["--%s is required" % n.replace("_", "-") for n in need if not getattr(args, n)]
    for e in errors:
        print("INVALID: " + e)
    if errors:
        return 3
    if args.validate:
        print("scenario inventory valid: %d instances" % len(manifest["instances"]))
        return 0
    try:
        return run(args, manifest) if args.run else evaluate_only(args, manifest)
    except Exception as e:  # never a verdict: such evidence qualifies nothing
        print("INCOMPLETE: aborted: %s: %s" % (type(e).__name__, e))
        return 3


if __name__ == "__main__":
    sys.exit(main())
