#!/usr/bin/env python3
# Copyright (c) 2026 Vadim Smirnov (doing business as WireSock). All rights reserved.
# SPDX-License-Identifier: BSD-3-Clause
"""Helpers for tests/pmtu/task4_socket_smoke.sh.

This orchestrates the peer side and decodes evidence independently; it never
reimplements the qualified socket under test (that is the Rust production
factory, run by the harness). Subcommands:

  testbin BUILD_JSON        print the lib test executable from cargo JSON
  sockaddr ADDR PORT        print ADDR:PORT, bracketing IPv6
  sink --bind A --port P --seconds S
                            receive datagrams, print one JSON object with the
                            exact length of each (recvmsg with MSG_TRUNC)
  prime --dst D --port P --size N
                            send one DF/PMTUDISC_DO datagram through the
                            bottleneck so the router's ICMP updates the cache
  control --dst D --port P --size N
                            a PMTUDISC_DO control send: EMSGSIZE proves the
                            cached (stale) PMTU is still in force
  verify ...                compare the Rust result, receiver lengths and the
                            capture; print one JSON result line
  summary RESULTS           print a summary; exit 0 only if every check passed
"""

import json
import socket
import struct
import sys
import time

IP_MTU_DISCOVER = 10
IP_PMTUDISC_DO = 2
IPV6_MTU_DISCOVER = 23
IPV6_PMTUDISC_DO = 2


def family_of(addr):
    return socket.AF_INET6 if ":" in addr else socket.AF_INET


def cmd_testbin(path):
    exe = None
    with open(path, encoding="utf-8") as f:
        for line in f:
            try:
                msg = json.loads(line)
            except ValueError:
                continue
            if msg.get("reason") != "compiler-artifact" or not msg.get("executable"):
                continue
            target = msg.get("target", {})
            # The library test harness: boringtun's lib target is built as
            # staticlib/cdylib/rlib, so match any library kind, test profile.
            lib_kinds = {"lib", "rlib", "staticlib", "cdylib"}
            if (
                target.get("name") == "boringtun"
                and msg.get("profile", {}).get("test")
                and lib_kinds & set(target.get("kind", []))
            ):
                exe = msg["executable"]
    if not exe:
        return 1
    print(exe)
    return 0


def cmd_sockaddr(addr, port):
    print(f"[{addr}]:{port}" if ":" in addr else f"{addr}:{port}")
    return 0


def cmd_sink(bind, port, seconds):
    fam = family_of(bind)
    s = socket.socket(fam, socket.SOCK_DGRAM)
    s.bind((bind, int(port)))
    s.settimeout(0.2)
    lengths = []
    end = time.monotonic() + float(seconds)
    while time.monotonic() < end:
        try:
            # recvmsg returns (data, ancdata, msg_flags, address); a 65535
            # buffer holds any non-jumbogram datagram, and MSG_TRUNC in
            # msg_flags would report a truncation.
            data, _ancdata, flags, _address = s.recvmsg(65535)
        except socket.timeout:
            continue
        lengths.append({"len": len(data), "truncated": bool(flags & socket.MSG_TRUNC)})
    print(json.dumps({"bind": bind, "port": int(port), "datagrams": lengths}))
    return 0


def do_socket(dst):
    fam = family_of(dst)
    s = socket.socket(fam, socket.SOCK_DGRAM)
    if fam == socket.AF_INET:
        s.setsockopt(socket.IPPROTO_IP, IP_MTU_DISCOVER, IP_PMTUDISC_DO)
    else:
        s.setsockopt(socket.IPPROTO_IPV6, IPV6_MTU_DISCOVER, IPV6_PMTUDISC_DO)
    return s


def send_once(dst, port, size):
    s = do_socket(dst)
    try:
        n = s.sendto(b"\xa5" * int(size), (dst, int(port)))
        return {"result": "sent", "bytes": n}
    except OSError as e:
        return {"result": "emsgsize" if e.errno == 90 else f"errno:{e.errno}"}


def cmd_prime(dst, port, size):
    first = send_once(dst, port, size)
    time.sleep(0.5)
    # A second send after the router's ICMP: now refused locally.
    second = send_once(dst, port, size)
    print(json.dumps({"dst": dst, "size": int(size), "first": first, "second": second}))
    return 0


def cmd_control(dst, port, size):
    out = send_once(dst, port, size)
    out.update({"dst": dst, "size": int(size), "socket": "PMTUDISC_DO control"})
    print(json.dumps(out))
    return 0


def pcap_packets(path):
    """Yield (linktype, frame bytes) from a classic pcap file."""
    with open(path, "rb") as f:
        head = f.read(24)
        if len(head) < 24:
            return
        magic = struct.unpack("<I", head[:4])[0]
        endian = "<" if magic in (0xA1B2C3D4, 0xA1B23C4D) else ">"
        linktype = struct.unpack(endian + "I", head[20:24])[0]
        while True:
            rec = f.read(16)
            if len(rec) < 16:
                return
            incl = struct.unpack(endian + "IIII", rec)[2]
            yield linktype, f.read(incl)


def decode(frame, linktype):
    """Return (family, udp_payload_len_or_None, is_fragment, dport_or_None)."""
    if linktype == 1:  # Ethernet
        if len(frame) < 14:
            return None
        ethertype = struct.unpack("!H", frame[12:14])[0]
        ip = frame[14:]
    elif linktype == 113:  # Linux cooked
        ethertype = struct.unpack("!H", frame[14:16])[0]
        ip = frame[16:]
    else:
        return None
    if ethertype == 0x0800 and len(ip) >= 20:
        ihl = (ip[0] & 0x0F) * 4
        frag = struct.unpack("!H", ip[6:8])[0]
        is_frag = bool(frag & 0x2000) or (frag & 0x1FFF) != 0
        udp = dport = None
        if ip[9] == 17 and (frag & 0x1FFF) == 0 and not (frag & 0x2000):
            dport = struct.unpack("!H", ip[ihl + 2:ihl + 4])[0]
            udp = struct.unpack("!H", ip[ihl + 4:ihl + 6])[0] - 8
        return ("ipv4", udp, is_frag, dport)
    if ethertype == 0x86DD and len(ip) >= 40:
        nh = ip[6]
        if nh == 44:
            return ("ipv6", None, True, None)
        udp = dport = None
        if nh == 17:
            dport = struct.unpack("!H", ip[42:44])[0]
            udp = struct.unpack("!H", ip[44:46])[0] - 8
        return ("ipv6", udp, False, dport)
    return None


def cmd_verify(args):
    opts = dict(zip(args[0::2], args[1::2]))
    fam, mode = opts["--family"], opts["--mode"]
    port = int(opts["--port"])
    sizes = [int(x) for x in opts["--sizes"].split(",")]
    expect = opts["--expect"].split(",")
    rust_exit = int(opts["--rust-exit"])
    rust_line = None
    with open(opts["--rust-log"], encoding="utf-8", errors="replace") as f:
        for line in f:
            # libtest prints the line after the test name on the same line.
            marker = line.find("PMTU_SMOKE_RESULT ")
            if marker >= 0:
                rust_line = json.loads(line[marker + len("PMTU_SMOKE_RESULT "):])
    try:
        with open(opts["--received"], encoding="utf-8") as f:
            received = json.load(f)["datagrams"]
    except (OSError, ValueError, KeyError):
        received = []
    frames = []
    try:
        for linktype, frame in pcap_packets(opts["--pcap"]):
            d = decode(frame, linktype)
            if d:
                frames.append(d)
    except OSError:
        pass
    # The capture runs only for this mode; fragments carry no port, so any
    # fragment in its window counts against it.
    fragments = sum(1 for d in frames if d[2])
    whole = [d[1] for d in frames if d[1] is not None and d[3] == port]
    sent = [s for s, e in zip(sizes, expect) if e == "sent"]
    got = [r["len"] for r in received]
    truncated = any(r["truncated"] for r in received)
    if mode == "legacy":
        # A contrast, not a qualification: the default policy under a stale
        # cache fragments locally.
        result = {
            "family": fam, "mode": mode, "check": "legacy_contrast",
            "rust_exit": rust_exit, "received": got, "capture_fragments": fragments,
            "result": "INFO",
        }
        print(json.dumps(result))
        return 0
    ok = (
        rust_exit == 0
        and rust_line is not None
        and sorted(got) == sorted(sent)
        and not truncated
        and fragments == 0
        and sorted(whole) == sorted(sent)
    )
    result = {
        "family": fam, "mode": mode, "check": "qualified_socket",
        "rust_exit": rust_exit, "rust": rust_line, "expected_sent": sent,
        "received": got, "capture_whole_udp": whole, "capture_fragments": fragments,
        "receiver_truncated": truncated, "result": "PASS" if ok else "FAILED",
    }
    print(json.dumps(result))
    return 0


def cmd_summary(path):
    rows = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    want = {(fam, mode) for fam in ("ipv4", "ipv6") for mode in ("shared", "connected")}
    passed = {
        (r["family"], r["mode"]) for r in rows
        if r.get("check") == "qualified_socket" and r["result"] == "PASS"
    }
    stale = {r["family"] for r in rows if r.get("check") == "cache_still_stale" and r["result"] == "PASS"}
    for fam, mode in sorted(want):
        state = "PASS" if (fam, mode) in passed and fam in stale else "NOT PASSED"
        print(f"{fam} {mode}: {state}")
    for r in rows:
        if r.get("check") == "legacy_contrast":
            print(f"{r['family']} legacy contrast: fragments in capture = {r['capture_fragments']}")
    return 0 if passed == want and stale == {"ipv4", "ipv6"} else 1


def main(argv):
    cmd, rest = argv[1], argv[2:]
    if cmd == "testbin":
        return cmd_testbin(rest[0])
    if cmd == "sockaddr":
        return cmd_sockaddr(rest[0], rest[1])
    opts = dict(zip(rest[0::2], rest[1::2]))
    if cmd == "sink":
        return cmd_sink(opts["--bind"], opts["--port"], opts["--seconds"])
    if cmd == "prime":
        return cmd_prime(opts["--dst"], opts["--port"], opts["--size"])
    if cmd == "control":
        return cmd_control(opts["--dst"], opts["--port"], opts["--size"])
    if cmd == "verify":
        return cmd_verify(rest)
    if cmd == "summary":
        return cmd_summary(rest[0])
    print(f"unknown command {cmd}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
