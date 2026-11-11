# Copyright (c) 2026 Vadim Smirnov (doing business as WireSock). All rights reserved.
# SPDX-License-Identifier: BSD-3-Clause
"""Independent packet decoding for the DPLPMTUD Task 6 matrix.

Reads classic pcap files written by tcpdump and decodes the outer IP/UDP
headers and inner ICMP errors with the standard library only. Nothing here
imports or mirrors product code: an observation is what the captured bytes
say, judged against the R3 size equation (U = UDP length - 8) and the IP
headers' own DF/MF/offset fields.

A capture is evidence only when it is complete (`evidence`, `packets`,
`check`): a supported classic pcap global header; every record header and
body complete up to a clean end of file; each record no longer than the
snaplen, never longer than the packet it records, and shorter only when cut
at the snaplen; IP and UDP lengths consistent with the recorded packet; and
tcpdump's own final report beside it (`<capture>.txt`) with no packet
dropped by the kernel and exactly as many `packets captured` as the file
holds records (`packets received by filter` is a different count). With
`full=True` every record must also hold its whole packet, for checks that
compare packet bytes. Anything else raises `CaptureError` with the reason;
nothing is ever returned as a shortened trace. A header-only file with a
report of zero captured packets is a valid, empty capture. `live_packets`
reads a capture still being written, for progress monitoring only: it is
never evidence.
"""

import os
import re
import struct

LINK_ETHERNET = 1
LINK_RAW = 101
LINK_DLT_RAW = 12
LINK_LINUX_SLL = 113
LINK_LINUX_SLL2 = 276

# Link-layer header length before the IP packet, per supported link type.
LINK_HEADER = {LINK_ETHERNET: 14, LINK_RAW: 0, LINK_DLT_RAW: 0, LINK_LINUX_SLL: 16,
               LINK_LINUX_SLL2: 20}


class CaptureError(ValueError):
    """A capture that is not complete evidence; the message says why."""


def _read_records(path, full=False, lenient=False):
    """(link, snaplen, [(ts, frame, orig_len)]) of a classic pcap file.

    Strict unless `lenient` (then the valid prefix of a capture still being
    written is returned, for monitoring only)."""
    if not os.path.exists(path):
        raise CaptureError("capture missing: %s" % path)
    with open(path, "rb") as f:
        data = f.read()
    if len(data) < 24:
        raise CaptureError("short global header (%d bytes): %s" % (len(data), path))
    magic = struct.unpack("<I", data[:4])[0]
    if magic in (0xA1B2C3D4, 0xA1B23C4D):
        e = "<"
    elif magic in (0xD4C3B2A1, 0x4D3CB2A1):
        e = ">"
    else:
        raise CaptureError("not a classic pcap file: %s" % path)
    nano = magic in (0xA1B23C4D, 0x4D3CB2A1)
    major, minor, _zone, _sigfigs, snaplen, link = struct.unpack(e + "HHiIII", data[4:24])
    if (major, minor) != (2, 4):
        raise CaptureError("unsupported pcap version %d.%d: %s" % (major, minor, path))
    if snaplen == 0:
        raise CaptureError("snaplen 0: %s" % path)
    if link not in LINK_HEADER:
        raise CaptureError("unsupported link type %d: %s" % (link, path))
    scale = 1e9 if nano else 1e6
    records, off = [], 24
    while off < len(data):
        n = len(records) + 1
        if len(data) - off < 16:
            if lenient:
                break
            raise CaptureError("partial header of record %d (%d of 16 bytes): %s"
                               % (n, len(data) - off, path))
        sec, frac, incl, orig = struct.unpack(e + "IIII", data[off:off + 16])
        if frac >= scale:
            raise CaptureError("record %d: timestamp fraction %d out of range: %s" % (n, frac, path))
        if incl > snaplen:
            raise CaptureError("record %d: %d bytes exceed the snaplen %d: %s"
                               % (n, incl, snaplen, path))
        if incl > orig:
            raise CaptureError("record %d: %d captured bytes of a %d-byte packet: %s"
                               % (n, incl, orig, path))
        if incl < orig and incl != snaplen:
            raise CaptureError("record %d: %d of %d bytes, not cut at the snaplen %d: %s"
                               % (n, incl, orig, snaplen, path))
        if len(data) - off - 16 < incl:
            if lenient:
                break
            raise CaptureError("partial body of record %d (%d of %d bytes): %s"
                               % (n, len(data) - off - 16, incl, path))
        frame = data[off + 16:off + 16 + incl]
        off += 16 + incl
        if full and incl < orig:
            raise CaptureError("record %d holds %d of %d bytes; full packets are required: %s"
                               % (n, incl, orig, path))
        if not lenient:
            _check_lengths(link, frame, orig, full, n, path)
        records.append((sec + frac / scale, frame, orig))
    return link, snaplen, records


def _check_lengths(link, frame, orig, full, n, path):
    """The IP and UDP length fields must fit the recorded packet: within its
    original length, and within the captured bytes when `full`. Link-layer
    padding after the IP packet is allowed; non-IP records are not judged."""
    ip = ip_of(link, frame)
    if ip is None or len(ip) < 1:
        return
    # The IP packet's recorded length: the captured bytes when `full`, else
    # the original packet's length less its link-layer header.
    avail = len(ip) if full else orig - (len(frame) - len(ip))
    v = ip[0] >> 4
    if v == 4 and len(ip) >= 20:
        ihl = (ip[0] & 0x0F) * 4
        total = struct.unpack("!H", ip[2:4])[0]
        flags = struct.unpack("!H", ip[6:8])[0]
        if ihl < 20 or total < ihl:
            raise CaptureError("record %d: IPv4 header lengths %d/%d invalid: %s" % (n, ihl, total, path))
        if total > avail:
            raise CaptureError("record %d: IPv4 length %d exceeds the %d recorded bytes: %s"
                               % (n, total, avail, path))
        first = (flags & 0x1FFF) == 0
        if ip[9] == 17 and first and len(ip) >= ihl + 8:
            ulen = struct.unpack("!H", ip[ihl + 4:ihl + 6])[0]
            if not flags & 0x2000 and (ulen < 8 or ulen > total - ihl):
                raise CaptureError("record %d: UDP length %d does not fit IPv4 payload %d: %s"
                                   % (n, ulen, total - ihl, path))
    elif v == 6 and len(ip) >= 40:
        total = 40 + struct.unpack("!H", ip[4:6])[0]
        if total > avail:
            raise CaptureError("record %d: IPv6 length %d exceeds the %d recorded bytes: %s"
                               % (n, total, avail, path))
        if ip[6] == 17 and len(ip) >= 48:
            ulen = struct.unpack("!H", ip[44:46])[0]
            if ulen < 8 or ulen > total - 40:
                raise CaptureError("record %d: UDP length %d does not fit IPv6 payload %d: %s"
                                   % (n, ulen, total - 40, path))
    elif full:
        raise CaptureError("record %d: truncated IP header: %s" % (n, path))


def report(path):
    """tcpdump's final counts for `path` (its stderr, `<path>.txt`):
    {captured, received, dropped}. Raises `CaptureError` unless all three
    final counts are there."""
    try:
        with open(path + ".txt") as f:
            text = f.read()
    except OSError:
        raise CaptureError("no tcpdump report for %s" % path)
    counts = {}
    for key, label in (("captured", "captured"), ("received", "received by filter"),
                       ("dropped", "dropped by kernel")):
        m = re.findall(r"^(\d+) packets? %s$" % label, text, re.M)
        if len(m) != 1:
            raise CaptureError("tcpdump report for %s has %s final '%s' counts"
                               % (path, "no" if not m else "several", label))
        counts[key] = int(m[0])
    return counts


def evidence(path, full=False):
    """(link, [(ts, frame)]) of a complete capture with its matching report;
    raises `CaptureError` otherwise. `full`: every record holds its whole
    packet."""
    link, _snap, records = _read_records(path, full)
    counts = report(path)
    if counts["dropped"]:
        raise CaptureError("%d packets dropped by the kernel in %s" % (counts["dropped"], path))
    if counts["captured"] != len(records):
        raise CaptureError("%s holds %d records but tcpdump captured %d"
                           % (path, len(records), counts["captured"]))
    return link, [(ts, frame) for ts, frame, _ in records]


def check(path, full=False):
    """(True, "") for a complete capture, else (False, reason)."""
    try:
        evidence(path, full)
    except CaptureError as e:
        return False, str(e)
    return True, ""


def frames(path, full=False):
    """Yield (timestamp_seconds, link_type, frame_bytes) of a complete
    capture; raises `CaptureError` for anything else."""
    link, records = evidence(path, full)
    for ts, frame in records:
        yield ts, link, frame


def ip_of(link, frame):
    """The IP packet inside one link-layer frame, or None."""
    if link == LINK_ETHERNET:
        if len(frame) < 14:
            return None
        et, off = struct.unpack("!H", frame[12:14])[0], 14
        if et == 0x8100 and len(frame) >= 18:
            et, off = struct.unpack("!H", frame[16:18])[0], 18
    elif link == LINK_LINUX_SLL:
        if len(frame) < 16:
            return None
        et, off = struct.unpack("!H", frame[14:16])[0], 16
    elif link == LINK_LINUX_SLL2:
        if len(frame) < 20:
            return None
        et, off = struct.unpack("!H", frame[0:2])[0], 20
    elif link in (LINK_RAW, LINK_DLT_RAW):
        if not frame:
            return None
        v = frame[0] >> 4
        et, off = (0x0800 if v == 4 else 0x86DD if v == 6 else 0), 0
    else:
        return None
    if et not in (0x0800, 0x86DD):
        return None
    return frame[off:]


def decode_ip(ip):
    """A dict describing one IP packet's outer headers, or None.

    Keys: family, total_len, df, mf, offset, fragment, proto, src, dst, and
    for UDP (only when the packet is not a fragment): sport, dport, udp_len,
    u (UDP payload length) and first (first payload byte). For ICMP errors:
    icmp_type, icmp_code, icmp_mtu.
    """
    if len(ip) < 1:
        return None
    v = ip[0] >> 4
    if v == 4 and len(ip) >= 20:
        ihl = (ip[0] & 0x0F) * 4
        total = struct.unpack("!H", ip[2:4])[0]
        flags = struct.unpack("!H", ip[6:8])[0]
        d = {
            "family": 4,
            "total_len": total,
            "df": bool(flags & 0x4000),
            "mf": bool(flags & 0x2000),
            "offset": (flags & 0x1FFF) * 8,
            "proto": ip[9],
            "src": ".".join(str(b) for b in ip[12:16]),
            "dst": ".".join(str(b) for b in ip[16:20]),
            "ident": struct.unpack("!H", ip[4:6])[0],
        }
        d["fragment"] = d["mf"] or d["offset"] != 0
        body = ip[ihl:total]
    elif v == 6 and len(ip) >= 40:
        plen = struct.unpack("!H", ip[4:6])[0]
        nh = ip[6]
        d = {
            "family": 6,
            "total_len": 40 + plen,
            "df": True,
            "mf": False,
            "offset": 0,
            "src": ip[8:24].hex(),
            "dst": ip[24:40].hex(),
            "ident": None,
        }
        body = ip[40:40 + plen]
        # Only a Fragment header is walked: the qualified sockets add no
        # other extension header (R3).
        if nh == 44 and len(body) >= 8:
            frag = struct.unpack("!H", body[2:4])[0]
            d["offset"] = (frag & 0xFFF8)
            d["mf"] = bool(frag & 1)
            d["ident"] = struct.unpack("!I", body[4:8])[0]
            nh = body[0]
            body = body[8:]
            d["fragment"] = True
        else:
            d["fragment"] = False
        d["proto"] = nh
    else:
        return None
    if d["proto"] == 17 and not d["fragment"] and len(body) >= 8:
        sport, dport, ulen = struct.unpack("!HHH", body[:6])
        d.update(sport=sport, dport=dport, udp_len=ulen, u=ulen - 8,
                 first=body[8] if len(body) > 8 else None)
    elif d["proto"] == 17 and d["fragment"] and d["offset"] == 0 and len(body) >= 8:
        # A first fragment still carries the UDP header: the datagram it
        # belongs to was split, which is what a qualification check needs.
        ulen = struct.unpack("!H", body[4:6])[0]
        d.update(udp_len=ulen, u=ulen - 8)
    if (d["family"] == 4 and d["proto"] == 1) or (d["family"] == 6 and d["proto"] == 58):
        if len(body) >= 8 and not d["fragment"]:
            d["icmp_type"], d["icmp_code"] = body[0], body[1]
            if d["family"] == 4:
                d["icmp_mtu"] = struct.unpack("!H", body[6:8])[0]
            else:
                d["icmp_mtu"] = struct.unpack("!I", body[4:8])[0]
            d["icmp_quote"] = bytes(body[8:])
    return d


def _decode_all(link, records):
    out = []
    for ts, frame in records:
        ip = ip_of(link, frame)
        if ip is None:
            continue
        d = decode_ip(ip)
        if d is not None:
            d["ts"] = ts
            out.append(d)
    return out


def packets(path, full=False):
    """Every decodable IP packet of a complete capture, with its timestamp;
    raises `CaptureError` for an incomplete or invalid capture."""
    link, records = evidence(path, full)
    return _decode_all(link, records)


def live_packets(path):
    """The decodable packets of a capture tcpdump may still be writing: the
    valid prefix, no report required. For progress monitoring only -- never
    evidence for a cell."""
    try:
        link, _snap, records = _read_records(path, lenient=True)
    except CaptureError:
        return []
    return _decode_all(link, [(ts, frame) for ts, frame, _ in records])


def udp_summary(pkts, port):
    """Whole and split UDP datagrams to or from `port`.

    Returns a dict: whole (list of U), fragments (count of IP fragments of
    any datagram on the capture), df_off (IPv4 datagrams without DF), max_u.
    """
    whole, frags, df_off = [], 0, 0
    for p in pkts:
        if p["fragment"]:
            frags += 1
            continue
        if p.get("sport") == port or p.get("dport") == port:
            whole.append(p["u"])
            if p["family"] == 4 and not p["df"]:
                df_off += 1
    return {
        "whole": whole,
        "fragments": frags,
        "df_off": df_off,
        "max_u": max(whole) if whole else 0,
        "count": len(whole),
    }


def qualification(pkts, sent_u, port):
    """The R3 qualification oracle for one sent datagram of U `sent_u`.

    QUALIFIED only when the capture shows it as exactly one unfragmented
    UDP datagram of that U (DF set on IPv4). Fragments, a split into several
    datagrams, a missing DF bit or no capture at all cannot qualify.
    """
    exact = [p for p in pkts if not p["fragment"] and p.get("u") == sent_u
             and (p.get("sport") == port or p.get("dport") == port)]
    frags = [p for p in pkts if p["fragment"]]
    small = [p for p in pkts if not p["fragment"] and p.get("u") is not None
             and 0 < p["u"] < sent_u
             and (p.get("sport") == port or p.get("dport") == port)]
    if not pkts:
        return "UNQUALIFIED", "no capture"
    if frags:
        return "UNQUALIFIED", "fragmented (%d IP fragments)" % len(frags)
    if not exact and small:
        return "UNQUALIFIED", "split into %d smaller datagrams" % len(small)
    if not exact:
        return "UNQUALIFIED", "datagram of U %d not observed" % sent_u
    if any(p["family"] == 4 and not p["df"] for p in exact):
        return "UNQUALIFIED", "IPv4 DF not set"
    if len(exact) != 1:
        return "UNQUALIFIED", "observed %d times" % len(exact)
    return "QUALIFIED", "one whole datagram"
