# Copyright (c) 2026 Vadim Smirnov (doing business as WireSock). All rights reserved.
# SPDX-License-Identifier: BSD-3-Clause
"""Independent packet decoding for the DPLPMTUD Task 6 matrix.

Reads classic pcap files written by tcpdump and decodes the outer IP/UDP
headers and inner ICMP errors with the standard library only. Nothing here
imports or mirrors product code: an observation is what the captured bytes
say, judged against the R3 size equation (U = UDP length - 8) and the IP
headers' own DF/MF/offset fields.
"""

import struct

LINK_ETHERNET = 1
LINK_RAW = 101
LINK_DLT_RAW = 12
LINK_LINUX_SLL = 113
LINK_LINUX_SLL2 = 276


def frames(path):
    """Yield (timestamp_seconds, link_type, frame_bytes) from a pcap file."""
    with open(path, "rb") as f:
        head = f.read(24)
        if len(head) < 24:
            return
        magic = struct.unpack("<I", head[:4])[0]
        if magic in (0xA1B2C3D4, 0xA1B23C4D):
            e = "<"
        elif magic in (0xD4C3B2A1, 0x4D3CB2A1):
            e = ">"
        else:
            raise ValueError("not a classic pcap file: %s" % path)
        nano = magic in (0xA1B23C4D, 0x4D3CB2A1)
        link = struct.unpack(e + "I", head[20:24])[0]
        while True:
            rec = f.read(16)
            if len(rec) < 16:
                return
            sec, frac, incl, _orig = struct.unpack(e + "IIII", rec)
            data = f.read(incl)
            if len(data) < incl:
                return
            yield sec + frac / (1e9 if nano else 1e6), link, data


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


def packets(path):
    """Every decodable IP packet in a capture, with its timestamp."""
    out = []
    for ts, link, frame in frames(path):
        ip = ip_of(link, frame)
        if ip is None:
            continue
        d = decode_ip(ip)
        if d is not None:
            d["ts"] = ts
            out.append(d)
    return out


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
