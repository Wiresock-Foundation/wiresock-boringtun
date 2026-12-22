"""Stage 7.I tier-I echo vectors, standard library only (no product code).

An independent stdlib implementation of contract S1-D13 sections 4.2, 5.1a
and 7.2-7.3 for the inner ICMP echo: request bytes (IPv4 and IPv6 headers,
ICMP/ICMPv6 checksums with the IPv6 pseudo-header, the BTPMTUI1 payload with
its HMAC-SHA256 filler), the host's echo reply, inner-packet delimiting of a
padded transport plaintext and the structural match. It regenerates the
sealed I-V1..I-V3 values and judges the sealed `padded_receive` I rows in
tests/pmtu/task7_vectors.json, which is a byte-identical copy of the approved
S1-D13 task7-vectors-output.json. TEST-ONLY keys and nonces.
"""
import hashlib
import hmac
import struct

SRC4, DST4 = bytes([10, 77, 0, 2]), bytes([10, 77, 0, 1])
SRC6 = bytes.fromhex("fd000077000000000000000000000002")
DST6 = bytes.fromhex("fd000077000000000000000000000001")
KEY = bytes(range(32))
NONCE = bytes(range(1, 17))
SEQ = 2
IDENT = 0x1234
MAGIC = b"BTPMTUI1"


def csum(data):
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def filler(key, nonce, n):
    out = b""
    i = 0
    while len(out) < n:
        out += hmac.new(key, b"BTPMTUD I1 filler" + nonce + struct.pack("<I", i), hashlib.sha256).digest()
        i += 1
    return out[:n]


def payload(length):
    return MAGIC + struct.pack("<Q", SEQ) + NONCE + filler(KEY, NONCE, length - 32)


def request(inner_len, family):
    """The echo request of total inner length L (bytes)."""
    if family == 4:
        icmp = struct.pack("!BBHHH", 8, 0, 0, IDENT, SEQ & 0xFFFF) + payload(inner_len - 28)
        icmp = icmp[:2] + struct.pack("!H", csum(icmp)) + icmp[4:]
        h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, inner_len, 0, 0x4000, 64, 1, 0, SRC4, DST4)
        h = h[:10] + struct.pack("!H", csum(h)) + h[12:]
        return h + icmp
    icmp = struct.pack("!BBHHH", 128, 0, 0, IDENT, SEQ & 0xFFFF) + payload(inner_len - 48)
    pseudo = SRC6 + DST6 + struct.pack("!I", len(icmp)) + b"\0\0\0" + bytes([58])
    icmp = icmp[:2] + struct.pack("!H", csum(pseudo + icmp)) + icmp[4:]
    return struct.pack("!IHBB16s16s", 6 << 28, len(icmp), 58, 64, SRC6, DST6) + icmp


def reply(req):
    """The host's echo of `req`: addresses swapped, type 0/129, checksums
    recomputed, payload unchanged (RFC 792, RFC 4443 section 4.2)."""
    r = bytearray(req)
    if r[0] >> 4 == 4:
        r[12:16], r[16:20] = req[16:20], req[12:16]
        r[10:12] = b"\0\0"
        r[10:12] = struct.pack("!H", csum(bytes(r[:20])))
        r[20] = 0
        r[22:24] = b"\0\0"
        r[22:24] = struct.pack("!H", csum(bytes(r[20:])))
    else:
        r[8:24], r[24:40] = req[24:40], req[8:24]
        r[40] = 129
        r[42:44] = b"\0\0"
        pseudo = bytes(r[8:40]) + struct.pack("!I", len(r) - 40) + b"\0\0\0" + bytes([58])
        r[42:44] = struct.pack("!H", csum(pseudo + bytes(r[40:])))
    return bytes(r)


def delimit(carrier):
    """Section 5.1a: the inner length `ip_len`, or None when invalid."""
    if not carrier:
        return None
    version = carrier[0] >> 4
    if version == 4 and len(carrier) >= 20:
        ihl = (carrier[0] & 0x0F) * 4
        total = struct.unpack("!H", carrier[2:4])[0]
        return total if 20 <= ihl <= total <= len(carrier) else None
    if version == 6 and len(carrier) >= 40:
        total = 40 + struct.unpack("!H", carrier[4:6])[0]
        return total if total <= len(carrier) else None
    return None


def checksums_ok(x):
    """Every checksum, computed over the inner packet X only."""
    if x[0] >> 4 == 4:
        if csum(x[:20]) != 0:
            return False
        return csum(x[20:]) == 0
    pseudo = x[8:40] + struct.pack("!I", len(x) - 40) + b"\0\0\0" + bytes([58])
    return csum(pseudo + x[40:]) == 0


def claimed(x, family):
    """The structural claim predicate (section 6.1) for the vector flow."""
    if family == 4:
        return (len(x) >= 36 and x[9] == 1 and x[12:16] == DST4 and x[16:20] == SRC4
                and (struct.unpack("!H", x[6:8])[0] & 0x1FFF) == 0 and x[20] == 0 and x[21] == 0
                and struct.unpack("!H", x[24:26])[0] == IDENT and x[28:36] == MAGIC)
    return (len(x) >= 56 and x[6] == 58 and x[8:24] == DST6 and x[24:40] == SRC6
            and x[40] == 129 and x[41] == 0
            and struct.unpack("!H", x[44:46])[0] == IDENT and x[48:56] == MAGIC)


def judge(row):
    """(claimed, ip_len, evidence) for one padded_receive I row."""
    carrier = bytes.fromhex(row["carrier_hex"])
    ip_len = delimit(carrier)
    if ip_len is None:
        return False, None, False
    x = carrier[:ip_len]
    if not claimed(x, row["family"]):
        return False, ip_len, False
    expected = reply(request(row["pending_L"], row["family"]))
    evidence = ip_len == row["pending_L"] and checksums_ok(x) and x == expected
    return True, ip_len, evidence


def i_vectors():
    out = {}
    pkt = request(1200 - 32, 4)
    rep = reply(pkt)
    out["I-V1"] = dict(U=1200, S4=0, L=len(pkt), P=len(pkt) - 28, ip_header=pkt[:20].hex(),
                       icmp_header=pkt[20:28].hex(), payload_head=pkt[28:60].hex(),
                       filler_first32=pkt[60:92].hex(), sha256_request=hashlib.sha256(pkt).hexdigest(),
                       reply_ip_header=rep[:20].hex(), reply_icmp_header=rep[20:28].hex(),
                       sha256_reply=hashlib.sha256(rep).hexdigest())
    pkt = request(1200 - 32 - 64, 4)
    out["I-V2"] = dict(U=1200, S4=64, L=len(pkt), P=len(pkt) - 28, ip_header=pkt[:20].hex(),
                       icmp_header=pkt[20:28].hex(), sha256_request=hashlib.sha256(pkt).hexdigest())
    pkt = request(1232 - 32, 6)
    out["I-V3"] = dict(U=1232, S4=0, L=len(pkt), P=len(pkt) - 48, ip_header=pkt[:40].hex(),
                       icmp_header=pkt[40:48].hex(), sha256_request=hashlib.sha256(pkt).hexdigest())
    return out
