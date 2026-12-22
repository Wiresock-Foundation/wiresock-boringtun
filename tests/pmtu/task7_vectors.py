"""Stage 7.I tier-I echo and stage 7.R tier-R BTPR1 vectors, standard library
only (no product code).

An independent stdlib implementation of contract S1-D13 sections 4.2, 5.1a
and 7.2-7.3 for the inner ICMP echo: request bytes (IPv4 and IPv6 headers,
ICMP/ICMPv6 checksums with the IPv6 pseudo-header, the BTPMTUI1 payload with
its HMAC-SHA256 filler), the host's echo reply, inner-packet delimiting of a
padded transport plaintext and the structural match. It regenerates the
sealed I-V1..I-V3 values and judges the sealed `padded_receive` I rows in
tests/pmtu/task7_vectors.json, which is a byte-identical copy of the approved
S1-D13 task7-vectors-output.json. TEST-ONLY keys and nonces.

The BTPR1 half (section 8: key derivation, request, 144-byte ACK, UDP
framing and the client's structural and evidence rules) regenerates R-keys,
R-V1 and R-V2-min and judges the `padded_receive` R rows. The stage 7.R
evaluator decodes captures with it, so it shares nothing with the test
service (task7_responder.py) either.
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


# ---------------------------------------------------------------- BTPR1

R_MAGIC = b"BTPMTUR1"
R_PORT = 4797
R_SECRET = bytes(range(0x20, 0x40))
R_KEY_ID = 7
R_EPOCH = bytes(range(0x41, 0x51))
R_SPORT = 50000
R_ACK_LEN = 144


def r_keys(secret, key_id):
    """(K_req, K_ack), section 8.2: HKDF-SHA256 of one output block."""
    prk = hmac.new(b"BTPMTUR1 v1", secret, hashlib.sha256).digest()
    return tuple(hmac.new(prk, b"BTPMTUR1 " + label + b" key" + struct.pack("<I", key_id) + b"\1",
                          hashlib.sha256).digest() for label in (b"request", b"ack"))


def r_mac(key, label, body):
    return hmac.new(key, b"BTPMTUR1 " + label + body, hashlib.sha256).digest()


def r_header(kind, key_id, epoch, nonce, seq, u, inner_len, q, received=0):
    return (R_MAGIC + bytes([1, kind]) + struct.pack("<HI", 80, key_id) + epoch + nonce
            + struct.pack("<QIIIIII", seq, u, inner_len, q, 0, received, 0))


def r_request(q, u, inner_len, k_req, key_id=R_KEY_ID, epoch=R_EPOCH, nonce=NONCE, seq=SEQ):
    """The request payload of `q` bytes (section 8.3)."""
    body = r_header(1, key_id, epoch, nonce, seq, u, inner_len, q) + bytes(q - 112)
    return body + r_mac(k_req, b"request", body)


def r_ack(request, k_ack):
    """The ACK of `request` (section 8.4)."""
    f = r_fields(request)
    body = r_header(2, f["key_id"], f["epoch"], f["nonce"], f["seq"], f["request_u"],
                    f["inner_len"], f["payload_len"], len(request)) + request[-32:]
    return body + r_mac(k_ack, b"ack", body)


def r_fields(payload):
    """The header fields of one BTPR1 UDP payload, or None when it is not
    one (shorter than a header, or another magic)."""
    if len(payload) < 80 or payload[:8] != R_MAGIC:
        return None
    header_len, key_id = struct.unpack("<HI", payload[10:16])
    seq, u, inner, plen, flags, received, reserved = struct.unpack("<QIIIIII", payload[48:80])
    return {"version": payload[8], "kind": payload[9], "header_len": header_len, "key_id": key_id,
            "epoch": payload[16:32], "nonce": payload[32:48], "seq": seq, "request_u": u,
            "inner_len": inner, "payload_len": plen, "flags": flags, "received_len": received,
            "reserved": reserved}


def r_request_error(payload, k_req, u, inner_len):
    """Why `payload` is not the authentic request of an inner packet of
    `inner_len` bytes sent as U `u`; None when it is."""
    f = r_fields(payload)
    if f is None or len(payload) < 144:
        return "no request"
    want = r_header(1, f["key_id"], f["epoch"], f["nonce"], f["seq"], u, inner_len, len(payload))
    if payload[:80] != want:
        return "header"
    if not (f["key_id"] and any(f["epoch"]) and any(f["nonce"]) and f["seq"]):
        return "zero identity"
    if any(payload[80:-32]):
        return "filler"
    if not hmac.compare_digest(r_mac(k_req, b"request", payload[:-32]), payload[-32:]):
        return "tag"
    return None


def r_ack_error(payload, request, k_ack):
    """Why `payload` is not the one ACK of `request`; None when it is."""
    if len(payload) != R_ACK_LEN:
        return "length"
    if payload[112:] != r_mac(k_ack, b"ack", payload[:112]):
        return "ack tag"
    return None if payload == r_ack(request, k_ack) else "identity"


def udp_packet(src, dst, sport, dport, payload, ident=0, ttl=64):
    """The inner IP packet of one UDP datagram (IPv4: IHL 5, DF, ID 0)."""
    udp = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    tail = struct.pack("!I", len(udp)) + b"\0\0\0" + bytes([17])
    if len(src) == 4:
        tail = struct.pack("!HH", 17, len(udp))
    s = csum(src + dst + tail + udp) or 0xFFFF
    udp = udp[:6] + struct.pack("!H", s) + udp[8:]
    if len(src) == 16:
        return struct.pack("!IHBB16s16s", 6 << 28, len(udp), 17, ttl, src, dst) + udp
    h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), ident, 0x4000, ttl, 17, 0, src, dst)
    return h[:10] + struct.pack("!H", csum(h)) + h[12:] + udp


def udp_parts(x, offload=False):
    """The UDP datagram an inner packet carries directly, unfragmented and
    with valid checksums: {src, dst, sport, dport, payload}; else None.
    `offload` also accepts a UDP checksum field holding the pseudo-header's
    sum alone: what a capture on the sending host shows of a datagram whose
    checksum the kernel left to the device (Linux CHECKSUM_PARTIAL)."""
    if x[0] >> 4 == 4:
        if len(x) < 28 or x[0] != 0x45 or x[9] != 17 or csum(x[:20]) != 0 \
                or struct.unpack("!H", x[6:8])[0] & 0x3FFF:
            return None
        src, dst, udp = x[12:16], x[16:20], x[20:]
        tail = struct.pack("!HH", 17, len(udp))
    else:
        if len(x) < 48 or x[6] != 17:
            return None
        src, dst, udp = x[8:24], x[24:40], x[40:]
        tail = struct.pack("!I", len(udp)) + b"\0\0\0" + bytes([17])
    sport, dport, length, check = struct.unpack("!HHHH", udp[:8])
    if length != len(udp):
        return None
    if check == 0:
        if len(src) == 16:
            return None
    elif csum(src + dst + tail + udp) != 0 \
            and not (offload and check == csum(src + dst + tail) ^ 0xFFFF):
        return None
    return {"src": src, "dst": dst, "sport": sport, "dport": dport, "payload": udp[8:]}


def r_judge(row):
    """(claimed, ip_len, evidence) for one padded_receive R row: the pending
    request is R-V1, whatever family carries its ACK."""
    k_req, k_ack = r_keys(R_SECRET, R_KEY_ID)
    carrier = bytes.fromhex(row["carrier_hex"])
    ip_len = delimit(carrier)
    if ip_len is None:
        return False, None, False
    src, dst = (DST4, SRC4) if row["family"] == 4 else (DST6, SRC6)
    d = udp_parts(carrier[:ip_len])
    if d is None or (d["src"], d["dst"], d["sport"], d["dport"]) != (src, dst, R_PORT, R_SPORT):
        return False, ip_len, False
    f = r_fields(d["payload"])
    if f is None or (f["version"], f["kind"]) != (1, 2):
        return False, ip_len, False
    pending = r_request(1140, 1200, 1168, k_req)
    return True, ip_len, r_ack_error(d["payload"], pending, k_ack) is None


def r_vectors():
    out = {}
    k_req, k_ack = r_keys(R_SECRET, R_KEY_ID)
    out["R-keys"] = {"K_req": k_req.hex(), "K_ack": k_ack.hex()}
    req = r_request(1140, 1200, 1168, k_req)
    ack = r_ack(req, k_ack)
    pkt = udp_packet(SRC4, DST4, R_SPORT, R_PORT, req)
    sha = lambda b: hashlib.sha256(b).hexdigest()  # noqa: E731
    out["R-V1"] = dict(U=1200, S4=0, L=len(pkt), Q=len(req), F=len(req) - 112,
                       header=req[:80].hex(), request_tag=req[-32:].hex(),
                       sha256_request_payload=sha(req), inner_ip_udp_headers=pkt[:28].hex(),
                       sha256_inner_packet=sha(pkt), ack_header=ack[:80].hex(),
                       ack_tag=ack[-32:].hex(), sha256_ack=sha(ack))
    req = r_request(144, 204, 172, k_req)
    out["R-V2-min"] = dict(U=204, S4=0, L=172, Q=144, F=32, request_tag=req[-32:].hex(),
                           ack_tag=r_ack(req, k_ack)[-32:].hex())
    return out
