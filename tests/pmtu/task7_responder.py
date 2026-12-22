#!/usr/bin/env python3
# Copyright (c) 2026 Vadim Smirnov (doing business as WireSock). All rights reserved.
# SPDX-License-Identifier: BSD-3-Clause
"""TEST-ONLY BTPR1 responder for the disposable stage 7.R lab, standard
library only. Not a product, not packaged, never run on a live network.

    python3 -I tests/pmtu/task7_responder.py --bind 10.77.0.1 --port 4797 \\
        --credentials FILE --log FILE

It implements the service side of contract S1-D13 section 8: the fixed
validation order with a silent drop at the first failure, the read-only
replay and rate checks, one commit, and exactly one 144-byte ACK from the
receiving socket. It never answers an ACK (kind 2) and never sends an
unauthenticated byte.

Credentials come from a file ({"keys": [{"key_id": N, "secret_hex": ...}]}),
never from the command line, and nothing here prints or logs them. SIGHUP
reads the file again: a key that stays keeps its replay records, a removed
key is forgotten with them. SIGTERM ends the log with a `stop` record.

Replay limit (section 8.5): only resident epochs and their 64-entry windows
are remembered. After an eviction, a restart or a removed and re-provisioned
key, an old request can be accepted again and elicit one more ACK, within
the rate limits. Such an ACK is never client evidence.

Memory. The protocol state is bounded by the provisioned keys (at most
MAX_KEYS): per key 4 epoch records of 40 bytes (epoch 16, H 8, bitmap 8, LRU
stamp 8), 64 bytes of derived keys and a rate bucket; `state_bytes` gives
that figure (240 bytes a key, 240 KiB in all). It is not this process's
memory: the Python objects that hold it take about five times as much (1.2
KiB a key on CPython 3.12 or 3.13; `test_service_memory_bound` measures it
with tracemalloc), and the interpreter itself some 10 MiB. The bound that holds for both is the number
of records: a request can replace a record, never add a fifth.
"""

import argparse
import hashlib
import hmac
import ipaddress
import json
import os
import select
import signal
import socket
import struct
import sys
import time

MAGIC = b"BTPMTUR1"
VERSION, REQUEST, ACK = 1, 1, 2
HEADER_LEN = 80
TAG = 32
ACK_LEN = 144
MIN_REQUEST = 144
MAX_KEYS = 1024
EPOCHS_PER_KEY = 4
WINDOW = 64
KEY_RATE, KEY_BURST = 10.0, 10.0
PROCESS_RATE = 100.0
PROCESS_BYTES = 64 * 1024.0
# Bytes of protocol state: an epoch record, and a key's derived keys and
# bucket (tokens 8, time 8).
EPOCH_BYTES = 16 + 8 + 8 + 8
KEY_BYTES = 64 + 16


def derive_keys(secret, key_id):
    """(K_req, K_ack) of section 8.2: HKDF-SHA256 (RFC 5869), one block."""
    prk = hmac.new(b"BTPMTUR1 v1", secret, hashlib.sha256).digest()

    def expand(label):
        info = label + struct.pack("<I", key_id)
        return hmac.new(prk, info + b"\x01", hashlib.sha256).digest()

    return expand(b"BTPMTUR1 request key"), expand(b"BTPMTUR1 ack key")


def request_tag(k_req, body):
    return hmac.new(k_req, b"BTPMTUR1 request" + body, hashlib.sha256).digest()


def ack_for(k_ack, request):
    """The 144-byte ACK of a verified request (section 8.4)."""
    head = bytearray(request[:HEADER_LEN])
    head[9] = ACK
    head[72:76] = struct.pack("<I", len(request))
    body = bytes(head) + request[-TAG:]
    return body + hmac.new(k_ack, b"BTPMTUR1 ack" + body, hashlib.sha256).digest()


class Bucket:
    """A token bucket: `peek` reads, `take` commits."""

    __slots__ = ("rate", "burst", "tokens", "at")

    def __init__(self, rate, burst, now):
        self.rate, self.burst, self.tokens, self.at = rate, burst, burst, now

    def level(self, now):
        return min(self.burst, self.tokens + max(0.0, now - self.at) * self.rate)

    def peek(self, now, n=1.0):
        return self.level(now) >= n

    def take(self, now, n=1.0):
        self.tokens = self.level(now) - n
        self.at = max(self.at, now)


class Epoch:
    """One resident (key_id, client_epoch): the highest accepted sequence H
    and a bitmap whose bit i says H-i was seen."""

    __slots__ = ("high", "bitmap", "stamp")

    def __init__(self):
        self.high, self.bitmap, self.stamp = 0, 0, 0

    def fresh(self, seq):
        """Whether `seq` is new to this window (read-only)."""
        if seq > self.high:
            return True
        back = self.high - seq
        return back < WINDOW and not self.bitmap >> back & 1

    def mark(self, seq):
        if seq > self.high:
            shift = seq - self.high
            self.bitmap = (self.bitmap << shift & (1 << WINDOW) - 1) if shift < WINDOW else 0
            self.high = seq
        self.bitmap |= 1 << self.high - seq


class Key:
    __slots__ = ("k_req", "k_ack", "epochs", "bucket", "digest")

    def __init__(self, secret, key_id, now):
        self.k_req, self.k_ack = derive_keys(secret, key_id)
        self.epochs = {}
        self.bucket = Bucket(KEY_RATE, KEY_BURST, now)
        # Tells an unchanged credential on reload.
        self.digest = hashlib.sha256(secret).digest()

    def __repr__(self):
        return "Key(<redacted>)"


class Responder:
    """The service's state; `answer` is one datagram's whole handling."""

    def __init__(self, keys, now, header=28):
        """`keys` is {key_id: 32-byte secret}; `header` the inner IP and UDP
        header length of the socket's family (28 for IPv4, 48 for IPv6)."""
        self.header = header
        self.keys = {}
        self.stamp = 0
        self.acks = Bucket(PROCESS_RATE, PROCESS_RATE, now)
        self.bytes = Bucket(PROCESS_BYTES, PROCESS_BYTES, now)
        self.provision(keys, now)

    def provision(self, keys, now):
        """Replace the provisioned keys; an unchanged credential keeps its
        records and bucket. Raises ValueError and changes nothing when the
        set is not acceptable."""
        if len(keys) > MAX_KEYS:
            raise ValueError("more than %d provisioned keys" % MAX_KEYS)
        for key_id, secret in keys.items():
            if not isinstance(key_id, int) or not 0 < key_id < 1 << 32:
                raise ValueError("a key identifier must be 1..2^32-1")
            if len(secret) != 32 or not any(secret):
                raise ValueError("the secret of key %d is not 32 nonzero bytes" % key_id)
        kept = {}
        for key_id, secret in keys.items():
            old = self.keys.get(key_id)
            same = old is not None and hmac.compare_digest(old.digest,
                                                           hashlib.sha256(secret).digest())
            kept[key_id] = old if same else Key(secret, key_id, now)
        self.keys = kept

    def state_bytes(self):
        """The protocol state held now, as the contract accounts it."""
        return sum(KEY_BYTES + EPOCH_BYTES * EPOCHS_PER_KEY for _ in self.keys)

    def answer(self, data, now):
        """(ACK or None, reason): section 8.5's order, the first failure's
        name, `accepted` with the ACK. State changes only on acceptance."""
        q = len(data)
        if q < MIN_REQUEST:
            return None, "length"
        header_len, key_id = struct.unpack_from("<HI", data, 10)
        if data[:8] != MAGIC or data[8] != VERSION or data[9] != REQUEST \
                or header_len != HEADER_LEN:
            return None, "header"
        key = self.keys.get(key_id)
        if key is None:
            return None, "key_id"
        seq, _, inner_len, payload_len, flags = struct.unpack_from("<QIIII", data, 48)
        if payload_len != q:
            return None, "payload_len"
        if inner_len != q + self.header:
            return None, "inner_len"
        epoch = bytes(data[16:32])
        if flags or any(data[72:q - TAG]) or not any(epoch) or not any(data[32:48]) or not seq:
            return None, "fields"
        if not hmac.compare_digest(request_tag(key.k_req, data[:q - TAG]), data[q - TAG:]):
            return None, "tag"
        record = key.epochs.get(epoch)
        if record is not None and not record.fresh(seq):
            return None, "replay"
        if not (key.bucket.peek(now) and self.acks.peek(now) and self.bytes.peek(now, ACK_LEN)):
            return None, "rate"
        if record is None:
            if len(key.epochs) >= EPOCHS_PER_KEY:
                del key.epochs[min(key.epochs, key=lambda e: key.epochs[e].stamp)]
            record = key.epochs[epoch] = Epoch()
        record.mark(seq)
        self.stamp += 1
        record.stamp = self.stamp
        key.bucket.take(now)
        self.acks.take(now)
        self.bytes.take(now, ACK_LEN)
        return ack_for(key.k_ack, data), "accepted"


def load_credentials(path):
    with open(path) as f:
        doc = json.load(f)
    out = {}
    for entry in doc["keys"]:
        if entry["key_id"] in out:
            raise ValueError("key %r is provisioned twice" % entry["key_id"])
        out[entry["key_id"]] = bytes.fromhex(entry["secret_hex"])
    return out


def described(data):
    """The public request fields a log record names (no key material)."""
    if len(data) < 64 or data[:8] != MAGIC:
        return {}
    return {"kind": data[9], "key_id": struct.unpack_from("<I", data, 12)[0],
            "epoch": data[16:32].hex(), "seq": struct.unpack_from("<Q", data, 48)[0]}


def serve(args):
    family = ipaddress.ip_address(args.bind).version
    service = Responder(load_credentials(args.credentials), time.monotonic(),
                        28 if family == 4 else 48)
    pending = []
    # A wakeup descriptor: a signal interrupts the wait, and is handled
    # between datagrams.
    r, w = socket.socketpair()
    w.setblocking(False)
    signal.set_wakeup_fd(w.fileno())
    for s in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(s, lambda n, _: pending.append(n))
    log = open(args.log, "w", buffering=1)

    def record(event, **fields):
        log.write(json.dumps(dict(fields, event=event, t=round(time.time(), 6)),
                             sort_keys=True) + "\n")

    sock = socket.socket(socket.AF_INET if family == 4 else socket.AF_INET6, socket.SOCK_DGRAM)
    sock.bind((args.bind, args.port))
    counts = {}
    record("start", bind=args.bind, port=args.port, keys=sorted(service.keys), pid=os.getpid())
    while True:
        ready, _, _ = select.select([sock, r], [], [])
        if r in ready:
            r.recv(64)
        while pending:
            if pending.pop(0) != signal.SIGHUP:
                record("stop", counts=counts)
                log.close()
                return 0
            try:
                service.provision(load_credentials(args.credentials), time.monotonic())
                record("reload", keys=sorted(service.keys))
            except (OSError, ValueError, KeyError, TypeError) as e:
                record("reload_refused", why=type(e).__name__)
        if sock not in ready:
            continue
        data, src = sock.recvfrom(65535)
        t_in = round(time.time(), 6)
        ack, why = service.answer(data, time.monotonic())
        counts[why] = counts.get(why, 0) + 1
        if ack is not None:
            try:
                sock.sendto(ack, src)
            except OSError as e:
                # Accepted, but its one ACK was not sent: it is not resent.
                why, ack = "send_failed:%s" % type(e).__name__, None
        record("datagram", t_in=t_in, src=src[0], sport=src[1], len=len(data), verdict=why,
               sha256=hashlib.sha256(data).hexdigest(),
               ack_sha256=hashlib.sha256(ack).hexdigest() if ack else None,
               ack_len=len(ack) if ack else None, **described(data))


def main(argv=None):
    ap = argparse.ArgumentParser(description="TEST-ONLY BTPR1 responder (disposable lab)")
    ap.add_argument("--bind", required=True)
    ap.add_argument("--port", type=int, default=4797)
    ap.add_argument("--credentials", required=True, help="a file; never the secret itself")
    ap.add_argument("--log", required=True)
    return serve(ap.parse_args(argv))


if __name__ == "__main__":
    sys.exit(main())
