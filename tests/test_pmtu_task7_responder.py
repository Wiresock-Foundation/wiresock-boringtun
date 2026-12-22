"""Stage 7.R: the TEST-ONLY BTPR1 lab service (tests/pmtu/task7_responder.py)
against contract S1-D13 section 8.5. Requests are built and ACKs judged by the
independent stdlib codec (task7_vectors.py), never by the service's own code."""
import json
import os
import pathlib
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
import tracemalloc
import unittest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / "pmtu"))
import task7_responder as svc  # noqa: E402
import task7_vectors as v  # noqa: E402

KEY = 7
SECRET = v.R_SECRET
A, B, C, D, E = (bytes([n]) * 16 for n in (0xA1, 0xB2, 0xC3, 0xD4, 0xE5))


def request(seq, epoch=A, q=144, key_id=KEY, secret=SECRET, nonce=v.NONCE):
    return v.r_request(q, q + 60, q + 28, v.r_keys(secret, key_id)[0], key_id, epoch, nonce, seq)


def resigned(req, edit, secret=SECRET, key_id=KEY):
    """`req` with `edit` applied to its body and a valid tag again."""
    body = bytearray(req[:-32])
    edit(body)
    return bytes(body) + v.r_mac(v.r_keys(secret, key_id)[0], b"request", bytes(body))


def state(service):
    """Everything a commit changes."""
    buckets = [service.acks, service.bytes] + [k.bucket for k in service.keys.values()]
    return (service.stamp, [(b.tokens, b.at) for b in buckets],
            {i: {e: (r.high, r.bitmap, r.stamp) for e, r in k.epochs.items()}
             for i, k in service.keys.items()})


class ServiceCase(unittest.TestCase):
    def setUp(self):
        self.now = 1000.0
        self.service = svc.Responder({KEY: SECRET}, self.now)

    def send(self, seq, epoch=A, **kw):
        """One request, far enough apart that no rate limit binds."""
        self.now += 1.0
        return self.raw(request(seq, epoch, **kw))

    def raw(self, data):
        ack, why = self.service.answer(data, self.now)
        if ack is not None:
            self.assertEqual(why, "accepted")
            key_id = v.r_fields(data)["key_id"]
            k_ack = v.r_keys({KEY: SECRET}.get(key_id, SECRET), key_id)[1]
            self.assertIsNone(v.r_ack_error(ack, data, k_ack))
        return why

    def record(self, epoch=A):
        return self.service.keys[KEY].epochs.get(epoch)


class ReplayTests(ServiceCase):
    """RP-1..RP-8 of section 8.5."""

    def test_rp1_accept_new(self):
        self.assertEqual(self.send(100), "accepted")
        self.assertEqual(self.send(101), "accepted")
        self.assertEqual(self.record().high, 101)

    def test_rp2_reject_seen(self):
        self.send(100)
        self.send(101)
        self.assertEqual(self.send(101), "replay")
        self.assertEqual(self.send(100), "replay")
        self.assertEqual(self.record().high, 101)

    def test_rp3_oldest_tracked_accepted_once(self):
        self.send(101)
        self.assertEqual(self.send(38), "accepted", "H-63 is tracked")
        self.assertEqual(self.record().high, 101)
        self.assertEqual(self.send(38), "replay")

    def test_rp4_beyond_window_rejected(self):
        self.send(101)
        self.assertEqual(self.send(37), "replay", "H-64 is not tracked")
        self.assertEqual(self.record().bitmap, 1)
        # A jump past the window forgets every earlier bit.
        self.assertEqual(self.send(101 + 64), "accepted")
        self.assertEqual(self.record().bitmap, 1)
        self.assertEqual(self.send(102), "accepted")
        self.assertEqual(self.send(101), "replay")

    def test_rp5_fifth_epoch_evicts_least_recent(self):
        for e in (A, B, C, D):
            self.send(100, e)
        self.assertEqual(self.send(1, E), "accepted")
        self.assertEqual(set(self.service.keys[KEY].epochs), {B, C, D, E})
        # Recency is by commit: B, used again, outlives C.
        self.send(101, B)
        self.send(1, A)
        self.assertEqual(set(self.service.keys[KEY].epochs), {A, B, D, E})

    def test_rp6_evicted_epoch_replay_is_accepted_again(self):
        self.send(101, A)
        for e in (B, C, D, E):
            self.send(1, e)
        self.assertIsNone(self.record(A))
        self.assertEqual(self.send(101, A), "accepted", "the documented limit")
        self.assertEqual(self.send(101, A), "replay")

    def test_rp7_rate_drop_leaves_window_unchanged(self):
        for seq in range(92, 102):
            self.assertEqual(self.raw(request(seq)), "accepted")
        before = state(self.service)
        self.assertEqual(self.raw(request(102)), "rate")
        self.assertEqual(state(self.service), before)
        self.now += 0.1
        self.assertEqual(self.raw(request(102)), "accepted", "a later retry")
        self.assertEqual(self.record().high, 102)

    def test_rp8_restart_forgets(self):
        self.send(101)
        self.assertEqual(self.send(101), "replay")
        self.service = svc.Responder({KEY: SECRET}, self.now)
        self.assertEqual(self.send(101), "accepted", "the same documented limit")
        self.assertEqual(self.send(101), "replay")


class ServiceTests(ServiceCase):
    def test_service_mutation_order(self):
        # Each request fails at one step and is wrong at every later one it
        # can be: the reported reason is the earliest, nothing changes.
        self.send(50)
        other = bytes(range(1, 33))

        def spoil(body, *edits):
            for at, value in edits:
                body[at:at + len(value)] = value

        u32 = lambda n: struct.pack("<I", n)  # noqa: E731
        good = request(50)
        cases = [
            ("length", good[:143]),
            ("header", resigned(good, lambda b: spoil(b, (0, b"X"), (12, u32(9))))),
            ("header", resigned(good, lambda b: spoil(b, (8, b"\2"), (12, u32(9))))),
            ("header", resigned(good, lambda b: spoil(b, (9, b"\2"), (12, u32(9))))),
            ("header", resigned(good, lambda b: spoil(b, (10, b"\x51"), (12, u32(9))))),
            ("key_id", resigned(good, lambda b: spoil(b, (12, u32(9)), (64, u32(1))))),
            ("payload_len", resigned(good, lambda b: spoil(b, (64, u32(1)), (60, u32(1))))),
            ("inner_len", resigned(good, lambda b: spoil(b, (60, u32(1)), (68, u32(1))))),
        ]
        cases += [("fields", good[:at] + b"\1" + good[at + 1:]) for at in (68, 72, 79, 80, 111)]
        cases += [("fields", resigned(good, lambda b, at=at, n=n: spoil(b, (at, bytes(n)))))
                  for at, n in ((16, 16), (32, 16), (48, 8))]
        cases += [("tag", good[:-1] + bytes([good[-1] ^ 1])), ("tag", request(50, secret=other)),
                  ("replay", good)]
        # With the bucket empty as well, `rate` would come last of all.
        self.service.keys[KEY].bucket.tokens = 0.0
        self.service.keys[KEY].bucket.at = self.now
        before = state(self.service)
        for why, data in cases:
            with self.subTest(why):
                self.assertEqual(self.raw(data), why)
                self.assertEqual(state(self.service), before)
        self.assertEqual(self.raw(request(51)), "rate")
        self.assertEqual(self.raw(request(51, E)), "rate", "no record for a dropped epoch")
        self.assertEqual(state(self.service), before)
        self.now += 1.0
        self.assertEqual(self.raw(request(51)), "accepted")
        self.assertNotEqual(state(self.service), before)

    def test_service_rate_limits(self):
        # Per key: burst 10, then 10 a second.
        took = [self.raw(request(n)) for n in range(1, 13)]
        self.assertEqual(took, ["accepted"] * 10 + ["rate"] * 2)
        self.now += 0.5
        took = [self.raw(request(n)) for n in range(20, 27)]
        self.assertEqual(took, ["accepted"] * 5 + ["rate"] * 2)
        # The whole process: 100 ACKs, whatever the keys.
        keys = {i: bytes([i]) * 32 for i in range(1, 13)}
        service = svc.Responder(keys, 0.0)
        got = [service.answer(request(n, key_id=i, secret=keys[i]), 0.0)[1]
               for i in keys for n in range(1, 11)]
        self.assertEqual((got.count("accepted"), got.count("rate")), (100, 20))
        # And 64 KiB of ACKs a second.
        service.acks.tokens, service.bytes.tokens = 100.0, 143.0
        fresh = request(50, key_id=11, secret=keys[11])
        self.assertEqual(service.answer(fresh, 0.0)[1], "rate")
        service.bytes.tokens = 144.0
        self.assertEqual(service.answer(fresh, 0.0)[1], "accepted")
        self.assertEqual(service.bytes.tokens, 0.0)

    def test_service_memory_bound(self):
        keys = {i: struct.pack("<I", i) * 8 for i in range(1, svc.MAX_KEYS + 1)}
        with self.assertRaises(ValueError):
            svc.Responder({**keys, svc.MAX_KEYS + 1: bytes([1]) * 32}, 0.0)
        tracemalloc.start()
        try:
            service = svc.Responder(keys, 0.0)
            now = 0.0
            for i in keys:
                for n in range(6):
                    now += 1.0
                    req = request(1, bytes([n + 1]) * 16, key_id=i, secret=keys[i])
                    self.assertEqual(service.answer(req, now)[1], "accepted")
            actual = tracemalloc.get_traced_memory()[0]
        finally:
            tracemalloc.stop()
        self.assertEqual({len(k.epochs) for k in service.keys.values()}, {svc.EPOCHS_PER_KEY})
        # The contract's accounting, and what Python really holds for it.
        self.assertEqual(service.state_bytes(), 240 * svc.MAX_KEYS)
        self.assertLess(service.state_bytes(), 256 * 1024)
        per_key = actual / svc.MAX_KEYS
        self.assertGreater(per_key, 240, "the accounting is not the process's memory")
        self.assertLess(per_key, 4096)

    def test_service_never_acks_ack(self):
        req = request(1)
        ack, _ = self.service.answer(req, self.now)
        self.assertEqual(self.raw(ack), "header")
        # Not even one signed as a request, or grown to a request's size.
        self.assertEqual(self.raw(resigned(request(2), lambda b: b.__setitem__(9, 2))), "header")
        self.assertEqual(self.raw(ack + bytes(200)), "header")

    def test_service_ack_not_larger_than_request(self):
        for n, q in enumerate((144, 145, 148, 1140, 1444), 1):
            self.now += 1.0
            data = request(n, q=q)
            ack, why = self.service.answer(data, self.now)
            self.assertEqual((why, len(ack)), ("accepted", 144))
            self.assertLessEqual(len(ack), len(data))
        self.assertEqual(self.raw(request(9)[:143]), "length")

    def test_service_ipv6_socket_expects_its_own_inner_length(self):
        six = svc.Responder({KEY: SECRET}, 0.0, header=48)
        k_req = v.r_keys(SECRET, KEY)[0]
        self.assertEqual(six.answer(v.r_request(144, 224, 192, k_req), 0.0)[1], "accepted")
        self.assertEqual(six.answer(request(3), 0.0)[1], "inner_len")

    def test_service_rotation_keeps_and_forgets(self):
        new = bytes([9]) * 32
        self.send(5)
        self.service.provision({KEY: SECRET, 8: new}, self.now)
        self.assertEqual(self.send(5), "replay", "an unchanged key keeps its window")
        self.assertEqual(self.raw(request(1, key_id=8, secret=new, epoch=B)[:0]), "length")
        self.assertEqual(self.service.answer(request(1, B, key_id=8, secret=new), self.now)[1],
                         "accepted")
        self.service.provision({8: new}, self.now)
        self.assertEqual(self.send(6), "key_id", "a removed key is unknown")
        self.service.provision({KEY: new, 8: new}, self.now)
        self.assertEqual(self.send(7), "tag", "a replaced secret under the old identifier")

    def test_service_refuses_unusable_credentials(self):
        for keys in ({0: SECRET}, {1 << 32: SECRET}, {1: bytes(32)}, {1: SECRET[:31]}):
            with self.assertRaises(ValueError) as e:
                self.service.provision(keys, self.now)
            self.assertNotIn(SECRET[:8].hex(), str(e.exception))
            self.assertEqual(set(self.service.keys), {KEY}, "a refused set changes nothing")
        self.assertNotIn(SECRET.hex()[:16], repr(self.service.keys[KEY]))


@unittest.skipUnless(hasattr(signal, "SIGHUP"), "the lab service runs on Linux")
class ProcessTests(unittest.TestCase):
    """The program itself, over a loopback socket."""

    def test_serves_reloads_and_logs_without_the_secret(self):
        d = tempfile.mkdtemp(prefix="t7r-svc-")
        cred, log = os.path.join(d, "cred.json"), os.path.join(d, "log.jsonl")
        new = bytes(range(100, 132))

        def write(keys):
            with open(cred, "w") as f:
                json.dump({"keys": [{"key_id": i, "secret_hex": s.hex()}
                                    for i, s in keys.items()]}, f)

        def events():
            with open(log) as f:
                return [json.loads(line) for line in f]

        def until(what):
            for _ in range(100):
                if os.path.exists(log) and any(e["event"] == what for e in events()):
                    return
                time.sleep(0.05)
            self.fail("no %s record" % what)

        write({KEY: SECRET})
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
        probe.close()
        cmd = [sys.executable, "-I", str(HERE / "pmtu" / "task7_responder.py"), "--bind",
               "127.0.0.1", "--port", str(port), "--credentials", cred, "--log", log]
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(c.close)
        self.addCleanup(p.stdout.close)
        try:
            until("start")
            c.settimeout(5)
            c.connect(("127.0.0.1", port))
            req = request(1)
            c.send(req)
            self.assertIsNone(v.r_ack_error(c.recv(2048), req, v.r_keys(SECRET, KEY)[1]))
            c.settimeout(0.3)
            c.send(req)
            with self.assertRaises(OSError):
                c.recv(2048)
            write({8: new})
            p.send_signal(signal.SIGHUP)
            until("reload")
            c.settimeout(5)
            req = request(1, key_id=8, secret=new)
            c.send(req)
            self.assertIsNone(v.r_ack_error(c.recv(2048), req, v.r_keys(new, 8)[1]))
        finally:
            p.send_signal(signal.SIGTERM)
            out = p.communicate(timeout=10)[0]
        self.assertEqual((p.returncode, out), (0, b""))
        self.assertEqual([e.get("verdict", e["event"]) for e in events()],
                         ["start", "accepted", "replay", "reload", "accepted", "stop"])
        with open(log) as f:
            text = f.read()
        for secret in (SECRET, new) + v.r_keys(SECRET, KEY) + v.r_keys(new, 8):
            self.assertNotIn(secret.hex(), text)
            self.assertNotIn(secret.hex(), " ".join(cmd))


if __name__ == "__main__":
    unittest.main()
