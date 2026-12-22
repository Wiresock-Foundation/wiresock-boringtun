"""Stages 7.I and 7.R: the stdlib echo and BTPR1 vectors against the sealed
S1-D13 values."""
import hashlib
import json
import pathlib
import sys
import unittest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / "pmtu"))
import task7_vectors as v  # noqa: E402

SEALED = HERE / "pmtu" / "task7_vectors.json"
# The approved S1-D13 task7-vectors-output.json as delivered (CRLF lines),
# and the same content with LF lines, as Git stores the copy.
SEALED_SHA256 = "90a803e278e9bc642a7d4c2f2d39df309793c2d2b0beceddd7892b0c8b88b095"
SEALED_LF_SHA256 = "d55ec523e39f23835ffaccc0785588b0b659561d518179cb8826fc66a64a2aaa"


def sealed():
    # A Windows checkout may convert line endings; the sealed bytes are LF.
    raw = SEALED.read_bytes().replace(b"\r\n", b"\n")
    return raw, json.loads(raw)


class SealedVectorTests(unittest.TestCase):
    def test_sealed_file_is_the_approved_output(self):
        raw, _ = sealed()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), SEALED_LF_SHA256)
        crlf = raw.replace(b"\n", b"\r\n")
        self.assertEqual(hashlib.sha256(crlf).hexdigest(), SEALED_SHA256)

    def test_i_v1_i_v2_i_v3(self):
        _, data = sealed()
        ours = v.i_vectors()
        for name in ("I-V1", "I-V2", "I-V3"):
            with self.subTest(name):
                self.assertEqual(ours[name], data[name])

    def test_request_layout_rules(self):
        for family, inner in ((4, 64), (4, 516), (6, 80), (6, 1200)):
            pkt = v.request(inner, family)
            self.assertEqual(len(pkt), inner)
            if family == 4:
                self.assertEqual(pkt[0], 0x45)
                self.assertEqual(pkt[4:6], b"\0\0", "ID 0")
                self.assertEqual(pkt[6:8], b"\x40\x00", "DF, offset 0")
                self.assertEqual(pkt[8], 64)
                self.assertEqual(pkt[9], 1)
            else:
                self.assertEqual(pkt[6], 58, "next header 58 directly")
                self.assertEqual(pkt[7], 64)
            self.assertTrue(v.checksums_ok(pkt))
            self.assertTrue(v.checksums_ok(v.reply(pkt)))


class ResponderVectorTests(unittest.TestCase):
    def test_r_keys_r_v1_r_v2_min(self):
        _, data = sealed()
        ours = v.r_vectors()
        for name in ("R-keys", "R-V1", "R-V2-min"):
            with self.subTest(name):
                self.assertEqual(ours[name], data[name])

    def test_requests_and_acks_verify_independently(self):
        k_req, k_ack = v.r_keys(v.R_SECRET, v.R_KEY_ID)
        for q in (144, 148, 1140):
            u, inner = q + 60, q + 28
            req = v.r_request(q, u, inner, k_req)
            self.assertIsNone(v.r_request_error(req, k_req, u, inner))
            self.assertIsNone(v.r_ack_error(v.r_ack(req, k_ack), req, k_ack))
            self.assertEqual(len(v.r_ack(req, k_ack)), 144)
            self.assertEqual(v.r_request_error(req, k_ack, u, inner), "tag", "domain separation")
            self.assertEqual(v.r_request_error(req, k_req, u + 1, inner), "header")
            for at in (0, 9, 12, 16, 32, 48, 56, 60, 64, 68, 72, 80, q - 1):
                bad = bytearray(req)
                bad[at] ^= 1
                self.assertIsNotNone(v.r_request_error(bytes(bad), k_req, u, inner), at)
        ack = v.r_ack(req, k_ack)
        for at in range(144):
            bad = bytearray(ack)
            bad[at] ^= 1
            self.assertIsNotNone(v.r_ack_error(bytes(bad), req, k_ack), at)
        src, dst = v.DST4, v.SRC4
        full = v.udp_packet(src, dst, v.R_PORT, v.R_SPORT, ack)
        self.assertEqual(v.udp_parts(full)["payload"], ack)
        # The offloaded form (the pseudo-header's sum alone) only on request.
        pseudo = src + dst + bytes([0, 17]) + (len(full) - 20).to_bytes(2, "big")
        part = full[:26] + (v.csum(pseudo) ^ 0xFFFF).to_bytes(2, "big") + full[28:]
        self.assertIsNone(v.udp_parts(part))
        self.assertEqual(v.udp_parts(part, offload=True)["payload"], ack)
        self.assertIsNone(v.udp_parts(full[:26] + b"\x12\x34" + full[28:], offload=True))
        other = v.r_request(q, u, inner, k_req, seq=3)
        self.assertEqual(v.r_ack_error(v.r_ack(other, k_ack), req, k_ack), "identity")


class PaddedReceiveTests(unittest.TestCase):
    def test_padded_receive_i_rows(self):
        _, data = sealed()
        rows = [r for r in data["padded_receive"] if r["tier"] == "I"]
        self.assertEqual(len(rows), 6)
        for row in rows:
            with self.subTest(row["case"]):
                carrier = bytes.fromhex(row["carrier_hex"])
                self.assertEqual(len(carrier), row["carrier_len"])
                claimed, ip_len, evidence = v.judge(row)
                self.assertEqual(ip_len, row["delimited_ip_len"])
                self.assertEqual(claimed, row["claimed"])
                self.assertEqual(evidence, row["evidence"])
                if ip_len is not None:
                    self.assertEqual(row["pad_len"], len(carrier) - ip_len)

    def test_padded_receive_r_rows(self):
        _, data = sealed()
        rows = [r for r in data["padded_receive"] if r["tier"] == "R"]
        self.assertEqual([r["case"] for r in rows], ["PAD-R4", "PAD-R6-content", "PAD-R4-truncated"])
        for row in rows:
            with self.subTest(row["case"]):
                carrier = bytes.fromhex(row["carrier_hex"])
                self.assertEqual(len(carrier), row["carrier_len"])
                self.assertEqual(v.r_judge(row),
                                 (row["claimed"], row["delimited_ip_len"], row["evidence"]))
                if row["delimited_ip_len"] is None:
                    continue
                n = row["delimited_ip_len"]
                self.assertEqual(row["pad_len"], len(carrier) - n)
                # Padding is outside X: any bytes there change nothing.
                noisy = carrier[:n] + bytes([0xA5]) * (len(carrier) - n)
                self.assertEqual(v.r_judge(dict(row, carrier_hex=noisy.hex())), (True, n, True))
                # The MAC covers X's UDP payload: one byte of it, no evidence.
                bad = bytearray(carrier)
                bad[n - 1] ^= 1
                self.assertFalse(v.r_judge(dict(row, carrier_hex=bytes(bad).hex()))[2])

    def test_padding_is_never_compared(self):
        _, data = sealed()
        row = next(r for r in data["padded_receive"] if r["case"] == "PAD-I4-unaligned-floor")
        carrier = bytearray(bytes.fromhex(row["carrier_hex"]))
        for i in range(row["delimited_ip_len"], len(carrier)):
            carrier[i] ^= 0xA5
        changed = dict(row, carrier_hex=bytes(carrier).hex())
        self.assertEqual(v.judge(changed), (True, 516, True))

    def test_checksum_covers_x_only(self):
        _, data = sealed()
        row = next(r for r in data["padded_receive"] if r["case"] == "PAD-I6-unaligned")
        carrier = bytes.fromhex(row["carrier_hex"])
        x = carrier[: row["delimited_ip_len"]]
        self.assertTrue(v.checksums_ok(x))
        self.assertFalse(v.checksums_ok(carrier), "padding inside the sum breaks it")


if __name__ == "__main__":
    unittest.main()
