"""Stage 7.I: the stdlib echo vectors against the sealed S1-D13 values."""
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
