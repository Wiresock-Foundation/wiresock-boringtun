# Copyright (c) 2026 Vadim Smirnov (doing business as WireSock). All rights reserved.
# SPDX-License-Identifier: BSD-3-Clause
"""Unprivileged tests of the DPLPMTUD Task 6 matrix harness.

Synthetic manifests, observations and captures only: no network, no root,
no product build. They pin what the harness must refuse (bad manifests,
outcome-bearing intent, empty or unknown selections), what it must never
count as a pass (missing observations, missing metrics, zero selected
tests, foreign evidence, unmeasured platforms), and that each oracle class
detects a mutated trace and accepts the exact restoration.
"""

import contextlib
import copy
import hashlib
import importlib.util
import io
import json
import os
import random
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "pmtu"))

import task6_lab  # noqa: E402
import task6_matrix as m  # noqa: E402
import task6_pcap  # noqa: E402

MANIFEST = os.path.join(HERE, "pmtu", "task6_scenarios.json")


def manifest():
    return m.load(MANIFEST)


def cell(man, row, sub):
    for r, s in m.cells(man):
        if r["id"] == row and s["id"] == sub:
            return r, s
    raise KeyError((row, sub))


def evaluate_one(man, row, sub, ctx):
    r, s = cell(man, row, sub)
    return m.evaluate_cell(r, s, ctx, {})


def run_with(obs, test="task6_mtu_matrix", passed=1, failed=0, exit_code=0):
    return {"cargo": {test: {"obs": obs, "passed": passed, "failed": failed, "exit": exit_code}}}


GOOD_01 = {"row": "T6-01", "subcase": "ipv4-shared-1420", "ceiling_u": 1392,
           "confirmed_u": 1392, "operational_u": 1392, "max_forwarded_u": 1392,
           "full_mps_delivered": True, "accepted_requests": 19}


class ManifestValidation(unittest.TestCase):
    def test_committed_manifest_is_valid_and_complete(self):
        man = manifest()
        self.assertEqual(m.validate(man), [])
        ids = [r["id"] for r in man["rows"]]
        self.assertEqual(ids, m.REQUIRED_ROWS)
        plan = {p["id"] for p in man["plan_rows"]}
        self.assertEqual(len(plan), 21, "every plan matrix row is mapped")
        for p in man["plan_rows"]:
            self.assertTrue(p["mapped_to"])
        deferred = [p["id"] for p in man["plan_rows"] if "DEFERRED_TASK7" in p["mapped_to"]]
        self.assertEqual(sorted(deferred), ["P15", "P16", "P17", "P18"])

    def test_every_lab_observation_key_is_one_the_driver_reports(self):
        keys = set()
        for fam in (4, 6):
            for conn in (False, True):
                for mtu in (1500, 1420, 1280):
                    keys.update(task6_lab.cell_keys("converge", (fam, conn, mtu)))
        keys.update(task6_lab.cell_keys("converge", (4, False, 1420, "endpoint_required", "required")))
        keys.update(task6_lab.cell_keys("drop_raise", ()))
        for pol in ("endpoint_preferred", "endpoint_required"):
            for narrow in (False, True):
                keys.update(task6_lab.cell_keys("asymmetry", (pol, narrow)))
        keys.update(task6_lab.cell_keys("ack_outage", ("endpoint_preferred", "pmtu_fallback_u=1300")))
        keys.update(task6_lab.cell_keys("ack_outage", ("endpoint_required", "")))
        keys.update(task6_lab.cell_keys("inner_feedback", ()))
        for oracle in ("boringtun-ea0f5f8", "amneziawg-go-v3.1.20260828"):
            for pol in ("disabled", "preferred", "preferred-fallback1300", "required"):
                for ci in (True, False):
                    keys.update(task6_lab.cell_keys("legacy_oracle", (oracle, pol, ci)))
        keys.update(task6_lab.cell_keys("legacy_oracle",
                                        ("boringtun-ea0f5f8", "preferred", False, True)))
        keys.update(task6_lab.cell_keys("transport_controls", ()))
        for _, s in m.cells(manifest()):
            src = s["source"]
            if src["kind"] == "lab":
                self.assertIn("%s/%s" % (src["scenario"], src["obs_subcase"]), keys, s["id"])

    def broken(self, mutate):
        man = manifest()
        mutate(man)
        return m.validate(man)

    def test_rejects_wrong_schema(self):
        self.assertTrue(self.broken(lambda x: x.update(schema_version=2)))

    def test_rejects_duplicate_and_unknown_rows(self):
        self.assertTrue(self.broken(lambda x: x["rows"].append(copy.deepcopy(x["rows"][0]))))
        self.assertTrue(self.broken(lambda x: x["rows"][0].update(id="T6-19")))
        self.assertTrue(self.broken(lambda x: x["rows"].pop()))

    def test_rejects_duplicate_subcase(self):
        self.assertTrue(self.broken(
            lambda x: x["rows"][0]["subcases"].append(copy.deepcopy(x["rows"][0]["subcases"][0]))))

    def test_rejects_outcome_bearing_intent(self):
        def put(x):
            x["rows"][0]["subcases"][0]["expected_status"] = "PASS"
        errs = self.broken(put)
        self.assertTrue(any("expected_status" in e for e in errs), errs)

    def test_rejects_missing_expected_metrics(self):
        def strip(x):
            x["rows"][0]["subcases"][0]["metrics"] = {"required": [], "checks": []}
        self.assertTrue(any("missing expected metrics" in e for e in self.broken(strip)))

    def test_rejects_unbound_source_identity(self):
        def unbind(x):
            x["rows"][0]["subcases"][0]["source"].pop("obs_subcase")
        self.assertTrue(any("unbound" in e for e in self.broken(unbind)))

    def test_rejects_unsupported_combinations(self):
        def mac(x):
            x["rows"][0]["subcases"][0]["platform"] = "macos"
        self.assertTrue(self.broken(mac))

        def wrong_kind(x):
            x["rows"][0]["subcases"][0]["method"] = "unit_reused"
        self.assertTrue(self.broken(wrong_kind))

        def mandatory_deferred(x):
            for r in x["rows"]:
                for s in r["subcases"]:
                    if s["source"]["kind"] == "deferred_task7":
                        s["mandatory"] = True
        self.assertTrue(self.broken(mandatory_deferred))

        def bad_seed(x):
            r, s = cell(x, "T6-07", "seed-11")
            s["params"]["seeds"] = []
        self.assertTrue(self.broken(bad_seed))

    def test_rejects_check_on_undeclared_metric(self):
        def check(x):
            x["rows"][0]["subcases"][0]["metrics"]["checks"].append(
                {"metric": "nonexistent", "op": "==", "value": 1})
        self.assertTrue(self.broken(check))

    def test_selection(self):
        man = manifest()
        self.assertEqual(len(m.select(man, ["T6-01/ipv4-shared-1500"])), 1)
        with self.assertRaises(m.ManifestError):
            m.select(man, ["T6-99"])
        with self.assertRaises(m.ManifestError):
            m.select({"rows": []}, None)

    def test_validate_cli_exits(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(m.main(["--validate", "--scenarios", MANIFEST]), 0)
        with tempfile.TemporaryDirectory() as d:
            bad = os.path.join(d, "bad.json")
            man = manifest()
            man["schema_version"] = 7
            with open(bad, "w") as f:
                json.dump(man, f)
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(m.main(["--validate", "--scenarios", bad]), 3)


class OracleSensitivity(unittest.TestCase):
    """Each class: a mutated trace fails, the exact restoration passes."""

    def check(self, row, sub, good, mutate, test):
        man = manifest()
        self.assertEqual(evaluate_one(man, row, sub, run_with([good], test))["status"], "PASS")
        bad = dict(good)
        mutate(bad)
        res = evaluate_one(man, row, sub, run_with([bad], test))
        self.assertEqual(res["status"], "FAIL", res)
        restored = dict(bad)
        restored.update(good)
        self.assertEqual(evaluate_one(man, row, sub, run_with([restored], test))["status"], "PASS")

    def test_size_and_delivery(self):
        for mutate in (lambda o: o.update(confirmed_u=1400),
                       lambda o: o.update(confirmed_u=1384),
                       lambda o: o.update(max_forwarded_u=1393),
                       lambda o: o.update(full_mps_delivered=False)):
            self.check("T6-01", "ipv4-shared-1420", GOOD_01, mutate, "task6_mtu_matrix")

    def test_time_and_attempt_bounds(self):
        good = {"row": "T6-02", "subcase": "ipv4-shared-1420", "accepted_requests": 19,
                "bound_requests": 37, "elapsed_ms": 201000, "bound_ms": 632700,
                "successful_lower_u": 1392}
        self.check("T6-02", "ipv4-shared-1420", good, lambda o: o.update(accepted_requests=38),
                   "task6_mtu_matrix")
        self.check("T6-02", "ipv4-shared-1420", good, lambda o: o.update(elapsed_ms=632701),
                   "task6_mtu_matrix")
        clamp = {"row": "T6-03", "subcase": "ipv4-shared", "clamp_ms": 78000,
                 "clamp_bound_ms": 82000, "research_start_after_last_completion_ms": 630000,
                 "research_start_bound_ms": 661000, "research_ms": 186000,
                 "research_bound_ms": 632700, "contradictory_sizes_seen": False,
                 "lost_data_replayed": False, "reconfirmed_u": 1248, "to_u": 1252}
        self.check("T6-03", "ipv4-shared", clamp, lambda o: o.update(clamp_ms=82001),
                   "task6_drop_and_raise")
        self.check("T6-03", "ipv4-shared", clamp,
                   lambda o: o.update(research_start_after_last_completion_ms=661001),
                   "task6_drop_and_raise")
        self.check("T6-03", "ipv4-shared", clamp, lambda o: o.update(lost_data_replayed=True),
                   "task6_drop_and_raise")

    def test_stale_identity(self):
        good = {"row": "T6-08", "subcase": "delayed-reply-after-roam", "promoted": False,
                "path_before": 2, "path_after_roam": 3}
        self.check("T6-08", "delayed-reply-after-roam", good, lambda o: o.update(promoted=True),
                   "task6_stale_identity")
        self.check("T6-08", "delayed-reply-after-roam", good,
                   lambda o: o.update(path_after_roam=2), "task6_stale_identity")
        replay = {"row": "T6-08", "subcase": "replay-duplicate-truncated-forged",
                  "evidence_changed": False, "tun_leak": 0}
        self.check("T6-08", "replay-duplicate-truncated-forged", replay,
                   lambda o: o.update(tun_leak=1), "task6_stale_identity")

    def test_budget_and_fairness(self):
        good = {"row": "T6-16", "subcase": "rotating", "contexts_granted": 1448,
                "distinct_floor": 1448, "contexts": 2000, "worst_grants_1s": 19,
                "worst_bytes_1s": 13000, "grants": 1448, "grant_cap_over_horizon": 3010,
                "pending_max": 1, "answers": 1448, "worst_first_grant_wait_ms": 143900,
                "horizon_ms": 300000, "opportunities": 6000000}
        test = "task6_shared_budgets_fair_service"
        for mutate in (lambda o: o.update(worst_grants_1s=21),
                       lambda o: o.update(worst_bytes_1s=32769),
                       lambda o: o.update(grants=3011, distinct_floor=2000),
                       lambda o: o.update(pending_max=2),
                       lambda o: o.update(answers=1449),
                       lambda o: o.update(contexts_granted=1447)):
            self.check("T6-16", "rotating", good, mutate, test)
        # T6-F3: every host order must spread the grants (the c99f774
        # measurements of the fixed and permuted orders now fail).
        for sub, before in (("fixed-order", 729), ("permuted", 1080)):
            g = dict(good, subcase=sub)
            self.check("T6-16", sub, g, lambda o, b=before: o.update(contexts_granted=b), test)

    def test_completeness_and_qualification(self):
        man = manifest()
        # No observation, a missing metric, zero tests selected: never PASS.
        self.assertEqual(evaluate_one(man, "T6-01", "ipv4-shared-1420", run_with([]))["status"],
                         "INCOMPLETE")
        partial = dict(GOOD_01)
        partial.pop("max_forwarded_u")
        self.assertEqual(evaluate_one(man, "T6-01", "ipv4-shared-1420",
                                      run_with([partial]))["status"], "INCOMPLETE")
        self.assertEqual(evaluate_one(man, "T6-01", "ipv4-shared-1420",
                                      run_with([GOOD_01], passed=0))["status"], "INCOMPLETE")
        self.assertEqual(evaluate_one(man, "T6-01", "ipv4-shared-1420", {})["status"],
                         "INCOMPLETE")
        # A failed test without this cell's observation is a FAIL.
        self.assertEqual(evaluate_one(man, "T6-01", "ipv4-shared-1420",
                                      run_with([], passed=0, failed=1, exit_code=101))["status"],
                         "FAIL")
        # A proven failure wins over a missing metric.
        bad = dict(partial, confirmed_u=1500)
        self.assertEqual(evaluate_one(man, "T6-01", "ipv4-shared-1420",
                                      run_with([bad]))["status"], "FAIL")
        # Foreign evidence never passes.
        ctx = run_with([GOOD_01])
        ctx["cargo"]["task6_mtu_matrix"]["foreign"] = "candidate mismatch"
        self.assertEqual(evaluate_one(man, "T6-01", "ipv4-shared-1420", ctx)["status"],
                         "INCOMPLETE")
        # Unavailable lab prerequisites and scripts stay unavailable.
        res = evaluate_one(man, "T6-13", "real-amneziawg-go-v3.1.20260828-disabled-candidate-initiates",
                           {"lab": {"legacy_oracle/legacy-amneziawg-go-v3.1.20260828-disabled-"
                                    "candidate-initiates": {"unavailable": "no oracle"}}})
        self.assertEqual(res["status"], "UNAVAILABLE")
        res = evaluate_one(man, "T6-13", "awg31-interop",
                           {"scripts": {"awg31_interop": {"exit": 3}}})
        self.assertEqual(res["status"], "INCOMPLETE")

    def test_verdict_and_platform_table(self):
        man = manifest()
        everything = m.evaluate(man, {}, m.select(man, None))
        self.assertEqual(m.verdict(everything), ("INCOMPLETE", 3))
        passing = [dict(x, status="PASS") if x["platform"] == "linux" and x["mandatory"] else x
                   for x in everything]
        self.assertEqual(m.verdict(passing), ("PASS", 0))
        table = {t["row"]: t for t in m.platform_table(man, passing)}
        self.assertEqual(table["T6-01"]["windows"], "UNQUALIFIED")
        self.assertEqual(table["T6-17"]["macos"], "UNQUALIFIED")
        one_fail = list(passing)
        one_fail[0] = dict(one_fail[0], status="FAIL")
        self.assertEqual(m.verdict(one_fail), ("FAIL", 1))
        # An --only run leaves the rest INCOMPLETE: never a full PASS.
        only = m.evaluate(man, run_with([GOOD_01]), m.select(man, ["T6-01/ipv4-shared-1420"]))
        self.assertEqual(m.verdict(only)[0], "INCOMPLETE")

    def test_derived_cells(self):
        man = manifest()
        r, s = cell(man, "T6-17", "linux-cli-direct-udp")
        done = {ref: {"status": "PASS"} for ref in s["source"]["from"]}
        self.assertEqual(m.evaluate_cell(r, s, {}, done)["status"], "PASS")
        done[s["source"]["from"][0]] = {"status": "FAIL"}
        self.assertEqual(m.evaluate_cell(r, s, {}, done)["status"], "FAIL")
        done[s["source"]["from"][0]] = {"status": "UNAVAILABLE"}
        self.assertEqual(m.evaluate_cell(r, s, {}, done)["status"], "INCOMPLETE")


class TestOutputParsing(unittest.TestCase):
    def test_libtest_output(self):
        text = ("running 1 test\ntest x ... T6OBS {\"row\":\"T6-01\",\"subcase\":\"a\",\"v\":1}\n"
                "T6OBS {\"row\":\"T6-01\",\"subcase\":\"b\",\"v\":2}\nok\n\n"
                "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 9 filtered out\n")
        r = m.parse_test_output(text)
        self.assertEqual((r["passed"], r["failed"], len(r["obs"])), (1, 0, 2))
        self.assertEqual(r["obs"][1]["subcase"], "b")
        r = m.parse_test_output("test result: ok. 0 passed; 0 failed; 0 ignored")
        self.assertEqual(r["passed"], 0)


def ipv4_udp(payload_len, sport, dport, df=True, mf=False, offset=0):
    total = 20 + 8 + payload_len
    flags = (0x4000 if df else 0) | (0x2000 if mf else 0) | (offset // 8)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 7, flags, 64, 17, 0,
                     bytes([10, 0, 0, 1]), bytes([10, 0, 0, 2]))
    udp = struct.pack("!HHHH", sport, dport, 8 + payload_len, 0)
    return ip + udp + bytes(payload_len)


def ipv4_icmp_frag_needed(mtu):
    body = struct.pack("!BBHHH", 3, 4, 0, 0, mtu) + bytes(28)
    total = 20 + len(body)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0xC0, total, 0, 0x4000, 64, 1, 0,
                     bytes([10, 0, 0, 1]), bytes([10, 0, 0, 1]))
    return ip + body


def write_pcap(path, packets, link=101, report=True, snaplen=65535, endian="<",
               nano=False, captured=None, dropped=0):
    """A classic pcap of `packets` -- each bytes, or (ts, bytes), or
    (ts, bytes, orig_len) -- and, with `report`, tcpdump's final report
    beside it (`captured` defaults to the record count)."""
    magic = 0xA1B23C4D if nano else 0xA1B2C3D4
    scale = 10 ** 9 if nano else 10 ** 6
    with open(path, "wb") as f:
        f.write(struct.pack(endian + "IHHiIII", magic, 2, 4, 0, 0, snaplen, link))
        for i, p in enumerate(packets):
            ts, data, orig = (i, p, None) if isinstance(p, (bytes, bytearray)) else \
                (p + (None,) if len(p) == 2 else p)
            data = bytes(data)
            orig = len(data) if orig is None else orig
            sec = int(ts)
            frac = int(round((ts - sec) * scale))
            f.write(struct.pack(endian + "IIII", sec, frac, len(data), orig))
            f.write(data)
    if not report:
        if os.path.exists(path + ".txt"):
            os.remove(path + ".txt")
        return
    if report:
        n = len(packets) if captured is None else captured
        with open(path + ".txt", "w") as f:
            f.write("tcpdump: listening on x, link-type RAW, snapshot length %d bytes\n"
                    "%d packets captured\n%d packets received by filter\n"
                    "%d packets dropped by kernel\n" % (snaplen, n, n + 1, dropped))


class Captures(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.dir.cleanup()

    def verdict(self, packets, sent_u=1400, port=40000):
        path = os.path.join(self.dir.name, "c.pcap")
        write_pcap(path, packets)
        return task6_pcap.qualification(task6_pcap.packets(path), sent_u, port)[0]

    def test_whole_datagram_qualifies_and_mutations_do_not(self):
        whole = ipv4_udp(1400, 40000, 9999)
        self.assertEqual(self.verdict([whole]), "QUALIFIED")
        self.assertEqual(self.verdict([ipv4_udp(1400, 40000, 9999, df=False)]), "UNQUALIFIED")
        frag = [ipv4_udp(1000, 40000, 9999, df=False, mf=True), ipv4_udp(392, 40000, 9999, df=False,
                                                                         offset=1008)]
        self.assertEqual(self.verdict(frag), "UNQUALIFIED")
        split = [ipv4_udp(400, 40000, 9999) for _ in range(4)]
        self.assertEqual(self.verdict(split, sent_u=1600), "UNQUALIFIED")
        self.assertEqual(self.verdict([]), "UNQUALIFIED")
        self.assertEqual(self.verdict([whole, whole]), "UNQUALIFIED")

    def test_partial_capture_is_not_a_pass(self):
        # A valid, passing prefix followed by a damaged record: the prefix
        # alone would qualify, but the capture is not evidence.
        path = os.path.join(self.dir.name, "t.pcap")
        write_pcap(path, [ipv4_udp(1400, 40000, 9999), ipv4_udp(1400, 40001, 9999)])
        self.assertEqual(task6_pcap.qualification(task6_pcap.packets(path), 1400, 40000)[0],
                         "QUALIFIED")
        for cut in (1, 10, 1444 - 8):  # last byte, partial body, partial header
            write_pcap(path, [ipv4_udp(1400, 40000, 9999), ipv4_udp(1400, 40001, 9999)])
            with open(path, "r+b") as f:
                f.truncate(os.path.getsize(path) - cut)
            with self.assertRaises(task6_pcap.CaptureError, msg=cut):
                task6_pcap.packets(path)
            self.assertFalse(task6_lab.capture_complete(path)[0], cut)
            self.assertEqual(len(task6_pcap.live_packets(path)), 1, "monitoring sees the prefix")

    def test_udp_summary_and_icmp(self):
        path = os.path.join(self.dir.name, "s.pcap")
        write_pcap(path, [ipv4_udp(160, 51820, 51821), ipv4_udp(1200, 51820, 51821),
                          ipv4_udp(1000, 51820, 51821, df=False, mf=True),
                          ipv4_icmp_frag_needed(1216)])
        pk = task6_pcap.packets(path)
        s = task6_pcap.udp_summary(pk, 51820)
        self.assertEqual((s["count"], s["fragments"], s["max_u"]), (2, 1, 1200))
        icmp = [p for p in pk if p.get("icmp_type") == 3]
        self.assertEqual(icmp[0]["icmp_mtu"], 1216)
        self.assertEqual(task6_lab.a_requests(
            [{"sport": 51820, "u": 160}, {"sport": 51820, "u": 1200},
             {"sport": 51820, "u": 112}, {"sport": 51821, "u": 1200}], {112}), [160, 1200])


def unit_lab(root, tag):
    """A Lab whose evidence and temporary directories are both under `root`."""
    args = mock.Mock(tag=tag, repo=root, old_ref="x", awg_go=None, awg31_go=None,
                     candidate="0" * 40)
    return task6_lab.Lab(root, root, args)


def fake_ip(calls):
    def run(cmd, **kw):
        calls.append(cmd)
        return mock.Mock(stdout="", returncode=0)
    return run


def try_symlink(target, link):
    try:
        os.symlink(target, link)
        return True
    except (OSError, NotImplementedError):
        return False


class Cleanup(unittest.TestCase):
    def test_cleanup_deletes_exactly_the_recorded_namespaces_and_uapi_dir(self):
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(task6_lab.tempfile, "tempdir", d):
            lab = unit_lab(d, "t6unit1")
            lab.created("t6unit11-a")
            lab.created("t6unit11-r")
            own = lab.uapi_dir()
            self.assertIs(lab.uapi_dir(), own, "one directory per run")
            open(os.path.join(own, "wireguard", "t6unit11a.sock"), "w").close()
            calls = []
            with mock.patch.object(task6_lab.subprocess, "run", fake_ip(calls)):
                lab.cleanup()
            deleted = [c[3] for c in calls if c[:3] == ["ip", "netns", "del"]]
            self.assertEqual(deleted, ["t6unit11-a", "t6unit11-r"])
            self.assertFalse(os.path.lexists(own))
            self.assertFalse(any("list" in c for c in calls), "never enumerates namespaces")
            with open(os.path.join(d, "uapi-cleanup.txt")) as f:
                self.assertEqual(f.read().split()[-1], "removed")

    def test_uapi_cleanup_keeps_foreign_entries_on_every_pass(self):
        """R5: a link inside (the CLI's amneziawg alias, dangling or not) is
        removed without touching its target; a name already cleaned and then
        taken by something else, or replaced before the first pass (an
        interrupted run), is left alone by every later pass."""
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(task6_lab.tempfile, "tempdir", d), \
                mock.patch.object(task6_lab.subprocess, "run", fake_ip([])):
            target = os.path.join(d, "foreign-target.sock")
            with open(target, "w") as f:
                f.write("foreign")
            lab = unit_lab(d, "t6unit2")
            own = lab.uapi_dir()
            alias = os.path.join(own, "amneziawg", "t6unit21a.sock")
            dangling = os.path.join(own, "amneziawg", "t6unit21b.sock")
            linked = try_symlink(target, alias) and try_symlink(
                os.path.join(d, "absent", "wg.sock"), dangling)
            lab.cleanup()
            self.assertFalse(os.path.lexists(own))
            self.assertTrue(os.path.exists(target), "a link target is never followed")
            # The name is reused by something else between passes.
            os.mkdir(own)
            with open(os.path.join(own, "theirs"), "w") as f:
                f.write("x")
            lab.cleanup()
            lab.cleanup()
            self.assertTrue(os.path.exists(os.path.join(own, "theirs")))
            # Interrupted run: replaced before any cleanup ran.
            ev2 = os.path.join(d, "ev2")
            os.mkdir(ev2)
            lab2 = unit_lab(ev2, "t6unit3")
            own2 = lab2.uapi_dir()
            shutil.rmtree(own2)
            os.mkdir(own2)
            lab2.cleanup()
            self.assertTrue(os.path.isdir(own2))
            with open(os.path.join(d, "ev2", "uapi-cleanup.txt")) as f:
                self.assertEqual(f.read().split()[-1], "foreign")
            with open(os.path.join(d, "uapi-cleanup.txt")) as f:
                outcomes = [line.split()[-1] for line in f]
            self.assertEqual(outcomes, ["removed", "foreign", "foreign"])
            if not linked:
                self.skipTest("symbolic links are not available here; link cases not run")

    def test_start_publishes_only_in_the_run_directory(self):
        """R5: the child runs with RUN_DIR private and the run's directory
        bound at both UAPI names; only a socket the child creates there
        counts as publication, never an existing name or another file."""
        if not hasattr(socket, "AF_UNIX"):
            self.skipTest("no AF_UNIX sockets here")
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(task6_lab.tempfile, "tempdir", d), \
                mock.patch.object(task6_lab.shutil, "which", lambda name: "/usr/bin/" + name), \
                mock.patch.object(task6_lab.Cell, "ex", lambda self, *a, **k: None), \
                mock.patch.object(task6_lab.time, "sleep", lambda s: None):
            lab = unit_lab(d, "t6unit4")
            launched = []

            def launch(publish, alive=True):
                def bg(cell, side, cmd, log):
                    launched.append(cmd)
                    child = mock.Mock()
                    child.poll.return_value = None if alive else 1
                    if publish is not None:
                        publish(os.path.join(lab.uapi_dir(), "wireguard",
                                             cell.ifname[side] + ".sock"))
                    return child
                return mock.patch.object(task6_lab.Cell, "bg", bg)

            held = []

            def real_socket(path):
                s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                s.bind(path)
                held.append(s)

            cell = task6_lab.Cell(lab, "pub", 1)
            with launch(real_socket):
                cell.start("a", "/candidate/cli")
            own = lab.uapi_dir()
            self.assertEqual(cell.socks["a"], os.path.join(own, "wireguard", "t6unit41a.sock"))
            cmd = launched[-1]
            self.assertEqual(cmd[:len(task6_lab.private_uapi(own))], task6_lab.private_uapi(own))
            self.assertEqual(cmd[len(task6_lab.private_uapi(own)):][:2], ["/candidate/cli", "t6unit41a"])
            self.assertEqual(cmd[:4], ["unshare", "--mount", "--propagation", "private"])
            self.assertNotIn("/var/run/wireguard", " ".join(cmd))
            # A regular file is not a publication, nor is a child that exits.
            for k, (publish, alive) in enumerate(((lambda p: open(p, "w").close(), True),
                                                  (real_socket, False), (None, True)), start=2):
                c = task6_lab.Cell(lab, "bad%d" % k, k)
                with launch(publish, alive), self.assertRaises(task6_lab.SetupError):
                    c.start("a", "/candidate/cli")
            # A name already present in the run's directory refuses before launch.
            c = task6_lab.Cell(lab, "taken", 7)
            open(os.path.join(own, "amneziawg", c.ifname["b"] + ".sock"), "w").close()
            before = len(launched)
            with launch(real_socket), self.assertRaises(task6_lab.SetupError):
                c.start("b", "/candidate/cli")
            self.assertEqual(len(launched), before, "nothing launched")
            for s in held:
                s.close()

    def test_shell_fallback_removes_only_the_recorded_directory(self):
        """R5: task6_matrix.sh's own cleanup obeys the same ownership rule,
        and a second pass changes nothing."""
        bash = shutil.which("bash")
        if bash is None or not sys.platform.startswith("linux"):
            self.skipTest("the shell fallback is checked on Linux")
        script = os.path.join(HERE, "pmtu", "task6_matrix.sh")
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(task6_lab.tempfile, "tempdir", d):
            target = os.path.join(d, "foreign-target.sock")
            open(target, "w").close()
            lab = unit_lab(d, "t6unit5")
            own = lab.uapi_dir()
            os.symlink(target, os.path.join(own, "amneziawg", "t6unit51a.sock"))
            os.symlink(os.path.join(d, "absent"), os.path.join(own, "amneziawg", "t6unit51b.sock"))
            # A recorded name now held by something else with the very same
            # identity (an inode number reused) but not this run's token.
            foreign = os.path.join(d, "t6uapi-t6unit5-foreign")
            os.mkdir(foreign)
            with open(os.path.join(foreign, task6_lab.UAPI_MARK), "w") as f:
                f.write("1" * 32 + "\n")
            with open(os.path.join(d, "uapi-dirs.txt"), "a") as f:
                f.write("%s %s %s\n" % (foreign, task6_lab.identity(foreign), "0" * 32))
            p = subprocess.run([bash, "-c", 'evidence="$1"; eval "$(sed -n "/^cleanup() {/,/^}/p" "$2")"; '
                                'cleanup; cleanup', "_", d, script],
                               capture_output=True, text=True, timeout=30)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertFalse(os.path.lexists(own), p.stdout)
            self.assertTrue(os.path.isdir(foreign), p.stdout)
            self.assertTrue(os.path.exists(target))
            self.assertEqual(p.stdout.count("cleanup: removed"), 1, p.stdout)

    def test_uapi_sections_are_terminated(self):
        with tempfile.TemporaryDirectory() as d:
            args = mock.Mock(tag="t6unit2", repo=d, old_ref="x", awg_go=None, awg31_go=None,
                             candidate="0" * 40)
            cell = task6_lab.Cell(task6_lab.Lab(d, d, args), "unit", 3)
            sent = []

            def capture(side, text):
                sent.append(text)
                return "errno=0\n\n"

            cell.uapi = capture
            cell.configure("a", 4, "pmtu_policy=endpoint_required\npmtu_activate=true")
            cell.configure("b", 6, "")
            cell.uapi_set("a", "pmtu_policy=disabled")
            for text in sent:
                self.assertTrue(text.startswith("set=1\n"), text)
                self.assertTrue(text.endswith("\n\n"), text)
                self.assertNotIn("\n\n", text[:-2], "an empty line ends a section early")
            self.assertIn("pmtu_activate=true", sent[0])
            self.assertIn("endpoint=[fd61:6:3::1]:51820", sent[1])

    def test_trailing_evidence_dir_is_refused_promptly(self):
        """R6: a trailing --evidence-dir without its operand is an invalid
        invocation, reported at once and before any root or lab work."""
        bash = shutil.which("bash")
        if bash is None:
            self.skipTest("bash is not available")
        # Run from the scripts' own directory by a relative name: a `bash`
        # that is not the host's own (WSL's bash.exe on Windows) cannot open
        # a host absolute path, but resolves a relative one against the
        # working directory it was given.
        pmtu = os.path.join(HERE, "pmtu")
        for script, status in (("task6_matrix.sh", 3), ("task4_socket_smoke.sh", 2)):
            for argv in (["--evidence-dir"], ["--evidence-dir", "/abs/ok", "--evidence-dir"]):
                before = sorted(os.listdir(pmtu))
                try:
                    p = subprocess.run([bash, script, *argv], cwd=pmtu,
                                       capture_output=True, text=True, timeout=10,
                                       stdin=subprocess.DEVNULL)
                except subprocess.TimeoutExpired:
                    self.fail("%s %s did not return within 10 s" % (script, argv))
                self.assertEqual(p.returncode, status, (script, argv, p.stderr))
                self.assertIn("--evidence-dir", p.stderr, (script, argv))
                self.assertEqual(sorted(os.listdir(pmtu)), before,
                                 "nothing created before refusing")

    def test_x25519_matches_rfc7748(self):
        k = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
        pub = task6_lab.x25519(k, (9).to_bytes(32, "little")).hex()
        self.assertEqual(pub, "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")


if __name__ == "__main__":
    unittest.main()


class Lifecycle(unittest.TestCase):
    """C194-R1: no per-Device descriptor allowance in the lifecycle cell."""

    GOOD = {"row": "T6-18", "subcase": "native-fixture-lifecycle", "socket_growth": 0,
            "thread_growth": 0, "other_fd_growth": 0, "early_error_released": True,
            "event_queue_fd_growth": 0, "cycle_growth": 0}

    def judge(self, obs):
        man = manifest()
        return evaluate_one(man, "T6-18", "native-fixture-lifecycle",
                            run_with([obs], "task6_native_fixture_lifecycle"))["status"]

    def test_zero_growth_passes_and_any_leak_fails(self):
        self.assertEqual(self.judge(self.GOOD), "PASS")
        # c194b06's measured leak: 7 per Device, 14 per pair cycle, 70 at the end.
        for bad in ({"event_queue_fd_growth": 70, "cycle_growth": 140,
                     "early_error_released": False},
                    {"event_queue_fd_growth": 1},
                    {"cycle_growth": 1},
                    {"early_error_released": False},
                    {"socket_growth": 1}, {"thread_growth": -1}):
            self.assertEqual(self.judge(dict(self.GOOD, **bad)), "FAIL", bad)

    def test_old_allowance_metric_is_gone(self):
        man = manifest()
        sub = cell(man, "T6-18", "native-fixture-lifecycle")[1]
        metrics = {c["metric"] for c in sub["metrics"]["checks"]}
        self.assertNotIn("event_queue_fds_per_device", metrics)
        self.assertIn("event_queue_fd_growth", metrics)


def inner_ip(length, src, ident, dst="10.77.0.2"):
    """A raw IPv4 packet of `length` bytes from `src` (protocol ICMP); the
    identification makes each one distinct, as on the wire."""
    b = bytearray(length)
    b[0] = 0x45
    b[2:4] = length.to_bytes(2, "big")
    b[4:6] = ident.to_bytes(2, "big")
    b[8], b[9] = 64, 1
    b[12:16] = bytes(int(x) for x in src.split("."))
    b[16:20] = bytes(int(x) for x in dst.split("."))
    return bytes(b)


class U160Classification(unittest.TestCase):
    """T6-O1 / C194-R2: an outer U160 is a CAP_REQ unless causal evidence
    makes it the carrier of A's own inner packet of the same size."""

    A = "10.77.0.1"

    def test_inner_sizes_that_seal_to_cap_req_u(self):
        fits = task6_lab.inner_sized(task6_lab.CAP_REQ_U)
        self.assertEqual([n for n in range(100, 140) if fits(n)], list(range(113, 129)))
        self.assertTrue(fits(120), "ICMP port-unreachable for a 64-byte UDP datagram")
        self.assertFalse(fits(92), "the lab's own 64-byte UDP datagram is U 128")

    def test_icmp_carrier_is_separated_from_requests(self):
        icmp = inner_ip(120, self.A, 1)
        outer = [{"ts": 10.010}, {"ts": 10.095}, {"ts": 26.178}, {"ts": 42.236}]
        a_inner = [(10.094, icmp), (26.170, inner_ip(120, "10.77.0.2", 2))]  # not A's
        b_inner = [(10.0953, icmp)]
        r = task6_lab.resolve_u160(outer, a_inner, b_inner, self.A)
        self.assertEqual(r["classification"], "determined")
        self.assertEqual((r["cap_req_sends"], r["carriers"], r["pacing_violations"]), (3, 1, 0))
        self.assertEqual(r["carrier_times"], [10.095])

    def test_one_inner_packet_explains_one_datagram(self):
        icmp = inner_ip(116, self.A, 3)
        outer = [{"ts": 5.00}, {"ts": 5.02}]
        r = task6_lab.resolve_u160(outer, [(4.99, icmp)], [(5.021, icmp)], self.A)
        self.assertEqual((r["classification"], r["cap_req_sends"], r["carriers"]),
                         ("determined", 1, 1))

    def test_without_inner_traffic_every_u160_is_a_request(self):
        outer = [{"ts": 1.0}, {"ts": 17.0}]
        r = task6_lab.resolve_u160(outer, [], [], self.A)
        self.assertEqual((r["classification"], r["cap_req_sends"], r["request_gaps_ms"]),
                         ("determined", 2, [16000]))


class U160Oracle(unittest.TestCase):
    """C194-R2: the closed-port cell and the aggregate verdict on traces
    whose packet identities are known. Incorrect or ambiguous traces never
    PASS; the valid trace passes, also restored after each of them."""

    A = "10.77.0.1"
    CELLS = {
        # The closed-port reproduction: four U160s, one of them the ICMP.
        "closed": ("legacy-boringtun-ea0f5f8-preferred-oracle-initiates-closed-port",
                   {"a_inner_icmp": 1, "capability": "unconfirmed"}),
        # An ordinary preferred cell: three requests, deliveries checked.
        "ordinary": ("legacy-boringtun-ea0f5f8-preferred-oracle-initiates",
                     {"capability": "unconfirmed", "a_to_b_delivered": 12,
                      "b_to_a_delivered": 12, "sent_each": 12, "state": "error",
                      "tier": "none", "confirmed_u": "none"}),
    }
    OK = [(True, "")] * 3

    def judge(self, outer, a_inner, b_inner, captures=None, probes=(), cell="closed"):
        key, extra = self.CELLS[cell]
        obs = task6_lab.legacy_request_obs(outer, a_inner, b_inner, self.A, probes,
                                           captures or self.OK)
        obs.update(extra, probe_sends=len(probes))
        man = manifest()
        ctx = {"lab": {"legacy_oracle/" + key: obs}}
        rec = evaluate_one(man, "T6-13", "real-" + key[len("legacy-"):], ctx)
        return rec["status"], m.verdict([rec], "linux", {})[0], obs

    def valid(self):
        """The real closed-port shape: the ICMP leaves A at 10.0599, is
        carried at 10.060 and reaches B at 10.0603; three CAP_REQs 16 s apart."""
        icmp = inner_ip(120, self.A, 7)
        outer = [{"ts": 10.005}, {"ts": 10.060}, {"ts": 26.129}, {"ts": 42.130}]
        return outer, [(10.0599, icmp)], [(10.0603, icmp)]

    def assert_restores(self):
        status, verdict, obs = self.judge(*self.valid())
        self.assertEqual((status, verdict), ("PASS", "PASS"), obs)

    def test_valid_control_passes(self):
        self.assert_restores()

    def test_coordinator_995_ms_trace_is_never_a_pass(self):
        # Actual: CAP_REQs at 10.000, 10.995, 42.000; the ICMP (left A at
        # 10.990) carried at 11.005, delivered at 11.006. Both 10.995 and
        # 11.005 lie inside its bracket, and the two assignments disagree
        # (995 ms is a violation, 1005 ms is not).
        icmp = inner_ip(120, self.A, 9)
        outer = [{"ts": 10.000}, {"ts": 10.995}, {"ts": 11.005}, {"ts": 42.000}]
        status, verdict, obs = self.judge(outer, [(10.990, icmp)], [(11.006, icmp)])
        self.assertEqual(obs["classification_state"], "ambiguous")
        self.assertNotIn("pacing_violations", obs)
        self.assertNotIn("classification", obs)
        self.assertEqual((status, verdict), ("INCOMPLETE", "INCOMPLETE"))
        self.assert_restores()

    def test_unambiguous_995_ms_violation_fails(self):
        # The same requests with the ICMP carried later and out of the way:
        # the 995 ms gap is proven, and the cell fails.
        icmp = inner_ip(120, self.A, 10)
        outer = [{"ts": 10.000}, {"ts": 10.995}, {"ts": 11.500}, {"ts": 42.000}]
        status, verdict, obs = self.judge(outer, [(11.2, icmp)], [(11.501, icmp)])
        self.assertEqual((obs["classification"], obs["pacing_violations"]), ("determined", 1))
        self.assertEqual((status, verdict), ("FAIL", "FAIL"))
        self.assert_restores()

    def test_overlapping_possible_matches_that_disagree_are_incomplete(self):
        # Two ICMPs with overlapping brackets: the first covers the U160s at
        # 25.9995 and 26.5, the second those at 26.5 and 27.2. The three
        # assignments leave a different third request; one of them sits
        # 999.5 ms after the request at 25.0.
        i1, i2 = inner_ip(120, self.A, 11), inner_ip(124, self.A, 12)
        outer = [{"ts": 25.0}, {"ts": 25.9995}, {"ts": 26.5}, {"ts": 27.2}, {"ts": 42.0}]
        a_inner = [(25.999, i1), (26.4, i2)]
        b_inner = [(26.6, i1), (27.3, i2)]
        status, verdict, obs = self.judge(outer, a_inner, b_inner, cell="ordinary")
        self.assertEqual((obs["classification_state"], obs["u160_assignments"]),
                         ("ambiguous", 3))
        self.assertEqual((status, verdict), ("INCOMPLETE", "INCOMPLETE"))
        # Overlapping brackets whose assignments all agree are determined.
        outer = [{"ts": 10.0}, {"ts": 25.9995}, {"ts": 26.5}, {"ts": 27.2}, {"ts": 42.0}]
        status, _, obs = self.judge(outer, a_inner, b_inner, cell="ordinary")
        self.assertEqual((obs["classification_state"], status), ("determined", "PASS"))
        self.assert_restores()

    def test_near_simultaneous_ordinary_and_e_sends(self):
        icmp = inner_ip(120, self.A, 13)
        outer = [{"ts": 0.0}, {"ts": 5.0001}, {"ts": 5.0002}, {"ts": 21.0}]
        # Either assignment leaves requests >= 1 s apart: determined, passes.
        status, _, obs = self.judge(outer, [(5.0000, icmp)], [(5.0004, icmp)],
                                    cell="ordinary")
        self.assertEqual((obs["classification"], status), ("determined", "PASS"))
        # A request 999.95 ms before one of them: the assignments disagree.
        outer = [{"ts": 4.00015}, {"ts": 5.0001}, {"ts": 5.0002}, {"ts": 21.0}]
        status, verdict, obs = self.judge(outer, [(5.0000, icmp)], [(5.0004, icmp)],
                                          cell="ordinary")
        self.assertEqual(obs["classification_state"], "ambiguous")
        self.assertEqual((status, verdict), ("INCOMPLETE", "INCOMPLETE"))
        self.assert_restores()

    def test_same_size_inner_packet_never_delivered(self):
        # Seen leaving A, never on B: it may have been carried by any later
        # U160 or dropped; the count is not established.
        icmp = inner_ip(120, self.A, 14)
        outer = [{"ts": 10.005}, {"ts": 10.060}, {"ts": 26.129}, {"ts": 42.130}]
        status, verdict, obs = self.judge(outer, [(10.0599, icmp)], [])
        self.assertEqual(obs["classification_state"], "ambiguous")
        # The closed-port reproduction requires the ICMP's arrival at B:
        # without it the reproduction itself failed.
        self.assertEqual((status, verdict), ("FAIL", "FAIL"))
        # An ordinary cell has no measurement at all.
        outer = [{"ts": 10.005}, {"ts": 10.060}, {"ts": 26.129}]
        status, verdict, obs = self.judge(outer, [(10.0599, icmp)], [], cell="ordinary")
        self.assertEqual(obs["classification_state"], "ambiguous")
        self.assertEqual((status, verdict), ("INCOMPLETE", "INCOMPLETE"))
        self.assert_restores()

    def test_delivered_without_any_carrier_is_inconsistent(self):
        icmp = inner_ip(120, self.A, 15)
        outer = [{"ts": 10.005}, {"ts": 10.070}, {"ts": 26.129}, {"ts": 42.130}]
        status, _, obs = self.judge(outer, [(10.0599, icmp)], [(10.0603, icmp)])
        self.assertEqual((obs["classification_state"], status), ("inconsistent", "INCOMPLETE"))
        self.assert_restores()

    def test_missing_or_partial_capture_is_incomplete(self):
        for captures in ([(True, ""), (False, "capture missing: b-inner.pcap"), (True, "")],
                         [(True, ""), (True, ""), (False, "3 packets dropped by the kernel")]):
            status, verdict, obs = self.judge(*self.valid(), captures=captures)
            self.assertEqual(obs["classification_state"], "capture_incomplete")
            self.assertNotIn("cap_req_sends", obs)
            self.assertEqual((status, verdict), ("INCOMPLETE", "INCOMPLETE"))
        self.assert_restores()

    def test_capture_report_parsing(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "x.pcap")
            clean = ("2 packets captured\n3 packets received by filter\n"
                     "0 packets dropped by kernel\n")
            self.assertFalse(task6_lab.capture_complete(path)[0], "missing file")
            open(path, "wb").close()
            with open(path + ".txt", "w") as f:
                f.write(clean)
            self.assertFalse(task6_lab.capture_complete(path)[0],
                             "a zero-byte file is no capture, whatever its report says")
            # A real two-record capture: the passing control.
            write_pcap(path, [ipv4_udp(160, 51820, 51821)] * 2, report=False)
            for text, why in (("", "no report"), ("listening\n", "killed before counts"),
                              (clean.replace("0 packets dropped", "2 packets dropped"),
                               "kernel drops"),
                              (clean.replace("2 packets captured", "3 packets captured"),
                               "count mismatch"),
                              ("3 packets received by filter\n0 packets dropped by kernel\n",
                               "no captured count (received-by-filter is not it)")):
                with open(path + ".txt", "w") as f:
                    f.write(text)
                self.assertFalse(task6_lab.capture_complete(path)[0], why)
            with open(path + ".txt", "w") as f:
                f.write(clean)
            self.assertEqual(task6_lab.capture_complete(path), (True, ""))

    def test_every_legacy_cell_requires_a_determined_classification(self):
        for r, sub in m.cells(manifest()):
            if sub["source"].get("scenario") == "legacy_oracle" and r["id"] == "T6-13":
                checks = {(c["metric"], c["op"], c.get("value"))
                          for c in sub["metrics"]["checks"]}
                self.assertIn(("classification", "==", "determined"), checks, sub["id"])


class CaptureIntegrity(unittest.TestCase):
    """804-R1: an incomplete capture never becomes a passing trace. Each case
    writes real pcap files and tcpdump reports, reads them through the lab's
    evidence boundary (`legacy_capture_obs`), and judges the legacy cell and
    the aggregate verdict; every negative case then restores the valid
    files and the original outcome returns."""

    A = "10.77.0.1"
    ORDINARY = ("legacy-boringtun-ea0f5f8-preferred-oracle-initiates",
                {"capability": "unconfirmed", "a_to_b_delivered": 12, "b_to_a_delivered": 12,
                 "sent_each": 12, "state": "error", "tier": "none", "confirmed_u": "none"})
    CLOSED = ("legacy-boringtun-ea0f5f8-preferred-oracle-initiates-closed-port",
              {"capability": "unconfirmed"})

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = self.tmp.name
        self.paths = [os.path.join(self.d, n) for n in ("ra.pcap", "a-inner.pcap", "b-inner.pcap")]

    def tearDown(self):
        self.tmp.cleanup()

    @staticmethod
    def request(ts):
        return (ts, ipv4_udp(160, 51820, 51821))

    def write(self, outer, a_inner=(), b_inner=(), **kw):
        write_pcap(self.paths[0], list(outer), **kw.get("ra", {}))
        write_pcap(self.paths[1], list(a_inner), **kw.get("a", {}))
        write_pcap(self.paths[2], list(b_inner), **kw.get("b", {}))

    def judge(self, cell=None):
        key, extra = cell or self.ORDINARY
        obs = task6_lab.legacy_capture_obs(*self.paths, self.A, float("inf"))
        obs.update(extra)
        rec = evaluate_one(manifest(), "T6-13", "real-" + key[len("legacy-"):],
                           {"lab": {"legacy_oracle/" + key: obs}})
        return rec["status"], m.verdict([rec], "linux", {})[0], obs

    def four(self):
        return [self.request(t) for t in (0.0, 16.0, 32.0, 48.0)]

    def three(self):
        return [self.request(t) for t in (0.0, 16.0, 32.0)]

    def assert_outcome(self, expected, cell=None):
        status, verdict, obs = self.judge(cell)
        self.assertEqual((status, verdict), (expected, expected), obs)
        return obs

    def assert_not_pass(self, cell=None):
        status, verdict, obs = self.judge(cell)
        self.assertNotEqual(status, "PASS", obs)
        self.assertNotEqual(verdict, "PASS", obs)
        self.assertNotIn("cap_req_sends", obs)
        self.assertNotIn("pacing_violations", obs)
        return obs

    def truncate(self, path, n):
        with open(path, "r+b") as f:
            f.truncate(os.path.getsize(path) - n)

    def test_four_requests_fail_and_a_lost_byte_cannot_hide_one(self):
        self.write(self.four())
        self.assertEqual(self.assert_outcome("FAIL")["cap_req_sends"], 4)
        self.truncate(self.paths[0], 1)
        obs = self.assert_not_pass()
        self.assertEqual(obs["classification_state"], "capture_incomplete")
        self.assertIn("partial body of record 4", " ".join(obs["classification_why"]))
        self.assertEqual(obs["untrusted_diagnostics"]["u160_in_prefix"], 3)
        self.write(self.four())
        self.assertEqual(self.assert_outcome("FAIL")["cap_req_sends"], 4)

    def test_a_missing_last_record_contradicts_the_report(self):
        self.write(self.three(), ra={"captured": 4})
        obs = self.assert_not_pass()
        self.assertIn("holds 3 records but tcpdump captured 4", " ".join(obs["classification_why"]))
        self.write(self.four())
        self.assert_outcome("FAIL")

    def test_framing_damage_is_never_a_pass(self):
        for name, damage in (
                ("short global header", lambda: self.truncate(self.paths[0], os.path.getsize(self.paths[0]) - 20)),
                ("partial record header", lambda: self.truncate(self.paths[0], 188 + 16 - 8)),
                ("partial record body", lambda: self.truncate(self.paths[0], 5)),
                ("zero-byte tunnel capture", lambda: open(self.paths[1], "wb").close())):
            self.write(self.three())
            damage()
            obs = self.assert_not_pass()
            self.assertEqual(obs["classification_state"], "capture_incomplete", name)
        self.write(self.three())
        self.assert_outcome("PASS")

    def test_lengths_must_be_backed_by_captured_evidence(self):
        icmp = inner_ip(120, self.A, 21)
        cases = {
            # A whole record cut at the snaplen: fine for header-level sizes
            # on the router, not for byte identity on a tunnel.
            "tunnel record cut at the snaplen": dict(a_inner=[(10.0, icmp[:100], 120)],
                                                    kw={"a": {"snaplen": 100}}),
            "captured bytes longer than the packet": dict(a_inner=[(10.0, icmp, 100)], kw={}),
            "short record not cut at the snaplen": dict(outer_cut=True, kw={}),
            "IP length beyond the captured packet": dict(a_inner=[(10.0, icmp[:110])], kw={}),
            "UDP length beyond the IP payload": dict(bad_udp=True, kw={}),
        }
        for name, c in cases.items():
            outer = self.three()
            if c.get("outer_cut"):
                outer[1] = (16.0, outer[1][1][:150], 188)
            if c.get("bad_udp"):
                pkt = bytearray(outer[1][1])
                pkt[24:26] = (400).to_bytes(2, "big")
                outer[1] = (16.0, bytes(pkt))
            self.write(outer, c.get("a_inner", ()), (), **c["kw"])
            obs = self.assert_not_pass()
            self.assertEqual(obs["classification_state"], "capture_incomplete", name)
        self.write(self.three())
        self.assert_outcome("PASS")

    def test_router_records_cut_at_the_snaplen_keep_their_sizes(self):
        # The lab captures with a 256-byte snaplen: large outer packets are
        # recorded as prefixes and measured by their length fields.
        big = ipv4_udp(1400, 51820, 51821)
        outer = self.three() + [(40.0, big[:256], len(big))]
        self.write(outer, ra={"snaplen": 256})
        status, _, obs = self.judge()
        self.assertEqual(obs["classification_state"], "determined")
        self.assertEqual(obs["probe_sends"], 1, "the 1400-byte datagram was measured")
        # ... and a probe without capability fails the cell, as before.
        self.assertEqual(status, "FAIL")

    def test_report_problems_are_never_a_pass(self):
        for name, kw in (("nonzero kernel drops", {"dropped": 1}),
                         ("captured count mismatch", {"captured": 2}),
                         ("no report", {"report": False})):
            self.write(self.three(), ra=kw)
            self.assert_not_pass()
            self.write(self.three(), b=kw)
            self.assert_not_pass()
        for text in ("listening\n",
                     "3 packets received by filter\n0 packets dropped by kernel\n"):
            self.write(self.three())
            with open(self.paths[0] + ".txt", "w") as f:
                f.write(text)
            self.assert_not_pass()
        self.write(self.three())
        self.assert_outcome("PASS")

    def test_header_only_capture_with_a_zero_report_is_valid_and_empty(self):
        self.write(self.three())
        self.assertEqual(task6_pcap.packets(self.paths[1], full=True), [])
        self.assertEqual(task6_lab.capture_complete(self.paths[1], full=True), (True, ""))
        obs = self.assert_outcome("PASS")
        self.assertEqual((obs["u160_candidates"], obs["cap_req_sends"]), (0, 3))
        # Empty captures carry no measurement of their own: an empty router
        # capture still fails the three-request obligation.
        self.write([])
        self.assert_outcome("FAIL")

    def test_valid_closed_port_trace_passes_before_and_after_damage(self):
        icmp = inner_ip(120, self.A, 22)
        args = ([self.request(t) for t in (0.0, 0.0512, 16.1135, 32.1137)],
                [(0.05105, icmp)], [(0.05136, icmp)])
        self.write(*args)
        obs = self.assert_outcome("PASS", self.CLOSED)
        self.assertEqual((obs["u160_carrying_inner"], obs["a_inner_icmp"], obs["cap_req_sends"]),
                         (1, 1, 3))
        self.write(*args)
        self.truncate(self.paths[2], 1)  # the twin's arrival evidence damaged
        self.assert_not_pass(self.CLOSED)
        self.write(*args)
        self.assert_outcome("PASS", self.CLOSED)

    def test_byte_orders_resolutions_and_non_ip_records(self):
        # A non-IP record is a record: counted against the report, not
        # decoded. Big-endian and nanosecond files read the same.
        non_ip = (8.0, bytes([0x00] * 40))
        for kw in ({}, {"endian": ">"}, {"nano": True}, {"endian": ">", "nano": True}):
            self.write(self.three() + [non_ip], ra=kw, a=kw, b=kw)
            obs = self.assert_outcome("PASS")
            self.assertEqual(obs["request_gaps_ms"], [16000, 16000], kw)
        # Ethernet with padding after a short IP packet is legitimate.
        eth = bytes(12) + b"\x08\x00"
        small = inner_ip(40, "10.0.0.9", 1)
        write_pcap(self.paths[0], [(1.0, eth + small + bytes(6))], link=1)
        self.assertEqual(len(task6_pcap.packets(self.paths[0], full=True)), 1)


# ------------------------------------------------ qualification identity

IDENTITY_NAMES = ("task6_matrix.py", "task6_lab.py", "task6_pcap.py", "task6_matrix.sh",
                  "task6_scenarios.json")


def candidate_repo(base, source_dir, skip=()):
    """A throwaway Git repository whose one commit holds the harness files
    of `source_dir` under tests/pmtu (byte for byte, minus `skip`):
    (repo, full sha, tree)."""
    repo = os.path.join(base, "repo")
    os.makedirs(os.path.join(repo, "tests", "pmtu"))
    for n in IDENTITY_NAMES:
        if n not in skip:
            shutil.copyfile(os.path.join(source_dir, n), os.path.join(repo, "tests", "pmtu", n))
    g = ["git", "-C", repo, "-c", "user.name=t", "-c", "user.email=t@example.invalid",
         "-c", "core.autocrlf=false", "-c", "commit.gpgsign=false"]
    subprocess.run(["git", "init", "-q", repo], check=True)
    subprocess.run(g + ["add", "-A"], check=True)
    subprocess.run(g + ["commit", "-q", "-m", "candidate"], check=True)
    sha = subprocess.run(g + ["rev-parse", "HEAD"], capture_output=True, text=True,
                         check=True).stdout.strip()
    tree = subprocess.run(g + ["rev-parse", "HEAD^{tree}"], capture_output=True, text=True,
                          check=True).stdout.strip()
    return repo, sha, tree


def bound_meta(mod, repo, sha, tree, scenarios):
    """Run metadata as a real run records it: the verified identity and the
    export audit's harness record for the same bytes. The hashes are taken
    here, from the running files' bytes and from the candidate's blobs read
    with Git, not by the harness under test."""
    here = os.path.dirname(os.path.abspath(mod.__file__))
    pairs = [(n, os.path.join(here, n), "tests/pmtu/" + n) for n in IDENTITY_NAMES[:4]]
    pairs.append(("manifest", os.path.abspath(scenarios), "tests/pmtu/task6_scenarios.json"))
    files = {}
    for name, running, rel in pairs:
        with open(running, "rb") as f:
            mine = hashlib.sha256(f.read()).hexdigest()
        blob = subprocess.run(["git", "-C", repo, "cat-file", "blob", "%s:%s" % (sha, rel)],
                              capture_output=True, check=True).stdout
        theirs = hashlib.sha256(blob).hexdigest()
        assert mine == theirs, "%s: the fixture candidate does not hold the running bytes" % name
        files[name] = {"running_path": running, "running_sha256": mine,
                       "candidate_path": rel, "candidate_sha256": theirs}
    ident = {"candidate": sha, "files": files, "verified": True}
    harness = {n: {"running_sha256": f["running_sha256"], "candidate_sha256": f["candidate_sha256"]}
               for n, f in ident["files"].items() if n != "manifest"}
    return {"candidate": sha, "candidate_tree": tree, "platform": "linux",
            "identity": ident, "harness": harness}


SYNTHETIC = "synthetic diagnostic record; not a live observation or a qualification run"
DECLARED_CELLS = {"deferred_task7": "DEFERRED_TASK7", "unqualified": "UNQUALIFIED"}


def clean_source():
    """A recorded Rust source run: one selected test, passed, exit 0."""
    return {"obs": [], "passed": 1, "failed": 0, "selected": 1, "summaries": 1, "exit": 0,
            "timed_out": False}


def full_record(meta, replace=(), sources=None):
    """A complete DIAGNOSTIC results record bound by `meta`: exactly one
    entry for every cell of the committed manifest, classified as the
    manifest classifies it, every measured cell PASS, every declared cell
    with its declared status and every Rust source a clean run. Synthetic
    and labeled so in its metadata and in every reason: a control for the
    offline evaluator, never a matrix result. `replace` puts really
    evaluated records in place of their cells; `sources` overrides runs."""
    man = manifest()
    results = [{"row": r["id"], "subcase": s["id"], "method": s["method"],
                "surface": s["surface"], "platform": s["platform"], "policy": s["policy"],
                "mandatory": s["mandatory"], "source": copy.deepcopy(s["source"]),
                "status": DECLARED_CELLS.get(s["source"]["kind"], "PASS"), "reason": SYNTHETIC}
               for r, s in m.cells(man)]
    at = {(x["row"], x["subcase"]): i for i, x in enumerate(results)}
    for rec in replace:
        results[at[(rec["row"], rec["subcase"])]] = rec
    runs = {s["source"]["test"]: clean_source() for _, s in m.cells(man) if "test" in s["source"]}
    runs.update(sources or {})
    return {"meta": dict(meta, label=SYNTHETIC), "results": results, "sources": runs}


def load_runner(running_dir, tag):
    """The runner module as loaded from `running_dir` (its `here`)."""
    spec = importlib.util.spec_from_file_location("t6_runner_" + tag,
                                                  os.path.join(running_dir, "task6_matrix.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Reached(Exception):
    """A run went past the identity preflight to its next boundary."""


class QualificationIdentity(unittest.TestCase):
    """O-5: a qualification run, and a qualification re-evaluation, accept
    only the candidate's own harness and selected manifest bytes. Refusal
    happens before any export, build or lab scenario."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = self.tmp.name
        self.source = os.path.dirname(m.__file__)
        self.running = os.path.join(self.d, "running")
        os.makedirs(self.running)
        for n in IDENTITY_NAMES:
            shutil.copyfile(os.path.join(self.source, n), os.path.join(self.running, n))

    def tearDown(self):
        self.tmp.cleanup()

    def run_args(self, sha, repo, scenarios=None, tag="ev"):
        return SimpleNamespace(scenarios=scenarios or os.path.join(self.running, "task6_scenarios.json"),
                               only=None, evidence_dir=os.path.join(self.d, tag),
                               candidate=sha, base="8e4d0e82c29fde5d21d8bfa55abbb5e424b6d012",
                               platform="linux", work_dir=os.path.join(self.d, tag + "-work"),
                               repo=repo)

    def attempt(self, mod, args):
        """(return code or 'reached', refusal reasons). Every later boundary
        -- export, build, lab -- is a sentinel."""
        with mock.patch.object(mod, "export_candidate", side_effect=Reached) as export, \
                mock.patch.object(mod, "build_tests", side_effect=Reached) as build, \
                contextlib.redirect_stdout(io.StringIO()) as out:
            try:
                code = mod.run(args)
            except Reached:
                return "reached", out.getvalue()
        self.assertFalse(export.called or build.called)
        self.assertFalse(os.path.exists(args.work_dir), "nothing was exported")
        with open(os.path.join(args.evidence_dir, "run-meta.json")) as f:
            meta = json.load(f)
        self.assertFalse(meta["identity"]["verified"])
        return code, " ".join(meta["refused"])

    def test_matching_identities_pass_the_preflight(self):
        repo, sha, _ = candidate_repo(self.d, self.source)
        mod = load_runner(self.running, "ok")
        self.assertEqual(self.attempt(mod, self.run_args(sha, repo))[0], "reached")

    def test_each_changed_running_file_is_refused_before_export(self):
        repo, sha, _ = candidate_repo(self.d, self.source)
        for n in IDENTITY_NAMES[:4]:
            path = os.path.join(self.running, n)
            with open(path, "rb") as f:
                original = f.read()
            with open(path, "ab") as f:
                f.write(b"\n# a harmless local change\n")
            mod = load_runner(self.running, "chg" + n.replace(".", "_"))
            code, why = self.attempt(mod, self.run_args(sha, repo, tag="ev-" + n))
            self.assertEqual(code, 3, n)
            self.assertIn(n, why)
            with open(path, "wb") as f:
                f.write(original)

    def test_each_missing_running_file_is_refused_before_export(self):
        repo, sha, _ = candidate_repo(self.d, self.source)
        for n in IDENTITY_NAMES[1:4]:  # the runner itself must exist to run
            path = os.path.join(self.running, n)
            os.rename(path, path + ".away")
            mod = load_runner(self.running, "miss" + n.replace(".", "_"))
            code, why = self.attempt(mod, self.run_args(sha, repo, tag="ev-m-" + n))
            self.assertEqual(code, 3, n)
            self.assertIn("missing", why)
            os.rename(path + ".away", path)

    def test_a_file_absent_from_the_candidate_is_refused(self):
        repo, sha, _ = candidate_repo(self.d, self.source, skip=("task6_pcap.py",))
        mod = load_runner(self.running, "absent")
        code, why = self.attempt(mod, self.run_args(sha, repo))
        self.assertEqual(code, 3)
        self.assertIn("absent from candidate", why)

    def test_the_selected_manifest_is_the_one_checked(self):
        repo, sha, _ = candidate_repo(self.d, self.source)
        mod = load_runner(self.running, "manifest")
        other = os.path.join(self.d, "elsewhere", "my-scenarios.json")
        os.makedirs(os.path.dirname(other))
        # Equal bytes at another path and name: accepted.
        shutil.copyfile(os.path.join(self.source, "task6_scenarios.json"), other)
        self.assertEqual(self.attempt(mod, self.run_args(sha, repo, scenarios=other,
                                                         tag="ev-eq"))[0], "reached")
        # A changed manifest selected from another path, the neighbouring one
        # untouched: refused.
        with open(other) as f:
            man = json.load(f)
        man["rows"][0]["subcases"].pop()
        with open(other, "w") as f:
            json.dump(man, f, indent=1)
        code, why = self.attempt(mod, self.run_args(sha, repo, scenarios=other, tag="ev-ne"))
        self.assertEqual(code, 3)
        self.assertIn("manifest", why)

    def evaluate(self, mod, ev, sha, repo, scenarios=None, extra=()):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = mod.main(["--evaluate", "--scenarios",
                             scenarios or os.path.join(os.path.dirname(mod.__file__),
                                                       "task6_scenarios.json"),
                             "--evidence-dir", ev, "--candidate", sha] + list(extra) +
                            (["--repo", repo] if repo else []))
        return code, out.getvalue()

    def recorded(self, meta):
        """Evidence holding a complete diagnostic record bound by `meta`."""
        ev = os.path.join(self.d, "ev-%d" % len(os.listdir(self.d)))
        os.makedirs(ev)
        rec = evaluate_one(manifest(), "T6-01", "ipv4-shared-1420", run_with([GOOD_01]))
        with open(os.path.join(ev, "results.json"), "w") as f:
            json.dump(full_record(meta, replace=[rec]), f)
        write_cleanup(ev)
        return ev

    def test_offline_evaluation_needs_a_bound_identity(self):
        repo, sha, tree = candidate_repo(self.d, self.source)
        good = bound_meta(m, repo, sha, tree, MANIFEST)
        # The correctly bound, complete record evaluates and qualifies.
        code, out = self.evaluate(m, self.recorded(good), sha, repo)
        self.assertNotIn("identity:", out)
        self.assertEqual(code, 0, out)
        # The coordinator's case: one recorded running hash disagrees.
        bad = copy.deepcopy(good)
        bad["harness"]["task6_matrix.py"]["running_sha256"] = "0" * 64
        code, out = self.evaluate(m, self.recorded(bad), sha, repo)
        self.assertEqual(code, 3)
        self.assertNotIn("initial Linux scope: **PASS**", out)
        self.assertIn("task6_matrix.py", out)
        bad = copy.deepcopy(good)
        bad["identity"]["files"]["task6_lab.py"]["running_sha256"] = "1" * 64
        self.assertEqual(self.evaluate(m, self.recorded(bad), sha, repo)[0], 3)
        # Unbound: no identity, or one never verified.
        for drop in ("identity", "verified"):
            bad = copy.deepcopy(good)
            if drop == "identity":
                del bad["identity"]
            else:
                bad["identity"]["verified"] = False
            code, out = self.evaluate(m, self.recorded(bad), sha, repo)
            self.assertEqual(code, 3, drop)
            self.assertIn("no verified", out)
        # Another tree, and no --repo at all.
        bad = dict(good, candidate_tree="f" * 40)
        self.assertEqual(self.evaluate(m, self.recorded(bad), sha, repo)[0], 3)
        self.assertEqual(self.evaluate(m, self.recorded(good), sha, None)[0], 3)

    def test_offline_evaluation_refuses_a_foreign_manifest_or_evaluator(self):
        repo, sha, tree = candidate_repo(self.d, self.source)
        good = bound_meta(m, repo, sha, tree, MANIFEST)
        other = os.path.join(self.d, "foreign.json")
        with open(MANIFEST) as f:
            man = json.load(f)
        man["rows"][0]["subcases"][0]["metrics"]["checks"] = man["rows"][0]["subcases"][0]["metrics"]["checks"][:1]
        with open(other, "w") as f:
            json.dump(man, f, indent=1)
        code, out = self.evaluate(m, self.recorded(good), sha, repo, scenarios=other)
        self.assertEqual(code, 3)
        self.assertIn("manifest", out)
        # A changed evaluator (the running copy) cannot re-qualify either.
        with open(os.path.join(self.running, "task6_matrix.py"), "ab") as f:
            f.write(b"\n# changed\n")
        mod = load_runner(self.running, "eval")
        code, out = self.evaluate(mod, self.recorded(good), sha, repo, scenarios=MANIFEST)
        self.assertEqual(code, 3)
        self.assertIn("task6_matrix.py", out)


PASS_LINE = "initial Linux scope: **PASS**"

SNAPSHOT = "node /var/run/wireguard absent\nnode /var/run/amneziawg absent\n"


def write_cleanup(ev, before=SNAPSHOT, after=SNAPSHOT, host="unchanged", record=True,
                  completed=True, results_sha=None, matrix_exit=0, harness_exit=None,
                  exits=True):
    """The wrapper's final host check of the run in `ev`: synthetic before
    and after snapshots (`None`: that file absent) and its record bound to
    the run's results.json (`record=False`: none, as an interrupted run),
    with the matrix's and the wrapper's exits (`exits=False`: neither; the
    wrapper's defaults to the matrix's, or 3 for a changed host)."""
    for name, text in (("host-state-before.txt", before), ("host-state-after.txt", after)):
        if text is not None:
            with open(os.path.join(ev, name), "w", encoding="utf-8") as f:
                f.write(text)
    if not record:
        return

    def digest(name):
        try:
            with open(os.path.join(ev, name), "rb") as f:
                return hashlib.sha256(f.read()).hexdigest()
        except OSError:
            return None
    if harness_exit is None:
        harness_exit = matrix_exit if host == "unchanged" else 3
    rec = {"schema": 1, "completed": completed, "host_state": host,
           "results_sha256": results_sha or digest("results.json"),
           "before_sha256": digest("host-state-before.txt"),
           "after_sha256": digest("host-state-after.txt")}
    if exits:
        rec.update({"matrix_exit": matrix_exit, "harness_exit": harness_exit})
    with open(os.path.join(ev, m.CLEANUP_RECORD), "w", encoding="utf-8") as f:
        json.dump(rec, f)


class BoundDiagnostics(unittest.TestCase):
    """Shared fixtures: a throwaway candidate repository holding the tested
    harness bytes, run metadata bound to it as a real run records it, and a
    complete DIAGNOSTIC result record (one synthetic entry for every cell of
    the manifest, not a qualification run) that the evaluator judges PASS/0
    when its identity is valid, so a bad identity is the only reason for any
    refusal."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = self.tmp.name
        self.repo, self.sha, self.tree = candidate_repo(self.d, os.path.dirname(m.__file__))
        self.good = bound_meta(m, self.repo, self.sha, self.tree, MANIFEST)
        self.n = 0

    def tearDown(self):
        self.tmp.cleanup()

    def results(self, meta, source_failed=False):
        man = manifest()
        record = {"obs": [GOOD_01], "passed": 0 if source_failed else 1,
                  "failed": 1 if source_failed else 0, "exit": 101 if source_failed else 0,
                  "selected": 1, "summaries": 1, "timed_out": False}
        rec = evaluate_one(man, "T6-01", "ipv4-shared-1420", {"cargo": {"task6_mtu_matrix": record}})
        return full_record(meta, replace=[rec], sources={"task6_mtu_matrix": record})

    def evidence(self, data=None, raw=None, cleanup=True):
        """A new evidence directory holding results.json (`data` as JSON,
        or `raw` bytes as they are) and, unless `cleanup` is false, the
        wrapper's completed, successful final host check of that run."""
        self.n += 1
        ev = os.path.join(self.d, "ev-%d" % self.n)
        os.makedirs(ev)
        with open(os.path.join(ev, "results.json"), "wb") as f:
            f.write(raw if raw is not None else json.dumps(data).encode())
        if cleanup:
            write_cleanup(ev, matrix_exit=self.cells_exit(data))
        return ev

    @staticmethod
    def cells_exit(data):
        """The exit the matrix returns for `data`'s cells (0 when unreadable)."""
        try:
            return m.verdict(data["results"], data["meta"].get("platform", "linux"),
                             data["sources"])[1]
        except Exception:
            return 0

    def evaluate(self, ev, scenarios=MANIFEST, mod=None):
        """(native exit, stdout) of `--evaluate` through main(); a traceback
        fails the test."""
        mod = mod or m
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = mod.main(["--evaluate", "--candidate", self.sha, "--repo", self.repo,
                             "--scenarios", scenarios, "--evidence-dir", ev])
        return code, out.getvalue()

    def refused(self, meta, why=None):
        """Evaluate `meta` with the passing diagnostic results: exit 3, the
        reason, no qualification PASS."""
        code, out = self.evaluate(self.evidence(self.results(meta)))
        self.assertEqual(code, 3, out)
        self.assertNotIn(PASS_LINE, out)
        self.assertIn("INCOMPLETE: not a qualification evaluation of this candidate", out)
        if why:
            self.assertIn(why, out)
        return out


class FinalCleanupQualification(BoundDiagnostics):
    """PR126 R9: a full PASS needs the wrapper's completed, successful final
    host check of the same run, recomputed from its record and both
    snapshots. Private copies of a valid bound record; synthetic snapshots
    only; no real host state or archived evidence is read or changed."""

    def cli(self, ev):
        """The actual `--evaluate` command line, as a process."""
        p = subprocess.run([sys.executable, "-B", os.path.join(HERE, "pmtu", "task6_matrix.py"),
                            "--evaluate", "--candidate", self.sha, "--repo", self.repo,
                            "--scenarios", MANIFEST, "--evidence-dir", ev],
                           capture_output=True, text=True, timeout=120)
        return p.returncode, p.stdout + p.stderr

    def incomplete(self, ev, why):
        for code, out in (self.evaluate(ev), self.cli(ev)):
            self.assertEqual(code, 3, out)
            self.assertNotIn(PASS_LINE, out)
            self.assertIn(why, out)
            self.assertIn("qualifies nothing", out)

    def test_pr126_r9_offline_pass_needs_the_completed_final_check(self):
        results = self.results(self.good)
        # The completed clean positive control: 0 and full PASS, both ways.
        ev = self.evidence(results)
        for code, out in (self.evaluate(ev), self.cli(ev)):
            self.assertEqual(code, 0, out)
            self.assertIn(PASS_LINE, out)
        # Equal snapshots but no record: an interrupted or older run.
        ev = self.evidence(results, cleanup=False)
        write_cleanup(ev, record=False)
        self.incomplete(ev, "no completed final host cleanup check is recorded")
        # Interrupted after the cell results, before cleanup completed.
        ev = self.evidence(results, cleanup=False)
        write_cleanup(ev, after=None, record=False)
        self.incomplete(ev, "no completed final host cleanup check is recorded")
        # A changed host, recorded as such by the wrapper.
        ev = self.evidence(results, cleanup=False)
        write_cleanup(ev, after=SNAPSHOT.replace("amneziawg absent", "amneziawg dir 1:2 0:0 755"),
                      host="changed")
        self.incomplete(ev, "the host state changed during the run")
        # A record claiming "unchanged" over differing snapshots.
        ev = self.evidence(results, cleanup=False)
        write_cleanup(ev, after=SNAPSHOT + "node /run/x dir 1:3 0:0 755\n")
        self.incomplete(ev, "the host state changed during the run")
        # Missing final snapshot with a record.
        ev = self.evidence(results, cleanup=False)
        write_cleanup(ev, after=None)
        self.incomplete(ev, "a host snapshot")
        # A record of another run (its results hash).
        ev = self.evidence(results, cleanup=False)
        write_cleanup(ev, results_sha="0" * 64)
        self.incomplete(ev, "the cleanup record is not this run's")
        # An incomplete check.
        ev = self.evidence(results, cleanup=False)
        write_cleanup(ev, completed=False)
        self.incomplete(ev, "did not complete")
        # A failing cell with a valid final check keeps its verdict: 1.
        ev = self.evidence(self.results(self.good, source_failed=True))
        code, out = self.evaluate(ev)
        self.assertEqual(code, 1, out)
        self.assertNotIn(PASS_LINE, out)

    def test_pr126_r9_offline_verdict_requires_consistent_exits(self):
        # C3: a full PASS needs both exits 0 with passing cells; a failed
        # cell stays 1 only with the failed run's own exits (1, 1); missing,
        # abnormal, contradictory or disagreeing exits are INCOMPLETE (3).
        # (A comment, not a docstring: `unittest -v` then names the case.)
        passing, failing = self.results(self.good), self.results(self.good, source_failed=True)
        for label, results, kw, want, why in (
            ("passing cells, exits (1, 1)", passing, {"matrix_exit": 1}, 3, "contradicts"),
            ("passing cells, exits (3, 3)", passing, {"matrix_exit": 3}, 3, "contradicts"),
            ("passing cells, exits (137, 137)", passing, {"matrix_exit": 137}, 3,
             "did not end normally"),
            ("passing cells, exits (0, 1)", passing, {"harness_exit": 1}, 3, "disagree"),
            ("passing cells, exits (1, 0)", passing, {"matrix_exit": 1, "harness_exit": 0}, 3,
             "disagree"),
            ("passing cells, no exits", passing, {"exits": False}, 3, "no valid matrix and harness"),
            ("passing cells, exits (0, 0)", passing, {}, 0, None),
            ("failing cells, exits (1, 1)", failing, {"matrix_exit": 1}, 1, None),
            ("failing cells, exits (0, 0)", failing, {}, 3, "contradicts"),
            ("failing cells, exits (1, 3), host unchanged", failing,
             {"matrix_exit": 1, "harness_exit": 3}, 3, "disagree"),
        ):
            ev = self.evidence(results, cleanup=False)
            write_cleanup(ev, **kw)
            for code, out in (self.evaluate(ev), self.cli(ev)):
                self.assertEqual(code, want, (label, out[-600:]))
                self.assertEqual(PASS_LINE in out, want == 0, label)
                if why:
                    self.assertIn(why, out, label)
        # A changed host is still 3, whatever the exits.
        ev = self.evidence(passing, cleanup=False)
        write_cleanup(ev, after=SNAPSHOT + "node /run/x dir 1:3 0:0 755\n", host="changed")
        self.incomplete(ev, "the host state changed during the run")

    def test_pr126_r9_wrapper_records_its_final_disposition(self):
        bash = shutil.which("bash")
        if bash is None or not sys.platform.startswith("linux"):
            self.skipTest("the wrapper's shell functions are checked on Linux")
        funcs = ('eval "$(sed -n "/^host_verdict() {/,/^}/p;/^final_disposition() {/,/^}/p" '
                 '"$1")"; shift; final_disposition "$@"')
        changed = SNAPSHOT.replace("wireguard absent", "wireguard dir 1:2 0:0 755")
        # (label, matrix exit, failing cells, after snapshot, wrapper exit,
        #  wrapper line, offline exit)
        for label, matrix, failed, after, want, line, offline in (
            ("clean", 0, False, SNAPSHOT, 0, "QUALIFICATION: PASS", 0),
            ("changed host", 0, False, changed, 3, "QUALIFICATION: no full PASS", 3),
            ("failing cell", 1, True, SNAPSHOT, 1, "QUALIFICATION: no full PASS", 1),
            ("passing cells, matrix exit 1", 1, False, SNAPSHOT, 1,
             "QUALIFICATION: no full PASS", 3),
            ("passing cells, matrix killed (137)", 137, False, SNAPSHOT, 137,
             "QUALIFICATION: no full PASS", 3),
        ):
            results = self.results(self.good, source_failed=failed)
            ev = self.evidence(results, cleanup=False)
            write_cleanup(ev, after=after, record=False)
            p = subprocess.run([bash, "-c", funcs, "_", MATRIX_SH, ev, str(matrix)],
                               capture_output=True, text=True, timeout=60)
            self.assertEqual(p.returncode, want, (label, p.stdout, p.stderr))
            self.assertIn(line, p.stdout, label)
            with open(os.path.join(ev, m.CLEANUP_RECORD), encoding="utf-8") as f:
                rec = json.load(f)
            self.assertEqual(rec["completed"], True, label)
            self.assertEqual(rec["host_state"], "unchanged" if after == SNAPSHOT else "changed")
            self.assertEqual((rec["matrix_exit"], rec["harness_exit"]), (matrix, want), label)
            # The real offline CLI on the wrapper's own record: a full PASS
            # only where the wrapper's was one too.
            for code, out in (self.evaluate(ev), self.cli(ev)):
                self.assertEqual(code, offline, (label, out[-600:]))
                self.assertEqual(PASS_LINE in out, offline == 0, label)


class RecordedIdentityStructure(BoundDiagnostics):
    """C54-R1: only a complete canonical identity record qualifies -- a
    mapping, `verified` the boolean true, its own candidate and all five
    entries, each holding both hashes equal to the candidate blob's hash.
    The auxiliary harness record never fills a gap in it."""

    def test_a_bound_record_keeps_its_verdict(self):
        code, out = self.evaluate(self.evidence(self.results(self.good)))
        self.assertEqual(code, 0, out)
        self.assertIn(PASS_LINE, out)
        self.assertNotIn("identity:", out)
        # A proven source failure in a correctly bound record stays FAIL/1.
        code, out = self.evaluate(self.evidence(self.results(self.good, source_failed=True)))
        self.assertEqual(code, 1, out)
        self.assertNotIn("identity:", out)
        # The canonical record stands on its own without the harness record.
        alone = copy.deepcopy(self.good)
        del alone["harness"]
        self.assertEqual(self.evaluate(self.evidence(self.results(alone)))[0], 0)

    def test_an_empty_or_absent_file_map_never_qualifies(self):
        for keep_harness in (True, False):
            bad = copy.deepcopy(self.good)
            bad["identity"]["files"] = {}
            if not keep_harness:
                del bad["harness"]
            out = self.refused(bad, "manifest: the run recorded no identity entry")
            for name in m.IDENTITY_ENTRIES:
                self.assertIn("%s: the run recorded no identity entry" % name, out)
        for files in (None, [], ["manifest"], "files", 0):
            bad = copy.deepcopy(self.good)
            bad["identity"]["files"] = files
            self.refused(bad, "identity.files is")
        bad = copy.deepcopy(self.good)
        del bad["identity"]["files"]
        self.refused(bad, "identity.files is absent")
        for ident in (None, [], "identity", 1, True):
            bad = copy.deepcopy(self.good)
            bad["identity"] = ident
            self.refused(bad, "no verified identity mapping")
        bad = copy.deepcopy(self.good)
        del bad["identity"]
        self.refused(bad, "identity is absent")

    def test_each_canonical_entry_is_required(self):
        for name in m.IDENTITY_ENTRIES:
            for keep_harness in (True, False):
                bad = copy.deepcopy(self.good)
                del bad["identity"]["files"][name]
                if not keep_harness:
                    del bad["harness"]
                self.refused(bad, "%s: the run recorded no identity entry" % name)

    def test_malformed_or_unequal_entries_never_qualify(self):
        want = {n: f["candidate_sha256"] for n, f in self.good["identity"]["files"].items()}
        for name in m.IDENTITY_ENTRIES:
            cases = [(None, "is null"), ({}, "not a sha256"), ([], "is an empty list"),
                     (["invalid"], "is a list"), ("entry", "is the string"), (7, "is the number")]
            for field in m.IDENTITY_HASHES:
                values = [(None, "is null, not a sha256"), ("", "is the string \"\"")]
                if name in ("manifest", "task6_lab.py"):  # every value shape, on two entries
                    values += [(want[name].upper(), "not a sha256"), (5, "is the number"),
                               ([want[name]], "is a list"), ("0" * 64, "the run recorded")]
                for value, why in values:
                    entry = copy.deepcopy(self.good["identity"]["files"][name])
                    entry[field] = value
                    cases.append((entry, why))
                entry = copy.deepcopy(self.good["identity"]["files"][name])
                del entry[field]
                cases.append((entry, "%s is absent" % field))
            for entry, why in cases:
                bad = copy.deepcopy(self.good)
                bad["identity"]["files"][name] = entry
                self.refused(bad, why)

    def test_only_the_boolean_true_is_verified(self):
        for value in (False, None, 0, 1, "false", "true", "", [], {}, [True]):
            bad = copy.deepcopy(self.good)
            bad["identity"]["verified"] = value
            self.refused(bad, "identity.verified is")
        bad = copy.deepcopy(self.good)
        del bad["identity"]["verified"]
        self.refused(bad, "identity.verified is absent")

    def test_the_canonical_candidate_is_required_and_checked(self):
        # No fallback to the run's own candidate field.
        bad = copy.deepcopy(self.good)
        del bad["identity"]["candidate"]
        self.refused(bad, "the recorded identity is for candidate absent")
        for other in ("f" * 40, None, 1):
            bad = copy.deepcopy(self.good)
            bad["identity"]["candidate"] = other
            self.refused(bad, "the recorded identity is for candidate")
        # Wrong tree and a declared mismatch still refuse.
        self.refused(dict(copy.deepcopy(self.good), candidate_tree="e" * 40), "candidate tree")
        bad = copy.deepcopy(self.good)
        bad["identity"]["files"]["manifest"]["candidate_sha256"] = "1" * 64
        self.refused(bad, "manifest: the run recorded candidate_sha256")

    def test_a_present_harness_record_is_checked_without_throwing(self):
        for harness, why in ((None, "harness record is null"), ([], "harness record is an empty list"),
                             ("h", "harness record is the string")):
            bad = copy.deepcopy(self.good)
            bad["harness"] = harness
            self.refused(bad, why)
        for entry, why in ((None, "entry is null"), (["x"], "entry is a list"),
                           ({"running_sha256": None}, "shows running_sha256 null"),
                           ({}, "shows running_sha256 absent")):
            bad = copy.deepcopy(self.good)
            bad["harness"]["task6_lab.py"] = entry
            self.refused(bad, why)
        # An empty harness map neither rescues nor breaks a complete record.
        ok = copy.deepcopy(self.good)
        ok["harness"] = {}
        self.assertEqual(self.evaluate(self.evidence(self.results(ok)))[0], 0)


class UnavailableQualificationInput(BoundDiagnostics):
    """C54-R2: a selected manifest, identity file or results record that is
    missing, unreadable or malformed is INCOMPLETE/3 with a reason and no
    traceback, before any export, build or lab scenario."""

    def run_main(self, scenarios, mod=None, tag="run"):
        """(native exit, stdout, export called, build called) of `--run --all`
        through main(), with export and build as sentinels."""
        mod = mod or m
        ev, work = os.path.join(self.d, tag + "-ev"), os.path.join(self.d, tag + "-work")
        with mock.patch.object(mod, "export_candidate", side_effect=Reached) as export, \
                mock.patch.object(mod, "build_tests", side_effect=Reached) as build, \
                contextlib.redirect_stdout(io.StringIO()) as out:
            try:
                code = mod.main(["--run", "--candidate", self.sha, "--repo", self.repo,
                                 "--scenarios", scenarios, "--evidence-dir", ev,
                                 "--work-dir", work, "--platform", "linux", "--all"])
            except Reached:
                code = "reached"
        if code != "reached":
            self.assertFalse(os.path.exists(work), "nothing was exported")
        return code, out.getvalue(), export.called, build.called

    def unavailable_manifests(self):
        """(label, path, patch) for a missing file, a directory, invalid JSON,
        undecodable bytes and a read that fails with a permission error."""
        missing = os.path.join(self.d, "no-such-scenarios.json")
        folder = os.path.join(self.d, "a-directory.json")
        os.makedirs(folder)
        broken = os.path.join(self.d, "broken.json")
        with open(broken, "w") as f:
            f.write('{"schema_version": 1,')
        undecodable = os.path.join(self.d, "undecodable.json")
        with open(undecodable, "wb") as f:
            f.write(b"\xff\xfe\x00{")
        denied = os.path.join(self.d, "denied.json")
        shutil.copyfile(MANIFEST, denied)
        real_load = m.load

        def deny(path):
            if os.path.abspath(path) == os.path.abspath(denied):
                raise PermissionError(13, "Permission denied", path)
            return real_load(path)
        return [("missing", missing, None), ("directory", folder, None),
                ("not JSON", broken, None), ("undecodable", undecodable, None),
                ("unreadable", denied, deny)]

    def test_run_refuses_an_unavailable_manifest_before_export(self):
        for label, path, patch in self.unavailable_manifests():
            with mock.patch.object(m, "load", side_effect=patch) if patch else contextlib.nullcontext():
                code, out, exported, built = self.run_main(path, tag="m-" + label.replace(" ", "-"))
            self.assertEqual(code, 3, (label, out))
            self.assertFalse(exported or built, label)
            self.assertIn("the selected manifest", out, label)
            self.assertIn("cannot be read", out, label)
            self.assertNotIn(PASS_LINE, out)
        # Controls: the candidate's manifest, also from another path and
        # name, passes the preflight; a changed one there is refused.
        self.assertEqual(self.run_main(MANIFEST, tag="ok")[0], "reached")
        other = os.path.join(self.d, "elsewhere", "chosen.json")
        os.makedirs(os.path.dirname(other))
        shutil.copyfile(MANIFEST, other)
        self.assertEqual(self.run_main(other, tag="other")[0], "reached")
        with open(other, "ab") as f:
            f.write(b"\n")
        code, out, exported, built = self.run_main(other, tag="changed")
        self.assertEqual(code, 3)
        self.assertFalse(exported or built)
        self.assertIn("manifest:", out)

    def test_evaluate_refuses_an_unavailable_manifest(self):
        ev = self.evidence(self.results(self.good))
        for label, path, patch in self.unavailable_manifests():
            with mock.patch.object(m, "load", side_effect=patch) if patch else contextlib.nullcontext():
                code, out = self.evaluate(ev, scenarios=path)
            self.assertEqual(code, 3, (label, out))
            self.assertIn("cannot be read", out, label)
            self.assertNotIn(PASS_LINE, out)
        # Controls: equal bytes elsewhere evaluate; changed bytes refuse.
        other = os.path.join(self.d, "copy-of-manifest.json")
        shutil.copyfile(MANIFEST, other)
        self.assertEqual(self.evaluate(ev, scenarios=other)[0], 0)
        with open(other, "ab") as f:
            f.write(b" ")
        code, out = self.evaluate(ev, scenarios=other)
        self.assertEqual(code, 3)
        self.assertIn("manifest:", out)

    def test_an_unreadable_identity_file_is_incomplete(self):
        target = os.path.join(os.path.dirname(os.path.abspath(m.__file__)), "task6_pcap.py")
        real = m.sha256_file

        def deny(path):
            if os.path.abspath(path) == target:
                raise PermissionError(13, "Permission denied", path)
            return real(path)
        with mock.patch.object(m, "sha256_file", side_effect=deny):
            code, out, exported, built = self.run_main(MANIFEST, tag="pcap")
            self.assertEqual(code, 3, out)
            self.assertFalse(exported or built)
            self.assertIn("task6_pcap.py: running file", out)
            self.assertIn("cannot be read", out)
            code, out = self.evaluate(self.evidence(self.results(self.good)))
        self.assertEqual(code, 3, out)
        self.assertIn("task6_pcap.py: running file", out)
        self.assertNotIn(PASS_LINE, out)

    def test_missing_or_malformed_results_are_incomplete(self):
        missing = os.path.join(self.d, "empty-evidence")
        os.makedirs(missing)
        cases = [("missing", missing)]
        for label, raw in (("not JSON", b"{\"meta\":"), ("undecodable", b"\xff\xfe{}"),
                           ("a list", b"[]"), ("meta a list", b'{"meta": [], "results": []}'),
                           ("no results", json.dumps({"meta": self.good}).encode()),
                           ("results a mapping",
                            json.dumps({"meta": self.good, "results": {}}).encode())):
            cases.append((label, self.evidence(raw=raw)))
        for label, ev in cases:
            code, out = self.evaluate(ev)
            self.assertEqual(code, 3, (label, out))
            self.assertIn("INCOMPLETE: the run's results", out, label)
            self.assertNotIn(PASS_LINE, out)

    def test_validate_stays_a_structural_check(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = m.main(["--validate", "--scenarios", os.path.join(self.d, "absent.json")])
        self.assertEqual(code, 3)
        self.assertIn("INVALID:", out.getvalue())
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = m.main(["--validate", "--scenarios", MANIFEST])
        self.assertEqual(code, 0)
        self.assertIn("no run, no network or platform claim", out.getvalue())

    def test_git_that_cannot_be_launched_is_incomplete(self):
        # C8-R2: no Git to read the candidate with is a missing identity
        # prerequisite, named once, for the run preflight and the offline
        # evaluation alike. The complete record would otherwise qualify.
        ev = self.evidence(self.results(self.good))
        self.assertEqual(self.evaluate(ev)[0], 0)
        real, launches = subprocess.run, []

        def no_git(cmd, *args, **kwargs):
            if cmd[0] == "git":
                launches.append(cmd)
                raise FileNotFoundError(2, "No such file or directory", "git")
            return real(cmd, *args, **kwargs)
        with mock.patch.object(m.subprocess, "run", side_effect=no_git):
            code, out = self.evaluate(ev)
            evaluated = len(launches)
            ran, run_out, exported, built = self.run_main(MANIFEST, tag="no-git")
        self.assertEqual(code, 3, out)
        self.assertIn("INCOMPLETE: identity: git cannot be launched", out)
        self.assertIn("INCOMPLETE: not a qualification evaluation of this candidate", out)
        self.assertNotIn(PASS_LINE, out)
        self.assertEqual(evaluated, 1, "a failed launch is not followed by further lookups")
        self.assertEqual(ran, 3, run_out)
        self.assertFalse(exported or built)
        self.assertIn("INCOMPLETE: identity:", run_out)
        # A repository Git can be launched on but cannot read stays the
        # ordinary identity refusal.
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = m.main(["--evaluate", "--candidate", self.sha, "--scenarios", MANIFEST,
                           "--repo", os.path.join(self.d, "no-such-repository"),
                           "--evidence-dir", ev])
        self.assertEqual(code, 3)
        self.assertIn("is absent from candidate", out.getvalue())
        self.assertIn("candidate tree", out.getvalue())
        self.assertNotIn("git cannot be launched", out.getvalue())


# ------------------------------------------------ C8-R1 and C8-R2

NO_VERDICT = "INCOMPLETE: not a qualification evaluation of this candidate"


class CompleteRecord(BoundDiagnostics):
    """Shared helpers over the complete diagnostic record: the cells the
    cases below mutate, and the two outcomes they assert."""

    def setUp(self):
        super().setUp()
        self.man = manifest()
        self.keys = [(r["id"], s["id"]) for r, s in m.cells(self.man)]
        subs = {(r["id"], s["id"]): s for r, s in m.cells(self.man)}
        measured = [k for k in self.keys if subs[k]["source"]["kind"] not in DECLARED_CELLS]
        # The coordinator's target: the first mandatory T6-13 cell.
        self.target = next(k for k in self.keys if k[0] == "T6-13" and subs[k]["mandatory"])
        # A mandatory Linux cell whose Rust source no other cell names, so
        # that only its own record binds that source to the verdict.
        users = {}
        for k in self.keys:
            if "test" in subs[k]["source"]:
                users.setdefault(subs[k]["source"]["test"], []).append(k)
        self.solo_test, self.solo = next(
            (t, u[0]) for t, u in sorted(users.items())
            if len(u) == 1 and subs[u[0]]["mandatory"] and subs[u[0]]["platform"] == "linux")
        self.other_test = next(t for t in sorted(users) if t != self.solo_test)
        self.optional = next(k for k in measured if not subs[k]["mandatory"])
        self.windows = next(k for k in self.keys if subs[k]["platform"] == "windows")
        self.deferred = next(k for k in self.keys
                             if subs[k]["source"]["kind"] == "deferred_task7")
        self.lab = next(k for k in measured if subs[k]["mandatory"] and k != self.target
                        and subs[k]["source"]["kind"] == "lab")
        self.subs = subs

    def record(self, fail=None, source_failed=None):
        """The complete record; optionally one cell recorded FAIL and one
        Rust source recorded as a failed run."""
        data = full_record(self.good)
        if fail:
            self.cell(data, fail).update(status="FAIL", reason=SYNTHETIC + ": a failed cell")
        if source_failed:
            data["sources"][source_failed].update(passed=0, failed=1, exit=101)
        return data

    @staticmethod
    def cell(data, key):
        return next(x for x in data["results"] if (x["row"], x["subcase"]) == key)

    @staticmethod
    def without(data, keys):
        data["results"] = [x for x in data["results"] if (x["row"], x["subcase"]) not in keys]
        return data

    def judged(self, data, code, verdict):
        """The record is complete and valid: it reaches the verdict, with
        this native exit and this overall line."""
        got, out = self.evaluate(self.evidence(data))
        self.assertEqual(got, code, out)
        self.assertNotIn("INCOMPLETE: results:", out)
        self.assertIn("initial Linux scope: **%s**" % verdict, out)
        self.assertEqual(PASS_LINE in out, code == 0)
        return out

    def invalid(self, data, *why):
        """The record is refused before any verdict or summary: exit 3, each
        reason named, no qualification PASS."""
        code, out = self.evaluate(self.evidence(data))
        self.assertEqual(code, 3, out)
        self.assertNotIn(PASS_LINE, out)
        self.assertNotIn("# DPLPMTUD Task 6 matrix", out, "no summary of an invalid record")
        self.assertIn("INCOMPLETE: results:", out)
        self.assertIn(NO_VERDICT, out)
        for reason in why:
            self.assertIn(reason, out)
        return out


class RecordedInventory(CompleteRecord):
    """C8-R1: an offline qualification verdict is derived only from a record
    holding exactly one usable result for every cell of the selected,
    candidate-bound manifest, classified as that manifest classifies it.
    Identity, not list position or length, reconciles the two."""

    def test_the_complete_record_qualifies_in_any_order(self):
        data = self.record()
        self.assertEqual(len(data["results"]), 256)
        self.assertEqual(sum(1 for x in data["results"]
                             if x["mandatory"] and x["platform"] == "linux"), 240)
        self.assertIn("synthetic", data["meta"]["label"])
        out = self.judged(data, 0, "PASS")
        # Every cell, with the platform and deferred ones, stays in the
        # summary, and no other platform gains a claim from Linux.
        for key in self.keys:
            self.assertIn("| %s/%s | " % key, out)
        self.assertIn("| %s/%s | deferred | no | DEFERRED_TASK7 |" % self.deferred, out)
        self.assertIn("| %s/%s | platform | no | UNQUALIFIED |" % self.windows, out)
        rows = re.findall(r"^\| T6-\d\d \| PASS \| UNQUALIFIED \| UNQUALIFIED \|", out, re.M)
        self.assertEqual(len(rows), 18)
        shuffled = self.record()
        random.Random(6).shuffle(shuffled["results"])
        self.assertNotEqual([x["subcase"] for x in shuffled["results"]],
                            [x["subcase"] for x in data["results"]])
        self.judged(shuffled, 0, "PASS")
        backwards = self.record()
        backwards["results"].reverse()
        self.judged(backwards, 0, "PASS")

    def test_proven_failures_of_a_complete_record_stay_failures(self):
        self.judged(self.record(fail=self.target), 1, "FAIL")
        self.judged(self.record(source_failed=self.solo_test), 1, "FAIL")
        shuffled = self.record(fail=self.target)
        random.Random(7).shuffle(shuffled["results"])
        self.judged(shuffled, 1, "FAIL")

    def test_a_missing_result_never_qualifies(self):
        name = "%s/%s" % self.target
        # The failed mandatory cell deleted: 255 records that all say PASS.
        self.invalid(self.without(self.record(fail=self.target), {self.target}),
                     "%s: no recorded result for this manifest cell" % name)
        # A whole mandatory row gone.
        row = [k for k in self.keys if k[0] == "T6-13"]
        self.assertEqual(len(row), 34)
        out = self.invalid(self.without(self.record(), set(row)))
        for key in row:
            self.assertIn("%s/%s: no recorded result" % key, out)
        self.assertIn("each of the 256 cells", out)
        # The full inventory is required, not only what the verdict counts.
        for key in (self.optional, self.windows, self.deferred):
            self.invalid(self.without(self.record(), {key}),
                         "%s/%s: no recorded result" % key)
        # Nothing at all, and one valid cell with its source.
        empty = self.record()
        empty["results"] = []
        self.assertEqual(self.invalid(empty).count(": no recorded result"), 256)
        one = self.record()
        one["results"] = [self.cell(one, self.solo)]
        one["sources"] = {self.solo_test: clean_source()}
        self.assertEqual(self.invalid(one).count(": no recorded result"), 255)

    def test_a_repeated_or_unknown_result_never_qualifies(self):
        first, last = self.keys[0], self.keys[-1]
        # One more record than cells.
        extra = self.record()
        extra["results"].append(copy.deepcopy(extra["results"][0]))
        self.invalid(extra, "%s/%s: 2 recorded results (results[0], results[256])" % first)
        # The count unchanged: a duplicate in another cell's place.
        same = self.record()
        same["results"][-1] = copy.deepcopy(same["results"][0])
        self.invalid(same, "%s/%s: 2 recorded results" % first,
                     "%s/%s: no recorded result" % last)
        # Two records of one cell that disagree, in either order: neither
        # the first nor the last is chosen.
        at = self.keys.index(self.target)
        for order in (("FAIL", "PASS"), ("PASS", "FAIL")):
            twice = self.record()
            twin = copy.deepcopy(twice["results"][at])
            twice["results"][at]["status"], twin["status"] = order
            twice["results"].insert(at + 1, twin)
            self.invalid(twice, "%s/%s: 2 recorded results" % self.target)
        # An identity the manifest does not hold, at the same count and as
        # an extra record.
        unknown = self.record()
        unknown["results"][-1]["subcase"] = "not-in-manifest"
        self.invalid(unknown, 'results[255]: "%s"/"not-in-manifest" is not a cell of the '
                     "selected manifest" % last[0], "%s/%s: no recorded result" % last)
        unknown = self.record()
        unknown["results"].append(dict(copy.deepcopy(unknown["results"][0]), row="T6-19"))
        self.invalid(unknown, 'results[256]: "T6-19"/')

    def test_the_classification_is_the_manifests(self):
        name = "%s/%s" % self.target

        def changed(field, value, key=None, fail=True):
            data = self.record(fail=self.target if fail else None)
            self.cell(data, key or self.target)[field] = value
            return data
        # A failed mandatory cell cannot leave the verdict's scope.
        self.invalid(changed("mandatory", False),
                     "%s (results[%d]): mandatory is false, the manifest says true"
                     % (name, self.keys.index(self.target)))
        for value in (0, 1, "true", None, [True]):
            self.invalid(changed("mandatory", value), name, "not a boolean")
        self.invalid(changed("mandatory", 1, fail=False), "mandatory is the number 1, not a boolean")
        self.invalid(changed("mandatory", True, key=self.optional, fail=False),
                     "mandatory is true, the manifest says false")
        for value in ("windows", "macos"):
            self.invalid(changed("platform", value),
                         name, 'platform is "%s", the manifest says "linux"' % value)
        self.invalid(changed("platform", None), "platform is null, not a string")
        self.invalid(changed("platform", ["linux"]), "platform is a list, not a string")
        self.invalid(changed("platform", "linux", key=self.windows, fail=False),
                     'platform is "linux", the manifest says "windows"')
        # The other manifest-defined fields the summary presents.
        for field, known in (("method", m.METHODS), ("surface", m.SURFACES),
                             ("policy", m.POLICIES)):
            want = self.subs[self.target][field]
            other = next(v for v in sorted(known) if v != want)
            self.invalid(changed(field, other, fail=False), name,
                         '%s is "%s", the manifest says "%s"' % (field, other, want))
            self.invalid(changed(field, 5, fail=False), "%s is the number 5, not a string" % field)

    def test_the_source_reference_is_the_manifests(self):
        name = "%s/%s" % self.solo

        def edited(edit):
            # The solo cell says PASS; its own source run failed.
            data = self.record(source_failed=self.solo_test)
            edit(self.cell(data, self.solo))
            return data
        self.judged(edited(lambda x: None), 1, "FAIL")
        self.invalid(edited(lambda x: x["source"].update(test=self.other_test)), name,
                     'source.test is "%s", the manifest says "%s"'
                     % (self.other_test, self.solo_test))
        self.invalid(edited(lambda x: x["source"].pop("test")),
                     "source.test is absent, the manifest says")
        self.invalid(edited(lambda x: x.update(source={})), "source.kind is absent")
        self.invalid(edited(lambda x: x.pop("source")), "source is absent, not a record")
        for value, why in ((None, "source is null"), ([self.solo_test], "source is a list"),
                           (self.solo_test, "source is the string")):
            self.invalid(edited(lambda x: x.update(source=value)), why)
        extra = self.record()
        self.cell(extra, self.solo)["source"]["extra"] = "native"
        self.invalid(extra, 'source.extra is "native", the manifest says absent')
        # A source run the record does not hold stays missing evidence: the
        # cell's PASS does not stand in for it, and nothing is supplied.
        gone = self.record()
        del gone["sources"][self.solo_test]
        out = self.judged(gone, 3, "INCOMPLETE")
        self.assertIn("INCOMPLETE: sources: no run is recorded for %s, the source of "
                      "mandatory cell %s" % (self.solo_test, name), out)
        for run in ({"missing": "mock build failed"}, {}):
            unrun = self.record()
            unrun["sources"][self.solo_test] = run
            self.judged(unrun, 3, "INCOMPLETE")

    def test_the_status_and_reason_are_usable(self):
        name = "%s/%s" % self.target

        def changed(field, value, key=None):
            data = self.record()
            self.cell(data, key or self.target)[field] = value
            return data
        for value in ("OK", "pass", None, 1, True, ["PASS"]):
            self.invalid(changed("status", value), name, "status is", "not one of PASS, FAIL")
        # A measured cell is never declared, a declared one never measured:
        # an unqualified host cannot be recorded as passing.
        for value in ("DEFERRED_TASK7", "UNQUALIFIED"):
            self.invalid(changed("status", value), "status %s is not one a" % value)
        self.invalid(changed("status", "PASS", key=self.windows),
                     "%s/%s" % self.windows, "status PASS is not one a unqualified cell can have")
        self.invalid(changed("status", "PASS", key=self.deferred),
                     "status PASS is not one a deferred_task7 cell can have")
        for value in (None, "", "  ", 7, ["because"]):
            self.invalid(changed("reason", value), name, "reason is", "not a stated reason")
        for platform, why in ((["linux"], "meta.platform is a list"),
                              ("plan9", "meta.platform is the string")):
            data = self.record()
            data["meta"]["platform"] = platform
            self.invalid(data, why)

    def test_a_partial_selection_stays_incomplete(self):
        # As the runner records it: every cell, the unselected INCOMPLETE,
        # and only the sources that ran.
        def partial(ctx):
            selected = m.select(self.man, ["T6-01/ipv4-shared-1420"])
            return {"meta": dict(self.good, label=SYNTHETIC, selection=["T6-01/ipv4-shared-1420"]),
                    "results": m.evaluate(self.man, ctx, selected), "sources": ctx["cargo"]}
        data = partial(run_with([GOOD_01]))
        self.assertEqual(len(data["results"]), 256)
        self.assertEqual(sum(1 for x in data["results"] if x["status"] == "INCOMPLETE"), 255)
        out = self.judged(data, 3, "INCOMPLETE")
        self.assertIn("not selected in this run", out)
        # Its proven failure stays a failure, as the run itself returned.
        self.judged(partial(run_with([dict(GOOD_01, confirmed_u=2000)])), 1, "FAIL")

    def test_an_incomplete_observation_does_not_hide_a_proven_failure(self):
        # A mandatory lab cell whose capture was incomplete, as the cell
        # evaluator records it.
        row = next(r for r, s in m.cells(self.man) if (r["id"], s["id"]) == self.lab)
        sub = self.subs[self.lab]
        ctx = {"lab": {"%s/%s" % (sub["source"]["scenario"], sub["source"]["obs_subcase"]):
                       {"incomplete": "capture incomplete: " + SYNTHETIC}}}
        incomplete = m.evaluate_cell(row, sub, ctx, {})
        self.assertEqual(incomplete["status"], "INCOMPLETE")

        def record(**kw):
            data = self.record(**kw)
            data["results"][self.keys.index(self.lab)] = copy.deepcopy(incomplete)
            return data
        self.judged(record(), 3, "INCOMPLETE")
        self.judged(record(fail=self.target), 1, "FAIL")
        self.judged(record(source_failed=self.solo_test), 1, "FAIL")


class MalformedRecordedInput(CompleteRecord):
    """C8-R2: a recorded result or source run of the wrong shape or type is
    INCOMPLETE/3 with the item and field named, before the verdict and the
    summary read it. Nothing is coerced, and an unexpected error is not
    turned into a refusal."""

    def test_a_result_that_is_not_a_record_is_incomplete(self):
        only = self.record()
        only["results"] = [1]
        self.invalid(only, "results[0] is the number 1, not a result record")
        for value, why in ((1, "the number 1"), (None, "null"), (["T6-01"], "a list"),
                           ("T6-01", "the string"), (True, "the boolean true")):
            data = self.record()
            data["results"][5] = value
            self.invalid(data, "results[5] is %s" % why, "not a result record",
                         "%s/%s: no recorded result" % self.keys[5])

    def test_a_missing_or_untyped_field_is_incomplete(self):
        for field in ("row", "subcase", "method", "surface", "platform", "policy", "mandatory",
                      "source", "status", "reason"):
            data = self.record()
            del data["results"][0][field]
            self.invalid(data, "%s is absent" % field)
        for field, value, why in (("row", ["T6-01"], "a list"), ("subcase", {}, "an empty mapping"),
                                  ("row", 601, "the number 601"), ("subcase", None, "null")):
            data = self.record()
            data["results"][0][field] = value
            self.invalid(data, "results[0]: %s is %s, not a string" % (field, why),
                         "%s/%s: no recorded result" % self.keys[0])

    def test_a_malformed_sources_container_is_incomplete(self):
        for value, why in (([], "an empty list"), (None, "null"), ("sources", "the string"),
                           (0, "the number 0"), ([clean_source()], "a list")):
            data = self.record()
            data["sources"] = value
            self.invalid(data, "sources is %s" % why, "not a mapping of Rust test names")
        data = self.record()
        del data["sources"]
        self.invalid(data, "sources is absent, not a mapping")

    def test_a_malformed_source_run_is_incomplete(self):
        where = "sources[%s]" % self.solo_test
        for value, why in ((None, "null"), ([1], "a list"), ("ok", "the string"), (1, "the number 1")):
            data = self.record()
            data["sources"][self.solo_test] = value
            self.invalid(data, "%s is %s" % (where, why), "not a run record")
        for field, value, why in (
                ("passed", "1", "not an integer"), ("failed", "0", "not an integer"),
                ("failed", True, "not an integer"), ("passed", True, "not an integer"),
                ("passed", 1.5, "not an integer"), ("exit", "0", "not an integer"),
                ("selected", "1", "not an integer"), ("selected", [1], "not an integer"),
                ("timed_out", "no", "not a boolean"), ("timed_out", 0, "not a boolean"),
                ("missing", 5, "not a string"), ("foreign", ["x"], "not a string")):
            data = self.record()
            data["sources"][self.solo_test][field] = value
            self.invalid(data, "%s: %s is" % (where, field), why)
        # A well-formed failed run is a proven failure, not a refusal; the
        # shapes a real run records for an unfinished source stay readable.
        self.judged(self.record(source_failed=self.solo_test), 1, "FAIL")
        for run in (dict(clean_source(), passed=None, failed=None, selected=None),
                    dict(clean_source(), exit=124, timed_out=True)):
            data = self.record()
            data["sources"][self.solo_test] = run
            self.judged(data, 3, "INCOMPLETE")

    def test_unexpected_errors_are_not_swallowed(self):
        ev = self.evidence(self.record())
        self.assertEqual(self.evaluate(ev)[0], 0)
        # `cells` is how the inventory validation reads the manifest; the
        # others are the evaluation it precedes.
        for name in ("cells", "verdict", "source_outcome", "summary_markdown"):
            with mock.patch.object(m, name, side_effect=RuntimeError("injected")):
                with self.assertRaises(RuntimeError, msg=name):
                    self.evaluate(ev)

    def test_the_usage_example_names_the_repository(self):
        usage = m.__doc__.split("The manifest declares intent")[0]
        self.assertIn("--repo", usage[usage.index("--evaluate"):])
        # The example without it is refused, not evaluated.
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = m.main(["--evaluate", "--candidate", self.sha, "--scenarios", MANIFEST,
                           "--evidence-dir", self.evidence(self.record())])
        self.assertEqual(code, 3)
        self.assertIn("--evaluate needs --repo", out.getvalue())


# ------------------------------------------------ R-1 and O-2

ACCEPTANCE_METRICS = ("cap_req_sends", "cap_req_sends_size_only", "pacing_violations",
                      "request_gaps_ms", "probe_sends", "a_inner_icmp", "u160_carrying_inner",
                      "u160_candidates", "u160_twins_at_b", "u160_assignments",
                      "u160_carrier_times", "classification")


class IncompleteCaptureCounts(unittest.TestCase):
    """R-1: an incomplete capture supplies no capture-derived count at all --
    not the size-only one either -- so both the ordinary and the closed-port
    cell are INCOMPLETE (exit 3), not a fabricated FAIL. Only non-capture
    observations (UAPI status, receivers) are added; no capture-derived
    value such as a_inner_icmp is injected."""

    A = "10.77.0.1"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.paths = [os.path.join(self.tmp.name, n) for n in ("ra.pcap", "a-inner.pcap",
                                                               "b-inner.pcap")]

    def tearDown(self):
        self.tmp.cleanup()

    def judge(self, cell, extra):
        obs = task6_lab.legacy_capture_obs(*self.paths, self.A, float("inf"))
        obs.update(extra)
        rec = evaluate_one(manifest(), "T6-13", "real-" + cell[len("legacy-"):],
                           {"lab": {"legacy_oracle/" + cell: obs}})
        return rec["status"], m.verdict([rec], "linux", {}), obs

    @staticmethod
    def req(ts):
        return (ts, ipv4_udp(160, 51820, 51821))

    def closed(self):
        icmp = inner_ip(120, self.A, 31)
        return ([self.req(t) for t in (0.0, 0.0512, 16.1135, 32.1137)],
                [(0.05105, icmp)], [(0.05136, icmp)])

    def ordinary(self, n=3):
        return ([self.req(t) for t in (0.0, 16.0, 32.0, 48.0)[:n]], [], [])

    def write(self, outer, a, b, ra=None):
        write_pcap(self.paths[0], outer, **(ra or {}))
        write_pcap(self.paths[1], a)
        write_pcap(self.paths[2], b)

    def damages(self, base):
        """The three original damaged fixtures, applied to `base`."""
        def last_byte():
            self.write(*base)
            with open(self.paths[0], "r+b") as f:
                f.truncate(os.path.getsize(self.paths[0]) - 1)

        def last_record():
            outer, a, b = base
            self.write(outer[:-1], a, b, ra={"captured": len(outer)})

        def zero_tunnel():
            self.write(*base)
            open(self.paths[1], "wb").close()
        return (("last payload byte missing", last_byte),
                ("whole last record missing, report unchanged", last_record),
                ("zero-byte A-tunnel capture", zero_tunnel))

    def check_incomplete(self, cell, extra, base, valid):
        for name, damage in self.damages(base):
            damage()
            status, (overall, code), obs = self.judge(cell, extra)
            self.assertEqual((status, overall, code), ("INCOMPLETE", "INCOMPLETE", 3), (name, obs))
            present = [k for k in ACCEPTANCE_METRICS if k in obs]
            self.assertEqual(present, [], (name, present))
            self.assertEqual(obs["classification_state"], "capture_incomplete")
            self.assertTrue(obs["classification_why"], name)
            self.assertIn("untrusted_diagnostics", obs)
            self.write(*base)
            self.assertEqual(self.judge(cell, extra)[0], valid, name)

    def test_closed_port_cell_is_incomplete_not_failed(self):
        cell = "legacy-boringtun-ea0f5f8-preferred-oracle-initiates-closed-port"
        extra = {"capability": "unconfirmed"}
        self.write(*self.closed())
        status, (overall, code), obs = self.judge(cell, extra)
        self.assertEqual((status, code), ("PASS", 0), obs)
        self.check_incomplete(cell, extra, self.closed(), "PASS")

    def test_ordinary_cell_is_incomplete_and_valid_controls_hold(self):
        cell = "legacy-boringtun-ea0f5f8-preferred-oracle-initiates"
        extra = {"capability": "unconfirmed", "a_to_b_delivered": 12, "b_to_a_delivered": 12,
                 "sent_each": 12, "state": "error", "tier": "none", "confirmed_u": "none"}
        self.check_incomplete(cell, extra, self.ordinary(3), "PASS")
        self.check_incomplete(cell, extra, self.ordinary(4), "FAIL")
        # Header-only tunnel captures with zero reports: valid, zero observed.
        self.write(*self.ordinary(3))
        status, _, obs = self.judge(cell, extra)
        self.assertEqual((status, obs["u160_candidates"], obs["cap_req_sends_size_only"]),
                         ("PASS", 0, 3))

    def test_a_proven_failure_stays_a_failure_with_an_incomplete_capture(self):
        cell = "legacy-boringtun-ea0f5f8-preferred-oracle-initiates"
        # B -> A delivery (a receiver's own log) proves the failure.
        extra = {"capability": "unconfirmed", "a_to_b_delivered": 12, "b_to_a_delivered": 5,
                 "sent_each": 12, "state": "error", "tier": "none", "confirmed_u": "none"}
        self.write(*self.ordinary(3))
        open(self.paths[1], "wb").close()
        status, (_, code), obs = self.judge(cell, extra)
        self.assertEqual((status, code), ("FAIL", 1), obs)
        self.assertNotIn("cap_req_sends_size_only", obs)


class RequiredAttempts(unittest.TestCase):
    """O-2: each external-legacy required cell observes the completed
    initial capability cycle and requires exactly three requests."""

    CELLS = ["real-%s-required-%s" % (o, ci)
             for o in ("boringtun-ea0f5f8", "amneziawg-go-v3.1.20260828")
             for ci in ("candidate-initiates", "oracle-initiates")]
    BASE = {"capability": "unconfirmed", "a_to_b_delivered": 0, "b_to_a_delivered": 0,
            "sent_each": 12, "state": "error", "tier": "none", "confirmed_u": "none",
            "probe_sends": 0, "pacing_violations": 0, "classification": "determined",
            "classification_state": "determined"}

    def judge(self, cell, obs):
        r, sub = cell_of(cell)
        src = sub["source"]
        rec = m.evaluate_cell(r, sub, {"lab": {"%s/%s" % (src["scenario"], src["obs_subcase"]): obs}},
                              {})
        return rec["status"], m.verdict([rec], "linux", {})[1]

    def test_exactly_three_requests_in_every_required_cell(self):
        self.assertEqual(len(self.CELLS), 4)
        for cell in self.CELLS:
            sub = cell_of(cell)[1]
            checks = {(c["metric"], c["op"], c.get("value")) for c in sub["metrics"]["checks"]}
            self.assertIn(("cap_req_sends", "==", 3), checks, cell)
            for n, want in ((3, ("PASS", 0)), (4, ("FAIL", 1)), (6, ("FAIL", 1)),
                            (0, ("FAIL", 1))):
                self.assertEqual(self.judge(cell, dict(self.BASE, cap_req_sends=n)), want,
                                 (cell, n))
            for state in ("ambiguous", "capture_incomplete"):
                obs = {k: v for k, v in self.BASE.items()
                       if k not in ("probe_sends", "pacing_violations", "classification")}
                obs["classification_state"] = state
                self.assertEqual(self.judge(cell, obs), ("INCOMPLETE", 3), (cell, state))
            # Restoration.
            self.assertEqual(self.judge(cell, dict(self.BASE, cap_req_sends=3)), ("PASS", 0))

    def test_blocking_probe_and_pacing_checks_remain(self):
        for cell in self.CELLS:
            for bad in ({"probe_sends": 1}, {"a_to_b_delivered": 1}, {"b_to_a_delivered": 1},
                        {"pacing_violations": 1}):
                obs = dict(self.BASE, cap_req_sends=3, **bad)
                self.assertEqual(self.judge(cell, obs)[0], "FAIL", (cell, bad))


def cell_of(sub_id):
    for r, s in m.cells(manifest()):
        if s["id"] == sub_id and r["id"] == "T6-13":
            return r, s
    raise KeyError(sub_id)


MATRIX_SH = os.path.join(HERE, "pmtu", "task6_matrix.sh")
# The wrapper's own snapshot and verdict functions, run as they are.
SHELL_FUNCS = ('eval "$(sed -n "/^uapi_state() {/,/^}/p;/^host_verdict() {/,/^}/p" "$1")"; '
               'shift; ')

# A stand-in retained suite for the isolation fixture: it names a network
# namespace, starts a daemon that publishes a UAPI-like socket and its alias
# under /run, talks to it through the alias, and then ends as asked.
FAKE_SUITE = r"""
import os, socket, subprocess, sys, time
mode, token, out = sys.argv[1], sys.argv[2], sys.argv[3]
ns = "t6fx" + token[:8]
subprocess.run(["ip", "netns", "add", ns], check=True)
sock = "/run/wireguard/%s.sock" % ns
DAEMON = (
    "import os, socket, sys\n"
    "for d in ('/run/wireguard', '/run/amneziawg'):\n"
    "    os.makedirs(d, exist_ok=True)  # as the real daemons create them\n"
    "srv = socket.socket(socket.AF_UNIX); srv.bind(sys.argv[1]); srv.listen(4)\n"
    "os.symlink(sys.argv[1], '/run/amneziawg/' + os.path.basename(sys.argv[1]))\n"
    "while True:\n"
    "    c, _ = srv.accept(); c.sendall(c.recv(64).upper()); c.close()\n")
daemon = subprocess.Popen([sys.executable, "-c", DAEMON, sock, "daemon-" + token])
for _ in range(200):
    if os.path.lexists("/var/run/amneziawg/%s.sock" % ns):
        break
    time.sleep(0.05)
c = socket.socket(socket.AF_UNIX)
c.connect("/var/run/amneziawg/%s.sock" % ns)
c.sendall(b"ping " + token.encode())
reply = c.recv(64)
c.close()
with open(out, "w") as f:
    f.write(reply.decode())
if mode == "interrupt":
    time.sleep(600)
subprocess.run(["ip", "netns", "del", ns], check=True)
sys.exit(1 if mode == "fail" else 0)
"""

# Runs as root in its own mount namespace, whose private /run stands in for
# the host's: it is populated (or not), snapshotted with the wrapper's own
# function, and every launch mode of the fake suite is checked against it.
ISOLATION_DRIVER = r"""
import json, os, secrets, socket, subprocess, sys, time, types
pmtu, root = sys.argv[1], sys.argv[2]
sys.path.insert(0, pmtu)
import task6_lab
subprocess.run(["mount", "-t", "tmpfs", "t6fixture", task6_lab.RUN_DIR], check=True)
fake = os.path.join(root, "fake_suite.py")
snapshot = ('eval "$(sed -n "/^uapi_state() {/,/^}/p" "$1")"; '
            'uapi_state /var/run/wireguard /var/run/amneziawg /var/run/netns')


def snap():
    return subprocess.run(["bash", "-c", snapshot, "_", os.path.join(pmtu, "task6_matrix.sh")],
                          capture_output=True, text=True, check=True).stdout


def alive(token):
    return subprocess.run(["pgrep", "-f", token], capture_output=True).returncode == 0


def settle(token):
    for _ in range(100):
        if not alive(token):
            return True
        time.sleep(0.05)
    return False


results = []
keep = []
for initial in ("absent", "populated"):
    for d in os.listdir(task6_lab.RUN_DIR):
        subprocess.run(["rm", "-rf", "--one-file-system", os.path.join(task6_lab.RUN_DIR, d)])
    if initial == "populated":
        for d in task6_lab.UAPI_SUBDIRS:
            os.mkdir(os.path.join(task6_lab.RUN_DIR, d))
        unrelated = socket.socket(socket.AF_UNIX)
        unrelated.bind(os.path.join(task6_lab.RUN_DIR, "wireguard", "unrelated.sock"))
        keep.append(unrelated)
        os.symlink(os.path.join(task6_lab.RUN_DIR, "wireguard", "unrelated.sock"),
                   os.path.join(task6_lab.RUN_DIR, "amneziawg", "unrelated.sock"))
        os.symlink("/nonexistent/t6fx.sock",
                   os.path.join(task6_lab.RUN_DIR, "wireguard", "dangling.sock"))
    for mode in ("ok", "fail", "interrupt", "unwrapped"):
        ev = os.path.join(root, "ev-%s-%s" % (initial, mode))
        os.mkdir(ev)
        lab = task6_lab.Lab(ev, root, types.SimpleNamespace(tag="t6fx" + mode[:3]))
        token = secrets.token_hex(8)
        out = os.path.join(ev, "reply.txt")
        before = snap()
        cmd = [sys.executable, "-I", fake, mode if mode != "unwrapped" else "ok", token, out]
        own = None
        if mode != "unwrapped":
            own = lab.uapi_dir()
            cmd = task6_lab.private_run(own) + cmd
        if mode == "interrupt":
            p = subprocess.Popen(cmd)
            for _ in range(400):
                if os.path.exists(out):
                    break
                time.sleep(0.05)
            p.kill()
            code = p.wait()
        else:
            code = subprocess.run(cmd).returncode
        reply = open(out).read() if os.path.exists(out) else None
        gone = settle(token)
        if not gone:
            subprocess.run(["pkill", "-9", "-f", token])
        published = sorted(os.listdir(os.path.join(own, "wireguard"))) if own else None
        after = snap()
        lab.cleanup()
        log = os.path.join(ev, "uapi-cleanup.txt")
        cleanup = open(log).read() if os.path.exists(log) else ""
        results.append({"initial": initial, "mode": mode, "exit": code, "reply": reply,
                        "daemons_gone": gone, "published": published,
                        "own_removed": own is not None and not os.path.lexists(own),
                        "cleanup": cleanup, "before": before, "after": after})
print(json.dumps(results))
"""


class RetainedSuiteIsolation(unittest.TestCase):
    """R5 follow-up: the retained suites publish their UAPI sockets only in
    the run's own directory, and the wrapper's snapshot compares the host
    UAPI directories' own nodes, so an absent directory that appears, or a
    directory replaced, makes the run INCOMPLETE (exit 3)."""

    def shell(self, snippet, *args):
        bash = shutil.which("bash")
        if bash is None or not sys.platform.startswith("linux"):
            self.skipTest("the wrapper's shell functions are checked on Linux")
        return subprocess.run([bash, "-c", SHELL_FUNCS + snippet, "_", MATRIX_SH, *args],
                              capture_output=True, text=True, timeout=30)

    def state(self, *dirs):
        p = self.shell('uapi_state "$@"', *dirs)
        self.assertEqual(p.returncode, 0, p.stderr)
        return p.stdout

    def verdict(self, d, before, after):
        a, b = os.path.join(d, "before.txt"), os.path.join(d, "after.txt")
        for path, text in ((a, before), (b, after)):
            with open(path, "w") as f:
                f.write(text)
        return self.shell('host_verdict "$@"', a, b, os.path.join(d, "diff.txt")).returncode

    def test_snapshot_compares_the_directory_nodes(self):
        with tempfile.TemporaryDirectory() as d:
            fx = os.path.join(d, "fx")
            os.mkdir(fx)
            wg, awg = os.path.join(fx, "wireguard"), os.path.join(fx, "amneziawg")
            absent = self.state(wg, awg)
            self.assertIn("node %s absent" % wg, absent)
            self.assertEqual(self.verdict(d, absent, self.state(wg, awg)), 0, "unchanged")
            os.mkdir(awg)
            self.assertEqual(self.verdict(d, absent, self.state(wg, awg)), 3,
                             "an absent directory that appears, even empty, is a change")
            os.rmdir(awg)
            # Initially populated: an unrelated socket, its alias, a dangling
            # alias.
            os.mkdir(wg)
            os.mkdir(awg)
            unrelated = socket.socket(socket.AF_UNIX)
            self.addCleanup(unrelated.close)
            unrelated.bind(os.path.join(wg, "unrelated.sock"))
            os.symlink(os.path.join(wg, "unrelated.sock"), os.path.join(awg, "unrelated.sock"))
            os.symlink(os.path.join(d, "nowhere.sock"), os.path.join(wg, "dangling.sock"))
            populated = self.state(wg, awg)
            self.assertIn("dangling.sock l", populated)
            self.assertIn(os.path.join(d, "nowhere.sock"), populated)
            # Routine access changes no field the snapshot records.
            os.listdir(wg)
            for path in (wg, awg, os.path.join(wg, "unrelated.sock")):
                os.utime(path, (12345, 12345), follow_symlinks=False)
            self.assertEqual(self.verdict(d, populated, self.state(wg, awg)), 0, "access")
            # An alias retargeted.
            os.remove(os.path.join(wg, "dangling.sock"))
            os.symlink(os.path.join(d, "elsewhere.sock"), os.path.join(wg, "dangling.sock"))
            retargeted = self.state(wg, awg)
            self.assertEqual(self.verdict(d, populated, retargeted), 3, "alias retargeted")
            # The directory replaced by another with the same entries (the
            # old one kept alive, so the new one cannot reuse its inode).
            os.rename(awg, awg + ".old")
            os.mkdir(awg)
            os.symlink(os.path.join(wg, "unrelated.sock"), os.path.join(awg, "unrelated.sock"))
            self.assertEqual(self.verdict(d, retargeted, self.state(wg, awg)), 3, "replaced")
            # The directory replaced by a link to one.
            shutil.rmtree(awg)
            os.symlink(awg + ".old", awg)
            linked = self.state(wg, awg)
            self.assertIn("node %s link" % awg, linked)
            self.assertEqual(self.verdict(d, retargeted, linked), 3, "now a link")

    def scripted_lab(self, d, go):
        oracle = os.path.join(d, "amneziawg-go")
        with open(oracle, "wb") as f:
            f.write(b"oracle")
        lab = task6_lab.Lab(d, d, SimpleNamespace(
            tag="t6unit9", repo=d, candidate="0" * 40, work_dir=d,
            awg_go=oracle, awg31_go=oracle))
        lab.cli = os.path.join(d, "boringtun-cli")
        calls = []

        def run(cmd, **kw):
            calls.append(list(cmd))
            if cmd[:2] == ["stat", "-f"]:
                return mock.Mock(stdout="ext2/ext3\n", returncode=0)
            return mock.Mock(stdout="path oracle\n", stderr="", returncode=0)

        real_which = shutil.which

        def which(name, *a, **kw):
            if name == "go":
                return "/usr/local/go/bin/go" if go else None
            return real_which(name, *a, **kw)

        return lab, calls, run, mock.patch.object(task6_lab.shutil, "which", which)

    def test_retained_uapi_suites_run_in_the_private_namespace(self):
        scripts = {"awg_go_interop": "awg-go-interop.sh", "hp_interop": "hp-interop.py",
                   "awg31_interop": "awg31-interop.sh",
                   "task4_socket_smoke": "task4_socket_smoke.sh",
                   "task5_ffi_conformance": "task5_ffi_conformance.sh"}
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(task6_lab.tempfile, "tempdir", d):
            lab, calls, run, which = self.scripted_lab(d, go=True)
            with which, mock.patch.object(task6_lab.subprocess, "run", run):
                out = lab.run_scripts(sorted(scripts))
            prefix = task6_lab.private_run(lab.uapi_dir())
            self.assertEqual(prefix[:7], ["unshare", "--mount", "--pid", "--fork",
                                          "--kill-child", "--mount-proc", "--propagation"])
            launched = {}
            for c in calls:
                for name, script in scripts.items():
                    if any(a.endswith(script) for a in c):
                        launched[name] = c
            self.assertEqual(sorted(launched), sorted(scripts))
            for name in ("awg_go_interop", "hp_interop", "awg31_interop"):
                self.assertEqual(launched[name][:len(prefix)], prefix, name)
                self.assertEqual(out[name]["isolation"], "private_run", name)
            for name in ("task4_socket_smoke", "task5_ffi_conformance"):
                self.assertEqual(launched[name][0], "bash", name)
                self.assertIsNone(out[name]["isolation"], name)
            self.assertEqual(sum(c[:3] == ["/usr/local/go/bin/go", "version", "-m"]
                                 for c in calls), 2, "provenance recorded once per oracle")

    def test_missing_go_is_incomplete_only_for_oracle_work(self):
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(task6_lab.tempfile, "tempdir", d):
            lab, calls, run, which = self.scripted_lab(d, go=False)
            with which, mock.patch.object(task6_lab.subprocess, "run", run):
                out = lab.run_scripts(["awg_go_interop", "awg31_interop", "hp_interop",
                                       "task4_socket_smoke"])
            for name in ("awg_go_interop", "awg31_interop", "hp_interop"):
                self.assertIn("go is not on PATH", out[name]["incomplete"], name)
            self.assertEqual(out["task4_socket_smoke"]["exit"], 0, "needs no Go")
            self.assertFalse(any("version" in c for c in calls))
            ran = []

            def legacy_oracle(*args):
                ran.append(args)
                return ("legacy-%s-%s-%s" % (args[0], args[1], len(ran)), {"ok": True})

            def converge(*args):
                ran.append(args)
                return ("converge-%s" % len(ran), {"ok": True})

            lab.build = lambda: None
            lab.legacy_oracle = legacy_oracle
            lab.converge = converge
            with which:
                res = lab.run_scenarios(["legacy_oracle"])
            missing = sorted(k for k, v in res.items() if "incomplete" in v)
            self.assertEqual(len(missing), 8, res)
            self.assertTrue(all("amneziawg-go" in k for k in missing), missing)
            self.assertTrue(all("go is not on PATH" in res[k]["incomplete"] for k in missing))
            self.assertEqual(len(ran), 9, "every boringtun oracle cell still runs")
            self.assertTrue(all(a[0] == "boringtun-ea0f5f8" for a in ran), ran)
            asked = []
            with mock.patch.object(lab, "oracle_provenance", lambda key: asked.append(key)):
                lab.run_scenarios(["converge"])
            self.assertEqual(asked, [], "no oracle, no Go")

    def test_private_run_leaves_host_uapi_untouched(self):
        """Prevention, as root in a disposable fixture: a private /run stands
        in for the host's, initially absent and initially populated (an
        unrelated socket, its alias, a dangling alias). The fake suite's
        daemon publishes and answers through its private socket. After a
        successful, a failed and an interrupted launch the stand-in host is
        unchanged, every daemon is gone, the run's own directory held the
        socket and is the only thing cleanup removes. An unwrapped launch,
        the control, changes the stand-in host, and the wrapper's verdict
        for it is 3."""
        if not sys.platform.startswith("linux") or os.geteuid() != 0 \
                or shutil.which("unshare") is None or shutil.which("ip") is None:
            self.skipTest("needs root, unshare and ip on Linux (the approved lab)")
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "fake_suite.py"), "w") as f:
                f.write(FAKE_SUITE)
            with open(os.path.join(d, "driver.py"), "w") as f:
                f.write(ISOLATION_DRIVER)
            p = subprocess.run(["unshare", "--mount", "--propagation", "private", "--",
                                sys.executable, "-I", "-B", os.path.join(d, "driver.py"),
                                os.path.join(HERE, "pmtu"), d],
                               capture_output=True, text=True, timeout=300)
            self.assertEqual(p.returncode, 0, p.stderr[-3000:])
            results = json.loads(p.stdout.strip().splitlines()[-1])
            self.assertEqual(len(results), 8)
            for r in results:
                label = "%s/%s" % (r["initial"], r["mode"])
                self.assertTrue(r["reply"] and r["reply"].startswith("PING "), label)
                if r["mode"] == "unwrapped":
                    # Without the wrapper the stand-in host changes, the
                    # verdict is 3, and the daemon outlives its suite (the
                    # driver kills it).
                    self.assertNotEqual(r["before"], r["after"], label)
                    self.assertEqual(self.verdict(d, r["before"], r["after"]), 3, label)
                    self.assertFalse(r["daemons_gone"], label)
                    continue
                self.assertTrue(r["daemons_gone"], label)
                self.assertEqual(r["exit"], {"ok": 0, "fail": 1, "interrupt": -9}[r["mode"]],
                                 label)
                self.assertEqual(r["before"], r["after"], label)
                self.assertEqual(self.verdict(d, r["before"], r["after"]), 0, label)
                self.assertTrue(any(n.startswith("t6fx") for n in r["published"]), label)
                self.assertTrue(r["own_removed"], label)
                self.assertEqual(r["cleanup"].count(" removed"), 1, label)
                if r["initial"] == "populated":
                    self.assertIn("unrelated.sock s", r["after"], label)
                    self.assertIn("dangling.sock l", r["after"], label)


class NestedSuites(unittest.TestCase):
    """T6-H4: nested suites run on ext4 work storage; evidence is copied."""

    def test_refused_nested_suite_is_incomplete_not_failed(self):
        man = manifest()
        for r, sub in m.cells(man):
            if sub["source"]["kind"] == "lab_script" and \
                    sub["source"]["script"] == "task5_ffi_conformance":
                break
        ctx = {"scripts": {"task5_ffi_conformance": {"incomplete": "work dir is 'v9fs'"}}}
        rec = evaluate_one(man, r["id"], sub["id"], ctx)
        self.assertEqual(rec["status"], "INCOMPLETE")

    def test_evidence_copy_keeps_everything_but_build_trees(self):
        with tempfile.TemporaryDirectory() as src, tempfile.TemporaryDirectory() as dst:
            os.makedirs(os.path.join(src, "target", "debug"))
            with open(os.path.join(src, "target", "debug", "lib.so"), "wb") as f:
                f.write(b"x" * 10)
            os.makedirs(os.path.join(src, "pcaps"))
            for rel in ("meta.json", "run.log", os.path.join("pcaps", "a.pcap")):
                with open(os.path.join(src, rel), "w") as f:
                    f.write(rel)
            out = task6_lab.copy_evidence(src, os.path.join(dst, "copy"))
            self.assertEqual(out["files"], 3)
            self.assertEqual(out["skipped"], ["target"])
            with open(os.path.join(dst, "copy", "copied-manifest.json")) as f:
                meta = json.load(f)
            self.assertEqual(sorted(meta["files"]),
                             sorted(["meta.json", "run.log", os.path.join("pcaps", "a.pcap")]))
            self.assertFalse(os.path.exists(os.path.join(dst, "copy", "target")))


class Builds(unittest.TestCase):
    """T6-H1: native-clock sources run from a binary without mock-instant."""

    def test_native_lifecycle_cell_names_the_native_build(self):
        man = manifest()
        src = cell(man, "T6-18", "native-fixture-lifecycle")[1]["source"]
        self.assertEqual(src.get("build"), "native")
        self.assertNotIn("mock-instant", m.BUILDS["native"])
        self.assertIn("mock-instant", m.BUILDS["mock"])

    def test_every_other_cargo_source_uses_the_mock_build(self):
        for r in manifest()["rows"]:
            for sub in r["subcases"]:
                src = sub["source"]
                if src["kind"] in ("cargo_test", "cargo_test_existing") and \
                        src["test"] != "task6_native_fixture_lifecycle":
                    self.assertEqual(m.source_build(src), "mock", sub["id"])

    def test_unknown_build_is_invalid(self):
        man = manifest()
        cell(man, "T6-18", "native-fixture-lifecycle")[1]["source"]["build"] = "release"
        self.assertTrue(any("unknown build" in e for e in m.validate(man)))


class FailClosed(unittest.TestCase):
    """T6-H6/H5: a source failure or ambiguous evidence never passes."""

    CELL = ("T6-01", "ipv4-shared-1420")

    def run_record(self, obs, passed=1, failed=0, exit_code=0, selected=1, timed_out=False):
        return {"obs": obs, "passed": passed, "failed": failed, "exit": exit_code,
                "selected": selected, "summaries": 1, "timed_out": timed_out}

    def judge(self, record, cell=CELL, test="task6_mtu_matrix"):
        man = manifest()
        ctx = {"cargo": {test: record}}
        rec = evaluate_one(man, cell[0], cell[1], ctx)
        return rec, m.verdict([rec], "linux", ctx["cargo"])

    def test_control_passes(self):
        rec, v = self.judge(self.run_record([GOOD_01]))
        self.assertEqual((rec["status"], v), ("PASS", ("PASS", 0)))

    def test_failed_source_after_good_observation_fails(self):
        rec, v = self.judge(self.run_record([GOOD_01], passed=0, failed=1, exit_code=101))
        self.assertEqual(rec["status"], "FAIL")
        self.assertEqual(rec["observation_checks"], "PASS", "the measurement is kept, not trusted")
        self.assertEqual(v, ("FAIL", 1))

    def test_timeout_or_nonzero_exit_after_a_pass_record_is_incomplete(self):
        for kwargs in ({"exit_code": 124, "timed_out": True}, {"exit_code": 1}, {"exit_code": -9}):
            rec, v = self.judge(self.run_record([GOOD_01], **kwargs))
            self.assertEqual(rec["status"], "INCOMPLETE", kwargs)
            self.assertEqual(v, ("INCOMPLETE", 3), kwargs)

    def test_duplicates_are_refused_in_either_order(self):
        bad = dict(GOOD_01, confirmed_u=2000)
        for obs in ([GOOD_01, bad], [bad, GOOD_01], [GOOD_01, dict(GOOD_01)]):
            rec, v = self.judge(self.run_record(obs))
            self.assertEqual(rec["status"], "INCOMPLETE", obs)
            self.assertIn("duplicate", rec["reason"])
            self.assertEqual(v, ("INCOMPLETE", 3))

    def test_missing_completion_and_zero_selection_are_incomplete(self):
        for record in (self.run_record([GOOD_01], passed=None, failed=None),
                       self.run_record([], passed=0, failed=0, selected=0),
                       self.run_record([GOOD_01], passed=2, failed=0, selected=2),
                       {"missing": "selected 0 tests named task6_mtu_matrix"}):
            rec, v = self.judge(record)
            self.assertEqual(rec["status"], "INCOMPLETE", record)
            self.assertEqual(v[1], 3)

    def test_all_observations_then_a_failing_final_invariant_fails_every_cell(self):
        man = manifest()
        obs = []
        for _, s in m.cells(man):
            src = s["source"]
            if src.get("test") == "task6_mtu_matrix":
                o = {"row": src["obs_row"], "subcase": src["obs_subcase"]}
                o.update({k: 0 for k in s["metrics"]["required"]})
                obs.append(o)
        ctx = {"cargo": {"task6_mtu_matrix": self.run_record(obs, passed=0, failed=1, exit_code=101)}}
        recs = [m.evaluate_cell(r, s, ctx, {}) for r, s in m.cells(man)
                if s["source"].get("test") == "task6_mtu_matrix"]
        self.assertTrue(recs)
        self.assertTrue(all(r["status"] == "FAIL" for r in recs))
        self.assertEqual(m.verdict(recs, "linux", ctx["cargo"]), ("FAIL", 1))

    def test_a_failed_mandatory_source_fails_the_run_even_if_cells_say_pass(self):
        rec, _ = self.judge(self.run_record([GOOD_01]))
        sources = {"task6_mtu_matrix": self.run_record([GOOD_01], passed=0, failed=1, exit_code=101)}
        self.assertEqual(m.verdict([rec], "linux", sources), ("FAIL", 1))

    def test_evaluate_cli_rechecks_recorded_sources(self):
        # A recorded failed source still fails a re-evaluation that is
        # correctly bound to the candidate's bytes (see QualificationIdentity).
        rec, _ = self.judge(self.run_record([GOOD_01]))
        with tempfile.TemporaryDirectory() as d:
            repo, sha, tree = candidate_repo(d, os.path.dirname(m.__file__))
            meta = bound_meta(m, repo, sha, tree, MANIFEST)
            ev = os.path.join(d, "ev")
            os.makedirs(ev)
            # A complete record, so that the failed source is the only
            # thing that keeps it from qualifying.
            with open(os.path.join(ev, "results.json"), "w") as f:
                json.dump(full_record(meta, replace=[rec], sources={
                    "task6_mtu_matrix": self.run_record(
                        [GOOD_01], passed=0, failed=1, exit_code=101)}), f)
            write_cleanup(ev, matrix_exit=1)
            with contextlib.redirect_stdout(io.StringIO()):
                code = m.main(["--evaluate", "--scenarios", MANIFEST, "--evidence-dir", ev,
                               "--candidate", sha, "--repo", repo])
            with open(os.path.join(ev, "results.json"), "w") as f:
                json.dump(full_record(meta, replace=[rec]), f)
            write_cleanup(ev)
            with contextlib.redirect_stdout(io.StringIO()):
                control = m.main(["--evaluate", "--scenarios", MANIFEST, "--evidence-dir", ev,
                                  "--candidate", sha, "--repo", repo])
        self.assertEqual(code, 1)
        self.assertEqual(control, 0, "the same record with a clean source qualifies")

    def test_libtest_summary_parsing_is_strict(self):
        r = m.parse_test_output("running 0 tests\n\ntest result: ok. 0 passed; 0 failed; 0 ignored")
        self.assertEqual((r["selected"], r["passed"]), (0, 0))
        r = m.parse_test_output("test result: ok. 1 passed; 0 failed\ntest result: ok. 1 passed; 0 failed")
        self.assertIsNone(r["passed"], "two summaries are not one complete run")

    def test_name_resolution(self):
        listing = ("a::b::task6_x: test\nffi::pmtu_tests::independent_v6::y: test\n"
                   "c::task6_dup: test\nd::task6_dup: test\ne::z: test (ignored)\nf::bench: benchmark\n")
        present = m.list_tests(listing)
        self.assertIn("e::z", present)
        self.assertNotIn("f::bench", present)
        resolved, errors = m.resolve_names(present, [
            "task6_x", "ffi::pmtu_tests::independent_v6::y", "ffi::pmtu_tests::y", "task6_dup",
            "task6_none"])
        self.assertEqual(resolved, {"task6_x": "a::b::task6_x",
                                    "ffi::pmtu_tests::independent_v6::y":
                                        "ffi::pmtu_tests::independent_v6::y"})
        self.assertEqual(sorted(errors), ["ffi::pmtu_tests::y", "task6_dup", "task6_none"],
                         "a full path never matches by suffix; ambiguity and absence fail")
