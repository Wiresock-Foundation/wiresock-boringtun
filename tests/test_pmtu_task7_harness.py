# Copyright (c) 2026 Vadim Smirnov (doing business as WireSock). All rights reserved.
# SPDX-License-Identifier: BSD-3-Clause
"""Unit tests of the DPLPMTUD stage 7.L harness (no network, no root).

    python3 -B -m unittest discover -s tests -p 'test_pmtu_task7_harness.py'
"""

import contextlib
import copy
import hashlib
import io
import json
import os
import shutil
import socket
import struct
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
PMTU = os.path.join(HERE, "pmtu")
sys.path.insert(0, PMTU)
import task7_errqueue_probe as probe  # noqa: E402
import task7_lab as lab  # noqa: E402
import task7_matrix as matrix  # noqa: E402

MANIFEST = os.path.join(PMTU, "task7_scenarios.json")
CANDIDATE = "c" * 40


def manifest():
    return matrix.load(MANIFEST)


def set_path(obj, path, value):
    parts = path.split(".")
    cur = obj
    i = 0
    # Keys may contain dots only inside named-test names, which this
    # synthetic builder never needs to create below the top level.
    while i < len(parts) - 1:
        cur = cur.setdefault(parts[i], {})
        i += 1
    cur[parts[-1]] = value


def satisfying(cell):
    """A synthetic observation meeting every check of `cell`."""
    constraints = {}
    for ch in cell["checks"]:
        constraints.setdefault(ch["metric"], []).append(ch)
    obs = {}
    refs = {}
    for metric, chs in constraints.items():
        eq = [c for c in chs if c["op"] == "==" and "value" in c]
        refd = [c for c in chs if "ref" in c]
        contains = [c for c in chs if c["op"] == "contains"]
        if eq:
            value = eq[0]["value"]
        elif refd:
            value = 7
            refs[refd[0]["ref"]] = 7
        elif contains:
            value = [c["value"] for c in contains]
        else:
            lo = [c["value"] for c in chs if c["op"] in (">=", ">")]
            hi = [c["value"] for c in chs if c["op"] in ("<=", "<")]
            value = max(lo) + (1 if any(c["op"] == ">" for c in chs) else 0) if lo else min(hi)
        set_path(obs, metric, value)
    for ref, v in refs.items():
        set_path(obs, ref, v)
    return obs


def passing_inputs(m):
    cells = {c["id"]: satisfying(c) for c in m["cells"]
             if c["method"] != "fault_injected_and_real_kernel_probe"}
    pre = [c for c in m["cells"] if c["method"] == "fault_injected_and_real_kernel_probe"][0]
    probe_answers = {q: {"status": "ANSWERED"} for q in m["probe"]["questions"]}
    sat = satisfying(pre)
    probe_answers["Q-L4"].update(sat["probe"]["Q-L4"])
    named = {n: "passed" for n in m["named_tests"]["names"]}
    return cells, probe_answers, named


def sha(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


class Recorded:
    """A complete synthetic recorded run on disk, as the wrapper leaves it."""

    def __init__(self, test):
        self.dir = tempfile.mkdtemp(prefix="t7h-")
        test.addCleanup(shutil.rmtree, self.dir, True)
        m = manifest()
        cells, answers, named = passing_inputs(m)
        identity = {n: {"running_sha256": "a" * 64, "candidate_sha256": "a" * 64}
                    for n in matrix.IDENTITY_FILES}
        res = matrix.evaluate(m, cells, answers, named)
        res["meta"] = {"candidate": CANDIDATE, "identity": identity}
        self.write("results.json", res)
        self.write("lab-observations.json", cells)
        os.makedirs(os.path.join(self.dir, "probe"))
        self.write("probe/answers.json", answers)
        log = "".join("test %s ... ok\n" % n for n in m["named_tests"]["names"])
        with open(os.path.join(self.dir, "named-tests.log"), "w") as f:
            f.write(log)
        for n in ("host-state-before.txt", "host-state-after.txt"):
            with open(os.path.join(self.dir, n), "w") as f:
                f.write("same host\n")
        self.seal(0, 0)

    def path(self, name):
        return os.path.join(self.dir, name)

    def write(self, name, obj):
        with open(self.path(name), "w") as f:
            json.dump(obj, f, indent=1, sort_keys=True)

    def read(self, name):
        with open(self.path(name)) as f:
            return json.load(f)

    def seal(self, matrix_exit, harness_exit):
        rec = {"schema": 1, "completed": True, "host_state": "unchanged",
               "matrix_exit": matrix_exit, "harness_exit": harness_exit,
               "results_sha256": sha(self.path("results.json")),
               "before_sha256": sha(self.path("host-state-before.txt")),
               "after_sha256": sha(self.path("host-state-after.txt"))}
        self.write(matrix.CLEANUP_RECORD, rec)

    def evaluate(self, candidate=CANDIDATE):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = matrix.main(["--evaluate", "--scenarios", MANIFEST, "--candidate", candidate,
                                "--repo", self.dir, "--evidence-dir", self.dir])
        return code, out.getvalue()


class ManifestTests(unittest.TestCase):
    def test_committed_manifest_is_valid(self):
        self.assertEqual(matrix.validate(manifest()), [])

    def test_mandatory_ids_are_exactly_the_stage_cells(self):
        ids = [c["id"] for c in manifest()["cells"]]
        self.assertEqual(sorted(ids), sorted(matrix.MANDATORY_CELLS + matrix.REGRESSION_CELLS))
        self.assertEqual(len(matrix.MANDATORY_CELLS), 9)

    def test_outcome_keys_are_refused(self):
        for key in matrix.FORBIDDEN_KEYS:
            m = manifest()
            m["cells"][0][key] = "PASS"
            self.assertTrue(any("outcome key" in e for e in matrix.validate(m)), key)

    def test_missing_cell_is_refused(self):
        m = manifest()
        m["cells"] = [c for c in m["cells"] if c["id"] != "t7-l-spoof-offpath-rejected"]
        self.assertIn("mandatory cell t7-l-spoof-offpath-rejected is missing", matrix.validate(m))

    def test_duplicate_bad_op_and_partial_sources_are_refused(self):
        m = manifest()
        m["cells"].append(copy.deepcopy(m["cells"][0]))
        self.assertTrue(any("duplicate" in e for e in matrix.validate(m)))
        m = manifest()
        m["cells"][0]["checks"][0]["op"] = "~="
        self.assertTrue(any("unknown op" in e for e in matrix.validate(m)))
        m = manifest()
        m["cells"][0]["observations"] = ["status"]
        self.assertTrue(any("status, capture and application" in e for e in matrix.validate(m)))
        m = manifest()
        m["cells"][1]["mandatory"] = False
        self.assertTrue(any("mandatory" in e for e in matrix.validate(m)))

    def test_probe_questions_and_names_are_required(self):
        m = manifest()
        m["probe"]["questions"] = matrix.QUESTIONS[:-1]
        self.assertTrue(matrix.validate(m))
        m = manifest()
        m["named_tests"]["names"].append(m["named_tests"]["names"][0])
        self.assertTrue(matrix.validate(m))

    def test_validate_cli_exits(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(matrix.main(["--validate", "--scenarios", MANIFEST]), 0)
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        bad = os.path.join(d, "m.json")
        m = manifest()
        m["verdict"] = "PASS"
        with open(bad, "w") as f:
            json.dump(m, f)
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(matrix.main(["--validate", "--scenarios", bad]), 3)


class EvaluationTests(unittest.TestCase):
    def test_lookup_handles_harness_names_and_digit_keys(self):
        obs = {"named": {"device::pmtu_tests::x": "passed"},
               "probe": {"Q-L4": {"rows": {"4": {"preempted_send": 90}}}}}
        self.assertEqual(matrix.lookup(obs, "named.device::pmtu_tests::x"), "passed")
        self.assertEqual(matrix.lookup(obs, "probe.Q-L4.rows.4.preempted_send"), 90)
        self.assertIs(matrix.lookup(obs, "probe.Q-L5.status"), matrix.MISSING)

    def test_cell_pass_fail_incomplete_unavailable(self):
        m = manifest()
        cell = m["cells"][0]
        obs = satisfying(cell)
        self.assertEqual(matrix.evaluate_cell(cell, obs)[0], "PASS")
        bad = copy.deepcopy(obs)
        bad["hard_max_probes"] = 3
        self.assertEqual(matrix.evaluate_cell(cell, bad)[0], "FAIL")
        gone = copy.deepcopy(obs)
        del gone["icmp_to_a"]
        self.assertEqual(matrix.evaluate_cell(cell, gone)[0], "INCOMPLETE")
        self.assertEqual(matrix.evaluate_cell(cell, None)[0], "INCOMPLETE")
        self.assertEqual(matrix.evaluate_cell(cell, {"incomplete": "x"})[0], "INCOMPLETE")
        self.assertEqual(matrix.evaluate_cell(cell, {"unavailable": "x"})[0], "INCOMPLETE")
        minq = [c for c in m["cells"] if c["id"] == "t7-l-ptb-min-quote-flow-only"][0]
        self.assertEqual(matrix.evaluate_cell(minq, {"unavailable": "x"})[0], "UNAVAILABLE")

    def test_null_and_reference_checks(self):
        cell = [c for c in manifest()["cells"] if c["id"] == "t7-l-spoof-offpath-rejected"][0]
        obs = satisfying(cell)
        self.assertEqual(matrix.evaluate_cell(cell, obs)[0], "PASS")
        obs["after"]["confirmed_u"] = 1200
        self.assertEqual(matrix.evaluate_cell(cell, obs)[0], "FAIL")
        obs = satisfying(cell)
        obs["after"]["search_bound_u"] = 1096
        self.assertEqual(matrix.evaluate_cell(cell, obs)[0], "FAIL")

    def test_overall_exit_codes(self):
        m = manifest()
        cells, answers, named = passing_inputs(m)
        self.assertEqual(matrix.evaluate(m, cells, answers, named)["exit"], 0)
        failed = dict(named)
        failed[m["named_tests"]["names"][0]] = "failed"
        self.assertEqual(matrix.evaluate(m, cells, answers, failed)["exit"], 1)
        unresolved = copy.deepcopy(answers)
        unresolved["Q-L8"]["status"] = "UNRESOLVED"
        self.assertEqual(matrix.evaluate(m, cells, unresolved, named)["exit"], 1)
        partial = dict(cells)
        partial.pop("t7-l-stale-cache-after-ptb")
        self.assertEqual(matrix.evaluate(m, partial, answers, named)["exit"], 3)
        self.assertEqual(matrix.evaluate(m, cells, answers, {})["exit"], 3)

    def test_parse_named_counts_only_listed_names(self):
        text = "test a::b ... ok\ntest a::c ... FAILED\ntest a::d ... ok\n"
        self.assertEqual(matrix.parse_named(text, {"a::b", "a::c"}),
                         {"a::b": "passed", "a::c": "failed"})


class OmissionRestorationTests(unittest.TestCase):
    """Each omission of mandatory evidence makes the offline verdict
    non-zero; restoring exactly what was removed gives 0 again."""

    def roundtrip(self, damage):
        rec = Recorded(self)
        self.assertEqual(rec.evaluate()[0], 0)
        saved = {}
        for name in os.listdir(rec.dir):
            p = rec.path(name)
            if os.path.isfile(p):
                with open(p, "rb") as f:
                    saved[name] = f.read()
        with open(rec.path("probe/answers.json"), "rb") as f:
            saved["probe/answers.json"] = f.read()
        damage(rec)
        code, out = rec.evaluate()
        self.assertNotEqual(code, 0, out)
        for name, data in saved.items():
            with open(rec.path(name), "wb") as f:
                f.write(data)
        for name in os.listdir(rec.dir):
            if os.path.isfile(rec.path(name)) and name not in saved:
                os.remove(rec.path(name))
        self.assertEqual(rec.evaluate()[0], 0)

    def edit(self, name, fn):
        def damage(rec):
            obj = rec.read(name)
            fn(obj)
            rec.write(name, obj)
        return damage

    def test_omit_mandatory_cell(self):
        self.roundtrip(self.edit("lab-observations.json",
                                 lambda o: o.pop("t7-l-ptb-v4-connected-matched")))

    def test_omit_capture_metric(self):
        self.roundtrip(self.edit("lab-observations.json",
                                 lambda o: o["t7-l-blocked-icmp-no-responder"].pop("icmp_to_a")))

    def test_omit_application_metric(self):
        self.roundtrip(self.edit("lab-observations.json",
                                 lambda o: o["t7-l-stale-cache-after-ptb"].pop("delivered_b")))

    def test_omit_status_metric(self):
        self.roundtrip(self.edit("lab-observations.json",
                                 lambda o: o["t7-l-mixed-peers-shared-untouched"]["b2"].pop("drained")))

    def test_omit_named_test(self):
        def damage(rec):
            with open(rec.path("named-tests.log")) as f:
                lines = f.readlines()
            with open(rec.path("named-tests.log"), "w") as f:
                f.writelines(lines[1:])
        self.roundtrip(damage)

    def test_omit_probe_question(self):
        self.roundtrip(self.edit("probe/answers.json", lambda o: o.pop("Q-L3")))

    def test_oracle_identity_mismatch(self):
        def fn(o):
            o["meta"]["identity"]["task7_lab.py"]["candidate_sha256"] = "b" * 64
        self.roundtrip(self.edit("results.json", fn))

    def test_omit_host_inventory_record(self):
        self.roundtrip(lambda rec: os.remove(rec.path("host-state-after.txt")))

    def test_changed_host_inventory_record(self):
        def damage(rec):
            with open(rec.path("host-state-after.txt"), "a") as f:
                f.write("a new route\n")
        self.roundtrip(damage)

    def test_omit_cleanup_record(self):
        self.roundtrip(lambda rec: os.remove(rec.path(matrix.CLEANUP_RECORD)))

    def test_inconsistent_terminal_exit(self):
        self.roundtrip(self.edit(matrix.CLEANUP_RECORD, lambda o: o.update(harness_exit=3)))

    def test_results_changed_after_seal(self):
        self.roundtrip(self.edit("results.json", lambda o: o.update(extra=1)))

    def test_other_candidate(self):
        rec = Recorded(self)
        self.assertNotEqual(rec.evaluate(candidate="d" * 40)[0], 0)
        self.assertEqual(rec.evaluate()[0], 0)

    def test_failed_cell_is_one_with_a_consistent_record(self):
        rec = Recorded(self)
        cells = rec.read("lab-observations.json")
        cells["t7-l-ptb-v4-connected-matched"]["hard_max_probes"] = 3
        rec.write("lab-observations.json", cells)
        rec.seal(1, 1)
        self.assertEqual(rec.evaluate()[0], 1)


class ProbeHelperTests(unittest.TestCase):
    def test_forged_icmp_checksums_and_layout(self):
        pkt = probe.forged_icmp("198.18.70.1", "198.18.71.2", 51820, 51821, 1400, 1100, b"")
        self.assertEqual(len(pkt), 8 + 20 + 8)
        self.assertEqual(probe.csum(pkt), 0)
        typ, code, _c, _unused, mtu = struct.unpack("!BBHHH", pkt[:8])
        self.assertEqual((typ, code, mtu), (3, 4, 1100))
        ip = pkt[8:28]
        self.assertEqual(probe.csum(ip), 0)
        self.assertEqual(socket.inet_ntoa(ip[12:16]), "198.18.70.1")
        self.assertEqual(struct.unpack("!HH", pkt[28:32]), (51820, 51821))
        quoted = probe.forged_icmp("198.18.70.1", "198.18.71.2", 1, 2, 1400, 1100, b"\x01" * 64)
        self.assertEqual(quoted[36:], b"\x01" * 64)

    def test_payload_is_deterministic_and_tagged(self):
        a = probe.payload(3, 100)
        self.assertEqual(a, probe.payload(3, 100))
        self.assertEqual(len(a), 100)
        self.assertEqual(struct.unpack("!II", a[:8]), (3, 100))

    def test_answers_without_observations_are_incomplete(self):
        ans = probe.answers({}, {"uname": "x"})
        for q in matrix.QUESTIONS:
            self.assertEqual(ans[q]["status"], "INCOMPLETE", q)

    @staticmethod
    def reuseport(landing, connected):
        steps = []
        for i, who in enumerate(landing):
            for sid in ("u1", "u2", "u3", "u4"):
                n = 1 if sid == who else 0
                steps.append({"step": {"op": "drain", "id": sid, "round": i}, "entries": [{}] * n})
        for sid in ("u1", "u2", "u3", "u4", "c"):
            steps.append({"step": {"op": "drain", "id": sid, "round": "connected"},
                          "entries": [{}] * connected.get(sid, 0)})
        return {"reuseport": {"result": {"steps": steps}}}

    def test_q_l8_answered_only_when_tuple_delivery_is_shown(self):
        ok = probe.answers(self.reuseport(["u3", "u1", "u4", "u1", "u2", "u1"], {"c": 1}), {})
        self.assertEqual(ok["Q-L8"]["status"], "ANSWERED")
        self.assertEqual(ok["Q-L8"]["not_sender_rounds"], 3)
        # Every round on the sender still shows tuple delivery via the
        # connected member; the count is reported, not required.
        same = probe.answers(self.reuseport(["u1"] * 6, {"c": 1}), {})
        self.assertEqual(same["Q-L8"]["status"], "ANSWERED")
        self.assertEqual(same["Q-L8"]["not_sender_rounds"], 0)
        for landing, connected in ((["u1"] * 6, {"u1": 1}), (["u1"] * 6, {"c": 1, "u2": 1}),
                                   (["u1"] * 6, {}), (["u1"] * 5, {"c": 1}),
                                   ([None] + ["u1"] * 5, {"c": 1})):
            bad = probe.answers(self.reuseport(landing, connected), {})
            self.assertEqual(bad["Q-L8"]["status"], "UNRESOLVED", (landing, connected))


class StatusParserTests(unittest.TestCase):
    LINE = "applied:1,ignored:2,short:3,insufficient:4,ambiguous:5,below_min:6,contradicted:7"

    def test_hint_line_reads_all_seven_counters(self):
        self.assertEqual(lab.parse_hint_counters(self.LINE),
                         dict(zip(lab.HINT_COUNTERS, range(1, 8))))

    def test_malformed_hint_lines_are_refused(self):
        for bad in (None, "", self.LINE.replace(",contradicted", ",  contradicted"),
                    self.LINE.replace(",contradicted:7", ""), self.LINE + ",extra:0",
                    self.LINE.replace("short:3,insufficient:4", "insufficient:4,short:3"),
                    self.LINE.replace("ambiguous:5", "ambiguous:x")):
            with self.assertRaises(ValueError, msg=repr(bad)):
                lab.parse_hint_counters(bad)

    def test_summary_carries_every_hint_counter(self):
        ignored = ",".join("%s:%d" % (r, i) for i, r in enumerate(lab.HINT_REASONS))
        device = "drained:9,malformed:8,entry_faults:7,preempted_sends:6"
        st = {"pmtu_hints": self.LINE, "pmtu_hints_ignored": ignored, "pmtu_hint_device": device}
        sm = lab.summarize_status(st)
        for i, name in enumerate(lab.HINT_COUNTERS, 1):
            self.assertEqual(sm[name], i, name)
        self.assertEqual(sm["ignored_by_reason"], {r: i for i, r in enumerate(lab.HINT_REASONS)})
        self.assertEqual((sm["drained"], sm["malformed"], sm["entry_faults"], sm["preempted_sends"]),
                         (9, 8, 7, 6))
        for key in st:
            for bad in (None, "", st[key] + ",extra:0", st[key].replace(",", ", ", 1)):
                broken = dict(st, **{key: bad})
                with self.assertRaises(ValueError, msg=(key, bad)):
                    lab.summarize_status(broken)


if __name__ == "__main__":
    unittest.main()
