# Copyright (c) 2026 Vadim Smirnov (doing business as WireSock). All rights reserved.
# SPDX-License-Identifier: BSD-3-Clause
"""Unit tests of the DPLPMTUD stage 7.L harness (no network, no root).

    python3 -B -m unittest discover -s tests -p 'test_pmtu_task7_harness.py'
"""

import atexit
import contextlib
import copy
import hashlib
import io
import json
import os
import re
import shutil
import socket
import struct
import subprocess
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


# The evaluator under test, run as a real CLI. MATRIX_CLI may name another
# copy (RED: the f4f086c evaluator) without changing what is expected.
MATRIX_CLI = os.environ.get("T7_MATRIX_CLI") or os.path.join(PMTU, "task7_matrix.py")
GIT = ["git", "-c", "safe.directory=*", "-c", "core.autocrlf=false",
       "-c", "user.name=t7-harness-test", "-c", "user.email=t7-harness-test@invalid",
       "-c", "commit.gpgsign=false"]
_CANDIDATE = []


def git_out(repo, *args):
    return subprocess.run(GIT + ["-C", repo] + list(args), capture_output=True,
                          check=True).stdout.decode().strip()


def candidate_repo():
    """(repo, commit, tree): a disposable Git repository, built once, whose
    one commit holds the running harness files and the committed manifest
    byte for byte -- a candidate the evaluator can resolve and verify
    without touching any sealed evidence or the product checkout."""
    if not _CANDIDATE:
        d = tempfile.mkdtemp(prefix="t7h-repo-")
        atexit.register(shutil.rmtree, d, True)
        pm = os.path.join(d, "tests", "pmtu")
        os.makedirs(pm)
        for n in matrix.IDENTITY_FILES:
            shutil.copyfile(os.path.join(PMTU, n), os.path.join(pm, n))
        shutil.copyfile(MANIFEST, os.path.join(d, *matrix.CANDIDATE_MANIFEST.split("/")))
        subprocess.run(GIT + ["init", "-q", d], check=True)
        subprocess.run(GIT + ["-C", d, "add", "-A"], check=True)
        subprocess.run(GIT + ["-C", d, "commit", "-q", "-m", "candidate"], check=True)
        _CANDIDATE.append((d, git_out(d, "rev-parse", "HEAD"),
                           git_out(d, "rev-parse", "HEAD^{tree}")))
    return _CANDIDATE[0]


def named_log(names, failed=(), summary=True):
    rows = "".join("test %s ... %s\n" % (n, "FAILED" if n in failed else "ok") for n in names)
    if not summary:
        return "\nrunning %d tests\n%s" % (len(names), rows)
    word = "FAILED" if failed else "ok"
    # libtest's failure sections when no failed test captured output.
    sections = ("\nfailures:\n\nfailures:\n%s" % "".join("    %s\n" % n for n in sorted(failed))
                if failed else "")
    return ("\nrunning %d tests\n%s%s\ntest result: %s. %d passed; %d failed; 0 ignored; "
            "0 measured; 1500 filtered out; finished in 1.00s\n\n"
            % (len(names), rows, sections, word, len(names) - len(failed), len(failed)))


def named_info(n, exit_code=0, listed=None):
    return {"build_exit": 0, "fresh": False, "exe": "/t7/boringtun-test", "exe_sha256": "e" * 64,
            "list_exit": 0, "listed": n + 1500 if listed is None else listed, "absent": [],
            "exit": exit_code, "selected": n}


# Each evaluator reads its own producer's layout: since R2.2 libtest's
# stdout and stderr are separate bound files; before, one file held stdout
# followed by stderr. Writing the layout the evaluator under test expects
# keeps an older evaluator (RED) judged on what its own producer wrote.
SPLIT = hasattr(matrix, "NAMED_STDERR")


def write_named(ev, stdout, stderr):
    if SPLIT:
        with open(os.path.join(ev, matrix.NAMED_STDOUT), "w") as f:
            f.write(stdout)
        with open(os.path.join(ev, matrix.NAMED_STDERR), "w") as f:
            f.write(stderr)
    else:
        with open(os.path.join(ev, "named-tests.log"), "w") as f:
            f.write(stdout + stderr)


class Recorded:
    """A complete synthetic run on disk, recorded by the matrix's own
    `finish` and sealed as the wrapper seals it, for the disposable
    candidate of `candidate_repo`."""

    def __init__(self, test, failed_cell=None, failed_named=(), log_edit=None, stdout=None,
                 stderr="", info=None, producer=None):
        self.repo, self.candidate, self.tree = candidate_repo()
        self.dir = tempfile.mkdtemp(prefix="t7h-")
        test.addCleanup(shutil.rmtree, self.dir, True)
        m = manifest()
        cells, answers, _ = passing_inputs(m)
        if failed_cell:
            cells[failed_cell[0]].update(failed_cell[1])
        self.write("lab-observations.json", cells)
        os.makedirs(os.path.join(self.dir, "probe"))
        self.write("probe/answers.json", answers)
        names = m["named_tests"]["names"]
        if producer:
            # The live producer itself, run against a libtest stand-in.
            info = dict(named_info(len(names)), **matrix.run_named_binary(
                producer, names, self.path(matrix.NAMED_STDOUT),
                self.path(matrix.NAMED_STDERR)))
            with open(self.path(matrix.NAMED_STDOUT)) as f:
                stdout = f.read()
            with open(self.path(matrix.NAMED_STDERR)) as f:
                stderr = f.read()
        text = named_log(names, failed_named) if stdout is None else stdout
        if log_edit:
            # The producer's own log as it reaches `finish`: anything wrong
            # in it is sealed with the run, not substituted afterwards.
            text = log_edit(text)
        write_named(self.dir, text, stderr)
        for n in ("host-state-before.txt", "host-state-after.txt"):
            with open(self.path(n), "w") as f:
                f.write("same host\n")
        ident, bad = matrix.verify_identity(PMTU, MANIFEST, self.repo, self.candidate)
        test.assertEqual(bad, [])
        meta = {"harness": matrix.HARNESS_VERSION, "stage": matrix.STAGE,
                "candidate": self.candidate, "base": "b" * 40, "candidate_tree": self.tree,
                "identity": ident, "identity_candidate": self.candidate,
                "identity_verified": True, "manifest_sha256": sha(MANIFEST), "probe_exit": 0,
                "named_tests": info or named_info(len(names), 101 if failed_named else 0)}
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.code = matrix.finish(self.dir, m, meta)
        self.live_out = out.getvalue()
        self.seal(self.code, self.code)

    def path(self, name):
        return os.path.join(self.dir, *name.split("/"))

    def write(self, name, obj):
        with open(self.path(name), "w") as f:
            json.dump(obj, f, indent=1, sort_keys=True)

    def read(self, name):
        with open(self.path(name)) as f:
            return json.load(f)

    def seal(self, matrix_exit, harness_exit, override=None):
        rec = {"schema": 1, "completed": True, "host_state": "unchanged",
               "matrix_exit": matrix_exit, "harness_exit": harness_exit,
               "results_sha256": sha(self.path("results.json")),
               "before_sha256": sha(self.path("host-state-before.txt")),
               "after_sha256": sha(self.path("host-state-after.txt"))}
        rec.update(override or {})
        self.write(matrix.CLEANUP_RECORD, rec)

    def rebind(self, edit=None, exits=None):
        """Re-record results.json as a run that bound the current input files
        (an edit applied to it first) and seal it with `exits` (default: the
        recorded exit twice). The verdict stays the one recorded."""
        res = self.read("results.json")
        res["meta"]["inputs"] = matrix.input_digests(self.dir)
        if edit:
            edit(res)
        self.write("results.json", res)
        code = res.get("exit") if exits is None else exits[0]
        self.seal(*(exits or (code, code)))

    def evaluate(self, candidate=None, repo=None, scenarios=MANIFEST):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = matrix.main(["--evaluate", "--scenarios", scenarios,
                                "--candidate", candidate or self.candidate,
                                "--repo", repo or self.repo, "--evidence-dir", self.dir])
        return code, out.getvalue()

    def cli(self, candidate=None, repo=None, scenarios=MANIFEST):
        """The production CLI in a child process: (exit, output)."""
        p = subprocess.run([sys.executable, "-B", MATRIX_CLI, "--evaluate",
                            "--scenarios", scenarios, "--candidate", candidate or self.candidate,
                            "--repo", repo or self.repo, "--evidence-dir", self.dir],
                           capture_output=True, text=True)
        return p.returncode, p.stdout + p.stderr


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
        text = ("\nrunning 3 tests\ntest a::b ... ok\ntest a::c ... FAILED\ntest a::d ... ok\n"
                "\nfailures:\n\nfailures:\n    a::c\n"
                "\ntest result: FAILED. 2 passed; 1 failed; 0 ignored; 0 measured; 0 filtered "
                "out; finished in 0.01s\n\n")
        self.assertEqual(matrix.parse_named(text, {"a::b", "a::c"}),
                         {"a::b": "passed", "a::c": "failed"})
        # Rows outside a complete libtest report are not results.
        self.assertEqual(matrix.parse_named("test a::b ... ok\n", {"a::b"}), {})
        self.assertEqual(matrix.parse_named(text.rstrip("\n") + "\ntest a::e ... ok\n",
                                            {"a::e"}), {})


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
        self.assertEqual(code, 3, out)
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
                f.writelines(lines[:2] + lines[3:])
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
        self.assertEqual(rec.evaluate(candidate="d" * 40)[0], 3)
        self.assertEqual(rec.evaluate()[0], 0)

    def test_failed_cell_is_one_with_a_consistent_record(self):
        rec = Recorded(self, failed_cell=("t7-l-ptb-v4-connected-matched",
                                          {"hard_max_probes": 3}))
        self.assertEqual(rec.code, 1)
        self.assertEqual(rec.evaluate()[0], 1)


class CandidateBindingCliTests(unittest.TestCase):
    """R2: the production CLI binds an offline verdict to the candidate
    resolved in --repo, the harness and manifest bytes it holds, and the
    raw inputs of the same run. Every invalid or incomplete case is 3 and
    prints no full qualification; a measured failure stays 1."""

    def assert_incomplete(self, rec, **kw):
        code, out = rec.cli(**kw)
        self.assertEqual(code, 3, out)
        self.assertNotIn("offline evaluation exit 0", out)
        return out

    def test_untouched_positive_control(self):
        rec = Recorded(self)
        self.assertEqual(rec.code, 0)
        code, out = rec.cli()
        self.assertEqual(code, 0, out)
        self.assertIn("offline evaluation exit 0", out)

    def test_missing_repository(self):
        rec = Recorded(self)
        self.assert_incomplete(rec, repo=os.path.join(rec.dir, "no-such-repo"))

    def test_repository_without_the_candidate(self):
        rec = Recorded(self)
        other = tempfile.mkdtemp(prefix="t7h-empty-")
        self.addCleanup(shutil.rmtree, other, True)
        subprocess.run(GIT + ["init", "-q", other], check=True)
        self.assert_incomplete(rec, repo=other)

    def test_wrong_tree(self):
        rec = Recorded(self)
        rec.rebind(lambda r: r["meta"].update(candidate_tree="f" * 40))
        self.assert_incomplete(rec)

    def test_missing_identity_entry(self):
        for name in ("manifest", "task7_lab.py"):
            rec = Recorded(self)
            rec.rebind(lambda r: r["meta"]["identity"].pop(name))
            self.assert_incomplete(rec)

    def test_unverified_or_foreign_identity_record(self):
        for field, value in (("identity_verified", False), ("identity_candidate", "d" * 40)):
            rec = Recorded(self)
            rec.rebind(lambda r: r["meta"].update({field: value}))
            self.assert_incomplete(rec)

    def test_altered_manifest_selecting_two_named_tests(self):
        rec = Recorded(self)
        m = manifest()
        keep = "device::pmtu_tests::pmtu_hints_preempted_send_is_terminal_refused"
        m["named_tests"]["names"] = [keep] + [n for n in m["named_tests"]["names"]
                                              if n != keep][:1]
        path = os.path.join(rec.dir, "two.json")
        with open(path, "w") as f:
            json.dump(m, f)
        self.assert_incomplete(rec, scenarios=path)

    def test_altered_manifest_that_still_validates(self):
        rec = Recorded(self)
        m = manifest()
        m["cells"][0]["checks"] = m["cells"][0]["checks"][:1]
        self.assertEqual(matrix.validate(m), [])
        path = os.path.join(rec.dir, "weaker.json")
        with open(path, "w") as f:
            json.dump(m, f, indent=1)
        self.assert_incomplete(rec, scenarios=path)

    def test_altered_recorded_inventory(self):
        name = manifest()["named_tests"]["names"][5]
        for edit in (lambda r: r["named_tests"].pop(name),
                     lambda r: r["cells"].pop("t7-l-preempted-send"),
                     lambda r: r["questions"].update({"Q-L9": "PASS"})):
            rec = Recorded(self)
            rec.rebind(edit)
            self.assert_incomplete(rec)

    def test_swapped_or_missing_observation_files(self):
        rec = Recorded(self)
        os.replace(rec.path("lab-observations.json"), rec.path("swap.tmp"))
        shutil.copyfile(rec.path("probe/answers.json"), rec.path("lab-observations.json"))
        self.assert_incomplete(rec)
        for name in matrix.INPUT_FILES:
            rec = Recorded(self)
            os.remove(rec.path(name))
            self.assert_incomplete(rec)

    def test_abnormal_named_test_exit_with_passing_rows(self):
        rec = Recorded(self)
        names = manifest()["named_tests"]["names"]
        with open(rec.path("named-tests.log"), "w") as f:
            f.write(named_log(names, summary=False) + "thread 'main' panicked\n")
        rec.rebind(lambda r: r["meta"]["named_tests"].update(exit=-6), exits=(0, 0))
        self.assert_incomplete(rec)
        # Recorded as the repaired run records it: every named row INCOMPLETE.
        with contextlib.redirect_stdout(io.StringIO()):
            res = rec.read("results.json")
            code = matrix.finish(rec.dir, manifest(), res["meta"])
        self.assertEqual(code, 3)
        rec.seal(3, 3)
        self.assert_incomplete(rec)

    def test_abnormal_probe_exit_with_answered_rows(self):
        rec = Recorded(self)
        rec.rebind(lambda r: r["meta"].update(probe_exit=3), exits=(0, 0))
        self.assert_incomplete(rec)

    def test_failed_build_or_absent_test(self):
        for change in ({"build_exit": 101}, {"absent": ["device::pmtu_tests::x"]},
                       {"exit": True}, {"selected": 2}):
            rec = Recorded(self)
            rec.rebind(lambda r: r["meta"]["named_tests"].update(change), exits=(0, 0))
            self.assert_incomplete(rec)

    def test_measured_failure_stays_one(self):
        for kw in ({"failed_cell": ("t7-l-ptb-v4-connected-matched", {"hard_max_probes": 3})},
                   {"failed_named": (manifest()["named_tests"]["names"][0],)}):
            rec = Recorded(self, **kw)
            self.assertEqual(rec.code, 1, kw)
            code, out = rec.cli()
            self.assertEqual(code, 1, out)



UNSELECTED = "device::pmtu_tests::not_a_selected_test"


def first_named():
    return manifest()["named_tests"]["names"][0]


def add_row(row, after=False):
    """A log edit placing `row` just before (or after) the first selected
    test's unchanged `ok` row; the inventory and summary stay as they were."""
    def edit(text):
        first = "test %s ... ok\n" % first_named()
        assert text.count(first) == 1
        return text.replace(first, first + row + "\n" if after else row + "\n" + first)
    return edit


def libtest_log(names, failed=()):
    """libtest's stdout as `run_named` records it: heading, rows, the
    failures section with captured output, summary."""
    rows = "".join("test %s ... %s\n" % (n, "FAILED" if n in failed else "ok") for n in names)
    out = "\nrunning %d tests\n%s" % (len(names), rows)
    if failed:
        out += "\nfailures:\n\n"
        for n in failed:
            out += ("---- %s stdout ----\n\nthread '%s' panicked at boringtun/src/device/"
                    "pmtu_tests.rs:1:1:\nassertion `left == right` failed\n  left: 1\n "
                    "right: 2\nnote: run with `RUST_BACKTRACE=1` environment variable to "
                    "display a backtrace\n\n" % (n, n))
        out += "\nfailures:\n%s" % "".join("    %s\n" % n for n in failed)
    out += ("\ntest result: %s. %d passed; %d failed; 0 ignored; 0 measured; 1500 filtered "
            "out; finished in 13.10s\n\n" % ("FAILED" if failed else "ok",
                                             len(names) - len(failed), len(failed)))
    return out


class SealedNamedLogRowSetTests(unittest.TestCase):
    """R2.1: the named-test producer's result rows are validated as one set
    for the exact invocation -- every selected name once, nothing outside
    the selection, counts equal to libtest's summary and exit -- before they
    become per-test verdicts. Each malformed log here is written before
    `finish` records and the wrapper seals the run (the live acquisition
    path), then replayed by the real CLI; a log substituted after sealing
    is the digest check's case (CandidateBindingCliTests)."""

    def assert_incomplete_for(self, edit, culprit):
        rec = Recorded(self, log_edit=edit)
        code, out = rec.cli()
        res = rec.read("results.json")
        why = res["meta"].get("completion", {}).get("named", "")
        self.assertEqual(rec.code, 3, rec.live_out)
        self.assertEqual(code, 3, out)
        self.assertIn(culprit, why)
        self.assertIn(culprit, rec.live_out)
        self.assertIn(culprit, out)
        self.assertNotIn("offline evaluation exit 0", out)
        self.assertNotIn("named tests: 35, not passed: none", rec.live_out)
        self.assertEqual(set(res["named_tests"].values()), {"INCOMPLETE"})
        # Every other producer and cell is healthy: only the cell that
        # reads the named tests is incomplete.
        self.assertEqual([c for c, v in res["cells"].items() if v["status"] != "PASS"],
                         ["t7-l-preempted-send"])
        self.assertEqual(set(res["questions"].values()), {"PASS"})
        return why

    def test_duplicate_failed_row_for_a_selected_test(self):
        name = first_named()
        self.assert_incomplete_for(add_row("test %s ... FAILED" % name), name)

    def test_duplicate_ok_row_for_a_selected_test(self):
        name = first_named()
        self.assert_incomplete_for(add_row("test %s ... ok" % name), name)

    def test_result_row_for_an_unselected_test(self):
        for word in ("FAILED", "ok", "ignored"):
            self.assert_incomplete_for(add_row("test %s ... %s" % (UNSELECTED, word)),
                                       UNSELECTED)

    def test_conflicting_rows_in_either_order(self):
        name = first_named()
        row = "test %s ... FAILED" % name
        before = self.assert_incomplete_for(add_row(row), name)
        after = self.assert_incomplete_for(add_row(row, after=True), name)
        self.assertEqual(before, after)

    def test_clean_exact_inventory_stays_zero(self):
        names = manifest()["named_tests"]["names"]
        rec = Recorded(self, stdout=libtest_log(names),
                       stderr="warning: a diagnostic on stderr\n")
        self.assertEqual(rec.code, 0, rec.live_out)
        code, out = rec.cli()
        self.assertEqual(code, 0, out)
        self.assertIn("offline evaluation exit 0", out)

    def test_genuine_failed_selected_test_stays_one(self):
        names = manifest()["named_tests"]["names"]
        failed = (names[3],)
        rec = Recorded(self, failed_named=failed,
                       log_edit=lambda _: libtest_log(names, failed))
        self.assertEqual(rec.code, 1, rec.live_out)
        code, out = rec.cli()
        self.assertEqual(code, 1, out)
        res = rec.read("results.json")
        self.assertEqual(res["named_tests"][names[3]], "FAIL")
        self.assertEqual(res["meta"]["completion"], {})

    def test_summary_or_heading_disagreeing_with_the_rows(self):
        names = manifest()["named_tests"]["names"]
        for edit in (lambda t: t.replace("running 35 tests", "running 36 tests"),
                     lambda t: t.replace("1500 filtered out", "1499 filtered out"),
                     lambda t: t.replace("0 measured", "1 measured"),
                     lambda t: t.replace("\nrunning 35 tests\n", "\n")):
            rec = Recorded(self, log_edit=lambda _: edit(libtest_log(names)))
            self.assertEqual(rec.code, 3, rec.live_out)
            self.assertEqual(rec.cli()[0], 3)



# Real libtest runs (rustc 1.97.1) of the 35 selected names, each stream
# kept as an exact JSON string.
FIXTURES = os.path.join(HERE, "fixtures", "task7-libtest-captures.json")

# A stand-in for the candidate's test binary: `--list` lists the selected
# names and the capture's unselected rest; the exact selected run replays a
# real captured libtest run (stdout, stderr and exit separately).
FAKE_LIBTEST = r"""
import json, sys
fixtures, case, manifest = sys.argv[1:4]
args = sys.argv[4:]
names = json.load(open(manifest))["named_tests"]["names"]
with open(fixtures, encoding="utf-8") as f:
    run = json.load(f)[case]
if args == ["--list"]:
    for n in names + ["device::pmtu_tests::unselected_extra_%d" % i
                      for i in range(run["listed"] - len(names))]:
        print(n + ": test")
    sys.exit(0)
if args != ["--exact", "--test-threads=1"] + names:
    sys.exit(2)
sys.stdout.write(run["stdout"])
sys.stderr.write(run["stderr"])
sys.exit(run["exit"])
"""


def capture(case):
    """(stdout, stderr, meta) of a real captured libtest run of the 35
    selected names (`tests/fixtures/task7-libtest-captures.json`)."""
    with open(FIXTURES, encoding="utf-8") as f:
        run = json.load(f)[case]
    return run["stdout"], run["stderr"], run


def row_line(text, name):
    lines = [l for l in text.split("\n") if l.startswith("test %s ... " % name)]
    assert len(lines) == 1, (name, lines)
    return lines[0]


class LibtestStructureTests(unittest.TestCase):
    """R2.2: outcomes come from the result list of this exact libtest
    invocation -- its stdout, opened by libtest's heading, the rows up to
    the list's end, and closed by libtest's summary as the last line. Text
    before the heading, captured output in failure sections, anything
    after the summary and all of stderr are diagnostics: kept and bound,
    never results, whatever their wording. Each case is written before
    `finish` records the run and the wrapper seals it, then replayed by the
    real CLI; the base captures are real libtest output."""

    def run_case(self, stdout, stderr, meta, edit=None, stderr_edit=None):
        names = manifest()["named_tests"]["names"]
        if stderr_edit:
            stderr = stderr_edit(stderr)
        rec = Recorded(self, stdout=stdout, stderr=stderr, log_edit=edit,
                       info=named_info(len(names), meta["exit"], meta["listed"]))
        code, out = rec.cli()
        return rec, code, out

    def assert_incomplete_for(self, culprit, *args, **kw):
        rec, code, out = self.run_case(*args, **kw)
        res = rec.read("results.json")
        why = res["meta"].get("completion", {}).get("named", "")
        self.assertEqual((rec.code, code), (3, 3), (rec.live_out, out))
        self.assertIn(culprit, why)
        self.assertIn(culprit, out)
        self.assertNotIn("offline evaluation exit 0", out)
        self.assertEqual(set(res["named_tests"].values()), {"INCOMPLETE"})
        return why

    def test_real_failure_with_row_shaped_diagnostics_is_a_measured_failure(self):
        out, err, meta = capture("failure")
        self.assertIn("test example::child ... ok", out)       # captured stdout
        self.assertIn("test example::stderr_only ... ok", err)  # real stderr
        rec, code, cli = self.run_case(out, err, meta)
        self.assertEqual((rec.code, code), (1, 1), (rec.live_out, cli))
        res = rec.read("results.json")
        self.assertEqual(res["meta"]["completion"], {})
        failed = [n for n, v in res["named_tests"].items() if v == "FAIL"]
        self.assertEqual(failed, [meta["failing_test"]])

    def test_real_pass_with_row_shaped_stderr_stays_zero(self):
        out, err, meta = capture("pass")
        self.assertIn("... FAILED", err)
        rec, code, cli = self.run_case(out, err, meta)
        self.assertEqual((rec.code, code), (0, 0), (rec.live_out, cli))
        self.assertIn("offline evaluation exit 0", cli)

    def test_clean_real_pass_stays_zero(self):
        out, _, meta = capture("pass")
        rec, code, cli = self.run_case(out, "", meta)
        self.assertEqual((rec.code, code), (0, 0), (rec.live_out, cli))

    def test_misplaced_row_after_the_summary(self):
        out, err, meta = capture("pass")
        name = manifest()["named_tests"]["names"][9]
        row = row_line(out, name)

        def move(text):
            text = text.replace(row + "\n", "", 1)
            return text.rstrip("\n") + "\n" + row + "\n\n"
        self.assert_incomplete_for(name, out, "", meta, edit=move)

    def test_missing_result_is_not_supplied_from_outside_the_list(self):
        names = manifest()["named_tests"]["names"]
        out, err, meta = capture("pass")
        name = names[12]
        row = row_line(out, name)
        dropped = out.replace(row + "\n", "", 1)
        # Before the heading.
        self.assert_incomplete_for(name, dropped, "", meta, edit=lambda t: row + "\n" + t)
        # On stderr.
        self.assert_incomplete_for(name, dropped, row + "\n", meta)
        # In a failure section's captured output: the real failure capture
        # already prints a row-shaped `ok` line for this selected test.
        fout, ferr, fmeta = capture("failure")
        shaped = names[0]
        self.assertEqual(fout.count("test %s ... ok" % shaped), 2)
        lines = fout.split("\n")
        first = lines.index("test %s ... ok" % shaped)
        self.assert_incomplete_for(
            shaped, "\n".join(lines[:first] + lines[first + 1:]), ferr, fmeta)

    def test_rows_inside_the_list_still_judged_as_one_set(self):
        out, err, meta = capture("pass")
        names = manifest()["named_tests"]["names"]
        row = row_line(out, names[4])
        failed_row = row.replace("... ok", "... FAILED")
        before = self.assert_incomplete_for(
            names[4], out, err, meta, edit=lambda t: t.replace(row, failed_row + "\n" + row))
        after = self.assert_incomplete_for(
            names[4], out, err, meta, edit=lambda t: t.replace(row, row + "\n" + failed_row))
        self.assertEqual(before, after)
        self.assert_incomplete_for(
            UNSELECTED, out, err, meta,
            edit=lambda t: t.replace(row, row + "\ntest %s ... ok" % UNSELECTED))

    def test_live_producer_keeps_stdout_and_stderr_apart(self):
        self.assertTrue(SPLIT, "the producer writes stdout and stderr into one file")
        d = tempfile.mkdtemp(prefix="t7h-fake-")
        self.addCleanup(shutil.rmtree, d, True)
        fake = os.path.join(d, "fake_libtest.py")
        with open(fake, "w") as f:
            f.write(FAKE_LIBTEST)
        for case, want in (("failure", 1), ("pass", 0)):
            out, err, meta = capture(case)
            cmd = [sys.executable, "-B", fake, FIXTURES, case, MANIFEST]
            rec = Recorded(self, producer=cmd)
            with open(rec.path(matrix.NAMED_STDOUT)) as f:
                self.assertEqual(f.read(), out)
            with open(rec.path(matrix.NAMED_STDERR)) as f:
                self.assertEqual(f.read(), err)
            info = rec.read("results.json")["meta"]["named_tests"]
            self.assertEqual((info["exit"], info["listed"], info["selected"], info["absent"]),
                             (meta["exit"], meta["listed"], 35, []))
            self.assertEqual(set(rec.read("results.json")["meta"]["inputs"]),
                             set(matrix.INPUT_FILES))
            self.assertIn(matrix.NAMED_STDERR, matrix.INPUT_FILES)
            code, cli = rec.cli()
            self.assertEqual((rec.code, code), (want, want), (case, rec.live_out, cli))



class SingleLibtestReportTests(unittest.TestCase):
    """R2.3: the named-test stdout is one libtest report -- one heading,
    one complete result list and that list's own summary. A passing report
    has nothing but libtest's blank separators between its list and its
    summary; a failing one has exactly libtest's failure sections there
    (`failures:` first, and last the sorted `failures:` list of the failed
    rows), whose captured output stays diagnostics (R2.2). Inputs are
    written before `finish` records the run, then replayed by the real
    CLI."""

    run_case = LibtestStructureTests.run_case
    assert_incomplete_for = LibtestStructureTests.assert_incomplete_for

    def test_two_complete_passing_reports(self):
        out, err, meta = capture("pass")
        why = self.assert_incomplete_for("passing", out + out, err, meta)
        self.assertIn("test result: ok.", why)  # the first report's own summary

    def test_failed_row_between_the_list_and_a_passing_summary(self):
        out, err, meta = capture("pass")
        names = manifest()["named_tests"]["names"]
        extra = "test %s ... FAILED" % names[6]
        self.assertEqual(out.count("\n\ntest result: ok."), 1)
        self.assert_incomplete_for(
            names[6], out.replace("\n\ntest result: ok.", "\n\n%s\ntest result: ok." % extra),
            err, meta)

    def test_earlier_summary_before_the_passing_summary(self):
        out, err, meta = capture("pass")
        summary = [l for l in out.split("\n") if l.startswith("test result: ")][0]
        self.assert_incomplete_for(
            "test result", out.replace("\n\n" + summary, "\n\n%s\n\n%s" % (summary, summary)),
            err, meta)

    def test_libtest_blank_separators_are_allowed(self):
        out, err, meta = capture("pass")
        rec, code, cli = self.run_case(
            out.replace("\n\ntest result: ok.", "\n\n\n\ntest result: ok."), err, meta)
        self.assertEqual((rec.code, code), (0, 0), (rec.live_out, cli))

    def test_failing_report_needs_libtest_failure_sections(self):
        out, err, meta = capture("failure")
        failing = meta["failing_test"]
        block = "\nfailures:\n    %s\n" % failing
        self.assertEqual(out.count(block), 1)
        # The closing failures list does not name the failed row.
        self.assert_incomplete_for(
            failing, out.replace(block, "\nfailures:\n    %s\n" % UNSELECTED), err, meta)
        # Something other than libtest's failure sections follows the list.
        self.assert_incomplete_for(
            "failures:", out.replace("\n\nfailures:\n\n", "\n\nnot libtest\nfailures:\n\n", 1),
            err, meta)

    def test_committed_real_captures_stay_controls(self):
        for case, want in (("pass", 0), ("failure", 1)):
            out, err, meta = capture(case)
            rec, code, cli = self.run_case(out, err, meta)
            self.assertEqual((rec.code, code), (want, want), (case, rec.live_out, cli))


class CleanupRecordCliTests(unittest.TestCase):
    """R3: the cleanup record must be the wrapper's schema-1 record, bound
    to these results, with equal before and after snapshots and integer
    terminal exits consistent with the verdict."""

    def test_clean_pass_with_integer_zero_exits(self):
        rec = Recorded(self)
        self.assertEqual(rec.cli()[0], 0)

    def test_failed_cell_with_integer_one_exits(self):
        rec = Recorded(self, failed_cell=("t7-l-ptb-v4-connected-matched",
                                          {"hard_max_probes": 3}))
        self.assertEqual(rec.code, 1)
        code, out = rec.cli()
        self.assertEqual(code, 1, out)

    def test_changed_snapshots_whose_own_hashes_match(self):
        rec = Recorded(self)
        with open(rec.path("host-state-after.txt"), "a") as f:
            f.write("a new route\n")
        rec.seal(0, 0)  # each recorded hash matches its own file
        code, out = rec.cli()
        self.assertEqual(code, 3, out)
        self.assertIn("snapshots differ", out)

    def test_malformed_or_contradictory_exits(self):
        bad = [False, True, 0.0, None, "0", 2, -6, 130]
        cases = [{"matrix_exit": v} for v in bad] + [{"harness_exit": v} for v in bad]
        cases += [{"matrix_exit": 0, "harness_exit": 3}, {"matrix_exit": 1, "harness_exit": 1},
                  {"matrix_exit": 3, "harness_exit": 3}]
        for override in cases:
            rec = Recorded(self)
            rec.seal(0, 0, override)
            code, out = rec.cli()
            self.assertEqual(code, 3, (override, out))
            self.assertNotIn("Traceback", out)

    def test_missing_exit_fields_and_malformed_records(self):
        for drop in ("matrix_exit", "harness_exit", "schema", "completed"):
            rec = Recorded(self)
            r = rec.read(matrix.CLEANUP_RECORD)
            r.pop(drop)
            rec.write(matrix.CLEANUP_RECORD, r)
            self.assertEqual(rec.cli()[0], 3, drop)
        for override in ({"schema": True}, {"schema": 1.0}, {"schema": "1"}, {"completed": 1},
                         {"host_state": "changed"}, {"extra": 0},
                         {"before_sha256": None}, {"results_sha256": 5}):
            rec = Recorded(self)
            rec.seal(0, 0, override)
            code, out = rec.cli()
            self.assertEqual(code, 3, (override, out))
            self.assertNotIn("Traceback", out)
        for content in ("[]", "null", '"x"', "{"):
            rec = Recorded(self)
            with open(rec.path(matrix.CLEANUP_RECORD), "w") as f:
                f.write(content)
            code, out = rec.cli()
            self.assertEqual(code, 3, (content, out))
            self.assertNotIn("Traceback", out)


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


# ================================================================ stage 7.I

import task6_lab  # noqa: E402
import task7_echo as echo_stage  # noqa: E402
import task7_echo_lab as echo_lab  # noqa: E402

_ECHO_CANDIDATE = []


def echo_candidate_repo():
    """A disposable candidate holding every 7.I identity file and the
    manifest byte for byte."""
    if not _ECHO_CANDIDATE:
        d = tempfile.mkdtemp(prefix="t7i-repo-")
        atexit.register(shutil.rmtree, d, True)
        pm = os.path.join(d, "tests", "pmtu")
        os.makedirs(pm)
        for n in echo_stage.IDENTITY_FILES:
            shutil.copyfile(os.path.join(PMTU, n), os.path.join(pm, n))
        shutil.copyfile(MANIFEST, os.path.join(d, *matrix.CANDIDATE_MANIFEST.split("/")))
        subprocess.run(GIT + ["init", "-q", d], check=True)
        subprocess.run(GIT + ["-C", d, "add", "-A"], check=True)
        subprocess.run(GIT + ["-C", d, "commit", "-q", "-m", "candidate"], check=True)
        _ECHO_CANDIDATE.append((d, git_out(d, "rev-parse", "HEAD"),
                                git_out(d, "rev-parse", "HEAD^{tree}")))
    return _ECHO_CANDIDATE[0]


def echo_section():
    return echo_stage.section(manifest())


def echo_satisfying(cell):
    """A synthetic observation meeting every check of an echo cell: plain
    metrics first, then metrics bounded by another metric (`ref`)."""
    obs = {}
    plain = [c for c in cell["checks"] if "value" in c]
    by_metric = {}
    for ch in plain:
        by_metric.setdefault(ch["metric"], []).append(ch)
    for metric, chs in by_metric.items():
        eq = [c for c in chs if c["op"] == "=="]
        contains = [c["value"] for c in chs if c["op"] == "contains"]
        if eq:
            value = eq[0]["value"]
        elif contains:
            value = contains
        else:
            lo = [c["value"] + (1 if c["op"] == ">" else 0) for c in chs if c["op"] in (">=", ">")]
            hi = [c["value"] - (1 if c["op"] == "<" else 0) for c in chs if c["op"] in ("<=", "<")]
            value = max(lo) if lo else min(hi)
        set_path(obs, metric, value)
    for ch in cell["checks"]:
        if "ref" in ch:
            set_path(obs, ch["metric"], matrix.lookup(obs, ch["ref"]))
    return obs


# ---------------------------------------------------------------- synthetic witnesses

def _csum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _ip(family, src, dst, proto, body, ttl=64, df=True):
    if family == 4:
        hdr = bytearray(struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(body), 0,
                                    0x4000 if df else 0, ttl, proto, 0,
                                    socket.inet_aton(src), socket.inet_aton(dst)))
        hdr[10:12] = struct.pack("!H", _csum(bytes(hdr)))
        return bytes(hdr) + body
    s6, d6 = socket.inet_pton(socket.AF_INET6, src), socket.inet_pton(socket.AF_INET6, dst)
    return struct.pack("!IHBB", 6 << 28, len(body), proto, ttl) + s6 + d6 + body


def _echo(family, src, dst, length, request, ident, seq, nonce, ttl=64):
    """An inner echo request or reply of total length `length` carrying the
    I magic, the sequence copy and `nonce`."""
    head = 20 if family == 4 else 40
    payload = echo_lab.MAGIC + struct.pack("<Q", seq) + nonce
    payload += bytes((i * 7) & 0xFF for i in range(length - head - 8 - len(payload)))
    typ = (8 if request else 0) if family == 4 else (128 if request else 129)
    icmp = bytearray(struct.pack("!BBHHH", typ, 0, 0, ident, seq & 0xFFFF) + payload)
    if family == 4:
        icmp[2:4] = struct.pack("!H", _csum(bytes(icmp)))
        return _ip(4, src, dst, 1, bytes(icmp), ttl)
    pseudo = (socket.inet_pton(socket.AF_INET6, src) + socket.inet_pton(socket.AF_INET6, dst)
              + struct.pack("!I", len(icmp)) + b"\0\0\0" + bytes([58]))
    icmp[2:4] = struct.pack("!H", _csum(pseudo + bytes(icmp)))
    return _ip(6, src, dst, 58, bytes(icmp), ttl)


def _udp(family, src, dst, sport, dport, payload):
    return _ip(family, src, dst, 17, struct.pack("!HHHH", sport, dport, 8 + len(payload), 0)
               + payload)


def write_capture(path, packets, report=True, iface=None):
    """A classic RAW-IP pcap of (ts, ip) and tcpdump's final report (naming
    the captured interface `iface` as tcpdump does, when given)."""
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101))
        for ts, data in sorted(packets, key=lambda p: p[0]):
            sec = int(ts)
            f.write(struct.pack("<IIII", sec, int(round((ts - sec) * 1e6)), len(data), len(data)))
            f.write(data)
    if report:
        head = ("tcpdump: listening on %s, link-type RAW (Raw IP), snapshot length 262144 "
                "bytes" % iface if iface else "tcpdump: listening, link-type RAW")
        with open(path + ".txt", "w") as f:
            f.write("%s\n%d packets captured\n"
                    "%d packets received by filter\n0 packets dropped by kernel\n"
                    % (head, len(packets), len(packets)))


def raw_status(state, tier, scope=None, confirmed=None, operational=1200,
               secondary_state="configured", claims=(0, 0, 0, 0), generation=1):
    def u(v):
        return "none" if v is None else str(v)
    return {"pmtu_state": state, "pmtu_tier": tier, "pmtu_scope": scope or "none",
            "pmtu_reason": "none", "pmtu_capability": "unconfirmed",
            "pmtu_confirmed_u": u(confirmed), "pmtu_operational_u": u(operational),
            "pmtu_rr_upper_u": "none", "pmtu_reverse_envelope_u": "none",
            "pmtu_secondary": "echo", "pmtu_secondary_state": secondary_state,
            "pmtu_secondary_stop": "none", "pmtu_session_generation": str(generation),
            "pmtu_secondary_claims": "requests:%d,claimed:%d,verified:%d,unowned:%d" % claims,
            "pmtu_claimed_unmatched": ",".join("%s:0" % n for n in echo_lab.UNMATCHED)}


def _ready(scope="echo_tunnel_host", confirmed=1200, verified=3, generation=1):
    return [raw_status("capability", "e"),
            raw_status("base", "i", secondary_state="ready", claims=(1, 1, 1, 0)),
            raw_status("search", "i", scope, confirmed, confirmed, "ready",
                       (verified + 1, verified, verified, 0), generation)]


def _fallback():
    return [raw_status("local_fallback", "l", secondary_state="configured"),
            raw_status("capability", "e"),
            raw_status("readiness", "i", claims=(2, 0, 0, 0)),
            raw_status("local_fallback", "l", None, None, 1200, "unreachable", (3, 0, 0, 0))]


# Each cell's synthetic story: requests at B's tunnel as (L, answered at
# B, reply passes the reverse direction), the status samples, extras.
ECHO_STORIES = {
    "t7-i-tunnel-host-v4-asym-a": dict(reqs=[(64, 1, 1), (1168, 1, 1), (1216, 1, 1), (1440, 1, 0)],
                                       samples=_ready()),
    "t7-i-tunnel-host-v4-asym-b": dict(reqs=[(64, 1, 1), (1168, 1, 1), (1220, 1, 1)],
                                       samples=_ready()),
    "t7-i-echo-blocked": dict(reqs=[(64, 0, 0)] * 3, samples=_fallback()),
    "t7-i-ptb-blocked-echo-allowed": dict(reqs=[(64, 1, 1), (1168, 1, 1), (1360, 1, 1)],
                                          samples=_ready()),
    "t7-i-beyond-peer-segment": dict(reqs=[(64, 1, 1), (516, 1, 1), (968, 1, 1), (1168, 0, 0)],
                                     samples=_ready("echo_tunnel_plus_path", 1000)),
    "t7-i-no-responder": dict(reqs=[(64, 0, 0)] * 3, samples=_fallback()),
    "t7-i-user-ping-delivered": dict(reqs=[(64, 1, 1)], samples=_ready()[:2]),
    "t7-i-stock-wg-plain": dict(reqs=[(64, 1, 1), (1168, 1, 1)], samples=_ready(verified=2)),
    "t7-i-awg-s4-64": dict(reqs=[(64, 1, 1), (1104, 1, 1)], samples=_ready(verified=2)),
    "t7-i-ipv6-inner": dict(reqs=[(80, 1, 1), (1168, 1, 1)], samples=_ready(verified=2)),
    "t7-i-remote-handshake-observation": dict(reqs=[(64, 1, 1)], samples=_ready()[:2]),
}


def _outer(s4, kind, n, u):
    """A WireGuard data datagram payload of U `u`: S4 junk, then type 4, a
    receiver index (`kind` tells streams apart) and counter `n`."""
    head = bytes(s4) + struct.pack("<IIQ", 4, kind, n)
    return head + bytes(u - len(head))


def app_records(k, count=3, t0=None):
    """The application stream A sends B (task6_lab app-send): per packet
    (time at B's tunnel, inner IPv4 UDP packet, receiver record)."""
    app = echo_lab.APP
    src, dst = "10.250.%d.1" % k, "10.250.%d.2" % k
    out = []
    for seq in range(count):
        ts = (t0 if t0 is not None else 1000.0 * k) + 0.5 + 2.0 * seq
        data = task6_lab.payload(app["tag"], seq, app["len"])
        ip = _udp(4, src, dst, 40000, app["port"], data)
        rec = {"t": ts + 0.002, "len": len(data), "tag": app["tag"], "seq": seq,
               "sha": hashlib.sha256(data).hexdigest()}
        out.append((ts, ip, rec))
    return out


# B's TUN MTU as each unchanged peer leaves it in the lab (it is never set
# there): the kernel's default 1500 for the legacy BoringTun, amneziawg-go's
# DefaultMTU 1420 for both amneziawg-go builds.
PEER_MTU = {"old": 1500, "awg": 1420, "awg31": 1420}
PEER_LABEL = {"old": ("old_boringtun", "legacy-boringtun"), "awg": ("awg_go", "amneziawg-go"),
              "awg31": ("awg31_go", "amneziawg-go")}
# The run's record of the unchanged peers (`meta.lab.peers`) as the lab
# writes it: each executable hashed before use (the approved binaries'
# digests); both amneziawg-go labels name the one build.
OLD_SHA = "ac5637c6653808a3fd884aeacb1787df65f1e91ef14bb25f9743c232ef34068a"
AWG_SHA = "b36fcc9a5fba12595f1a7e3142e0fbd075409ff978b7b6062a1c222e1bd6906d"
_AWG_GO = {"path": "/root/ref/amneziawg-go-v3.1.20260828", "sha256": AWG_SHA,
           "go_version_m": "/root/ref/amneziawg-go-v3.1.20260828: go1.27.1\n"
                           "\tpath\tgithub.com/amnezia-vpn/amneziawg-go/v3\n"
                           "\tmod\tgithub.com/amnezia-vpn/amneziawg-go/v3\tv3.1.20260828\t\n"}
SYNTH_PEERS = {
    "old_boringtun": {"path": "/root/t7i-oldbt-ea0f5f85946ed69fcb0ad2f4dadfb46a672e1c0d"
                              "/target/release/boringtun-cli",
                      "revision": "ea0f5f85946ed69fcb0ad2f4dadfb46a672e1c0d", "sha256": OLD_SHA},
    "awg_go": dict(_AWG_GO),
    "awg31_go": dict(_AWG_GO),
}


def sealed_u(length, mtu, s4):
    """U of the datagram a WireGuard sender at TUN MTU `mtu` seals an inner
    packet of `length` (<= mtu) bytes in: the plaintext padded to a multiple
    of 16 but not past the MTU, plus 32 and S4."""
    return min(-(-length // 16) * 16, mtu) + 32 + s4


def ip_link_json(index, ifname, mtu):
    """`ip -j -d link show dev` output for a TUN, as the kernel reports it."""
    return json.dumps([{
        "ifindex": index, "ifname": ifname,
        "flags": ["POINTOPOINT", "MULTICAST", "NOARP", "UP", "LOWER_UP"], "mtu": mtu,
        "qdisc": "fq_codel", "operstate": "UNKNOWN", "linkmode": "DEFAULT",
        "group": "default", "txqlen": 500, "link_type": "none", "promiscuity": 0,
        "allmulti": 0, "min_mtu": 68, "max_mtu": 65535,
        "linkinfo": {"info_kind": "tun", "info_data": {
            "type": "tun", "pi": False, "vnet_hdr": False, "multi_queue": True,
            "persist": False}},
        "inet6_addr_gen_mode": "eui64", "num_tx_queues": 1, "num_rx_queues": 1,
        "gso_max_size": 65536, "gso_max_segs": 65535}]) + "\n"


ABSENT = object()  # a `cell` story value: cell.json does not have the field


def synth_cell(ev, cid, k, story):
    """Write cell `cid`'s witness files as a run would leave them. Story
    keys: `reqs` [(L, answered at B, reply passes back)], `samples`,
    `inits`; `withhold` {request index} drops that request's outer carrier;
    `ordinary` [(request index, inner length, seconds before it)] adds
    same-flow ordinary data and its inner delivery; `extra_outer`
    [(request index, U, seconds before it, first byte, direction)] adds
    bare datagrams; `recv` replaces the receiver record bytes; `app` the
    number of application packets; `app_wire` False drops their inner
    datagrams from B's tunnel; `ordinary_family` 4 makes `ordinary` inner
    packets IPv4 from the application address whatever the echo family;
    `repeat` [(request index, seconds after)] shows that request again on
    B's tunnel, byte for byte; `hairpin` "forwarded" adds, per request, B's
    forwarded copy (TTL - 1) and its ICMP redirect, "no_redirect" the copy
    alone, "same_ttl" an unchanged copy with the redirect; `reverse`
    [(request index, inner length, seconds before[, carried])] adds a
    B-origin packet toward A on B's tunnel and, when `carried`, the B -> A
    datagram that carries it across R (standard padding); `times` places the status samples (seconds after
    the cell's start; by default one a second after the last request);
    `bad_reply` {request index: "payload" | "length" | "seq"} makes that
    request's reply inexact; `dup_reply` {request index} shows its reply
    twice; `back_u` {request index: U} gives that reply's B -> A datagram
    that U instead of the exact seal; `s_drop` {request index} keeps that exchange off S's capture;
    `s_shift` {request index: (request, reply)} moves S's request and reply
    by those seconds (B, R and A unchanged). Every reply's B -> A datagram
    has, unless `back_u` says otherwise, the U the cell's peer seals it in
    at its TUN MTU (`sealed_u`); sender.json records that peer and MTU as a
    run does. `mtu` replaces B's MTU (both kernel records), `mtu_after` the
    one read at the stop; `sender` {key: value} replaces sender.json fields
    (None drops the file); `cell` {key: value} replaces cell.json fields
    (`ABSENT` drops one); `tun_iface` the interface B's capture report
    names, `tun_a_iface` A's; `captures` {capture file name: fn(rows) ->
    rows} changes a capture's (timestamp, raw IP packet) rows just before it
    is written -- the only input it varies, so every observation is still
    derived from the files as written.
    """
    spec = echo_lab.spec_of(cid)
    d = os.path.join(ev, "lab", cid)
    os.makedirs(d, exist_ok=True)
    family = spec["family"]
    s4 = 64 if "s4=64" in spec["awg"] else 0
    h = "%x" % k
    a4, b4 = "10.240.%d.1" % k, "10.241.%d.2" % k
    if family == 4:
        source = "10.250.%d.1" % k
        target = {"tunnel": "10.250.%d.2" % k, "beyond": "10.253.%d.10" % k,
                  "none": "10.250.%d.77" % k}[spec["target"]]
    else:
        source, target = "fd70:6:%s::1" % h, "fd70:6:%s::2" % h
    cell = {"cell": cid, "spec": spec, "k": k, "source": source, "target": target,
            "family": family, "s4": s4, "app": echo_lab.APP,
            "app_source": "10.250.%d.1" % k, "app_dest": "10.250.%d.2" % k,
            "outer_a": a4, "outer_b": b4,
            "a_routed": ["10.250.%d.1" % k, "fd70:6:%s::1" % h],
            "b_routed": ["10.250.%d.2" % k, "fd70:6:%s::2" % h]}
    cell.update(story.get("cell", {}))
    with open(os.path.join(d, "cell.json"), "w") as f:
        json.dump({key: v for key, v in cell.items() if v is not ABSENT}, f, sort_keys=True)
    ifname = "t7i%db" % k
    mtu = story.get("mtu", PEER_MTU[spec["peer"]])
    label, kind = PEER_LABEL[spec["peer"]]
    sender = {"peer": spec["peer"], "label": label, "kind": kind,
              "binary_sha256": SYNTH_PEERS[label]["sha256"],
              "device_keys": spec["awg"], "ifname": ifname,
              "link_before": ip_link_json(100 + k, ifname, mtu),
              "link_after": ip_link_json(100 + k, ifname, story.get("mtu_after", mtu))}
    if "sender" in story and story["sender"] is not None:
        sender.update(story["sender"])
    if story.get("sender", {}) is not None:
        with open(os.path.join(d, "sender.json"), "w") as f:
            json.dump(sender, f, indent=1, sort_keys=True)
    t0 = 1000.0 * k
    phases = {"t_send": t0 + 0.4, "t_app": t0 + 0.45, "t_observe_end": t0 + 100,
              "t_idle_start": None, "t_idle_end": None, "t_stop": t0 + 100.5}
    if spec["observe_handshakes"]:
        phases.update(t_idle_start=t0 + 101, t_idle_end=t0 + 301, t_stop=t0 + 301.5)
    with open(os.path.join(d, "phases.json"), "w") as f:
        json.dump(phases, f)
    times = story.get("times") or [10 + len(story["reqs"]) + i
                                   for i in range(len(story["samples"]))]
    samples = [[t0 + times[i], st] for i, st in enumerate(story["samples"])]
    with open(os.path.join(d, "status-trace.json"), "w") as f:
        json.dump({"samples": samples}, f)
    ra, rb, tun_b, at_s = [], [], [], []
    app = app_records(k, story.get("app", 3))
    with open(os.path.join(d, "recv-b.jsonl"), "wb") as f:
        if "recv" in story:
            f.write(story["recv"])
        else:
            for _, _, rec in app:
                f.write((json.dumps(rec) + "\n").encode())
    for j, (ts, ip, _) in enumerate(app):
        outer = _outer(s4, 8, j + 1, 32 + -(-len(ip) // 16) * 16 + s4)
        ra.append((ts - 0.02, _udp(4, a4, b4, task6_lab.WG_A, task6_lab.WG_B, outer)))
        rb.append((ts - 0.01, _udp(4, a4, b4, task6_lab.WG_A, task6_lab.WG_B, outer)))
        if story.get("app_wire", True):
            tun_b.append((ts, ip))
    for i, (length, answered, back) in enumerate(story["reqs"]):
        t = t0 + 10 + i
        nonce = bytes([i + 1]) * 16
        req = _echo(family, source, target, length, True, 0x4321, i + 1, nonce)
        rep = _echo(family, target, source, length, False, 0x4321, i + 1, nonce)
        bad = story.get("bad_reply", {}).get(i)
        if bad == "payload":
            rep = _echo(family, target, source, length, False, 0x4321, i + 1, bytes([0xEE]) * 16)
        elif bad == "length":
            rep = _echo(family, target, source, length - 16, False, 0x4321, i + 1, nonce)
        elif bad == "seq":
            rep = _echo(family, target, source, length, False, 0x4321, i + 2, nonce)
        if i not in story.get("withhold", ()):
            outer = _outer(s4, 7, i + 1, length + 32 + s4)
            ra.append((t - 0.02, _udp(4, a4, b4, task6_lab.WG_A, task6_lab.WG_B, outer)))
            rb.append((t - 0.01, _udp(4, a4, b4, task6_lab.WG_A, task6_lab.WG_B, outer)))
        tun_b.append((t, req))
        if (spec["target"] == "beyond" and length <= echo_lab.SEGMENT_MTU
                and i not in story.get("s_drop", ())):
            dq, dp = story.get("s_shift", {}).get(i, (0, 0))
            at_s.append((t + 0.001 + dq, _echo(family, source, target, length, True, 0x4321,
                                               i + 1, nonce, 62)))
            at_s.append((t + 0.002 + dp, rep))
        if answered:
            tun_b.append((t + 0.003, rep))
            if i in story.get("dup_reply", ()):
                tun_b.append((t + 0.004, rep))
        for idx, after in story.get("repeat", ()):
            if idx == i:
                tun_b.append((t + after, req))
        hp = story.get("hairpin")
        if hp:
            copy = bytearray(req)
            if hp != "same_ttl":
                copy[8] -= 1
                copy[10:12] = bytes(2)
                copy[10:12] = struct.pack("!H", _csum(bytes(copy[:20])))
            tun_b.append((t + 0.0002, bytes(copy)))
            if hp != "no_redirect":
                body = bytearray(struct.pack("!BBHI", 5, 1, 0, 0) + req[:28])
                body[2:4] = struct.pack("!H", _csum(bytes(body)))
                tun_b.append((t + 0.0001, _ip(4, "10.250.%d.2" % k, source, 1, bytes(body))))
        if back:
            back_outer = _outer(s4, 9, i + 1,
                                story.get("back_u", {}).get(i, sealed_u(length, mtu, s4)))
            back_pkt = _udp(4, b4, a4, task6_lab.WG_B, task6_lab.WG_A, back_outer)
            rb.append((t + 0.005, back_pkt))
            ra.append((t + 0.01, back_pkt))
    for n, (i, inner_len, before) in enumerate(story.get("ordinary", ())):
        t = t0 + 10 + i - before
        body = bytes(inner_len - 28)
        ip = _udp(4, "10.250.%d.1" % k, "10.250.%d.2" % k, 40001, 7000, body)
        if family == 6 and story.get("ordinary_family", 6) == 6:
            ip = _ip(6, source, target, 17, struct.pack("!HHHH", 40001, 7000, inner_len - 40, 0)
                     + bytes(inner_len - 48))
        outer = _outer(s4, 10, n + 1, inner_len + 32 + s4)
        ra.append((t - 0.02, _udp(4, a4, b4, task6_lab.WG_A, task6_lab.WG_B, outer)))
        rb.append((t - 0.01, _udp(4, a4, b4, task6_lab.WG_A, task6_lab.WG_B, outer)))
        tun_b.append((t, ip))
    for n, (i, inner_len, before, *carried) in enumerate(story.get("reverse", ())):
        t = t0 + 10 + i - before
        tun_b.append((t, _udp(4, "10.250.%d.2" % k, "10.250.%d.1" % k, 7000, 40001,
                              bytes(inner_len - 28))))
        if carried and carried[0]:
            outer = _outer(s4, 11, n + 1, 32 + -(-inner_len // 16) * 16 + s4)
            pkt = _udp(4, b4, a4, task6_lab.WG_B, task6_lab.WG_A, outer)
            rb.append((t + 0.001, pkt))
            ra.append((t + 0.006, pkt))
    for n, (i, u, before, first, direction) in enumerate(story.get("extra_outer", ())):
        t = t0 + 10 + i - before
        payload = bytes([first]) + bytes(3) + struct.pack("<IQ", 11, n + 1) + bytes(u - 16)
        if direction == "ab":
            pkt = _udp(4, a4, b4, task6_lab.WG_A, task6_lab.WG_B, payload)
        else:
            pkt = _udp(4, b4, a4, task6_lab.WG_B, task6_lab.WG_A, payload)
        ra.append((t - 0.01, pkt))
        rb.append((t, pkt))
    for j, when in enumerate(story.get("inits", ())):
        init = bytes([1, 0, 0, 0]) + struct.pack("<I", j + 1) + bytes(140)
        pkt = _udp(4, b4, a4, task6_lab.WG_B, task6_lab.WG_A, init)
        ra.append((t0 + when, pkt))
        rb.append((t0 + when - 0.001, pkt))
    edit = story.get("captures", {})
    rows = lambda name, packets: edit.get(name, list)(list(packets))  # noqa: E731
    write_capture(os.path.join(d, "ra.pcap"), rows("ra.pcap", ra))
    write_capture(os.path.join(d, "rb.pcap"), rows("rb.pcap", rb))
    write_capture(os.path.join(d, "tun-a.pcap"), rows("tun-a.pcap", []),
                  iface=story.get("tun_a_iface", "t7i%da" % k))
    write_capture(os.path.join(d, "tun-b.pcap"), rows("tun-b.pcap", tun_b),
                  iface=story.get("tun_iface", ifname))
    if spec["target"] == "beyond":
        write_capture(os.path.join(d, "s.pcap"), rows("s.pcap", at_s))
    if spec["ping"]:
        with open(os.path.join(d, "ping-a.json"), "w") as f:
            json.dump({"rc": 0, "stdout": "64 bytes from x\n" * 3,
                       "status": raw_status("capability", "e")}, f)
    if spec["observe_handshakes"]:
        with open(os.path.join(d, "status-after-idle.json"), "w") as f:
            json.dump(raw_status("base", "i", secondary_state="ready", claims=(4, 4, 4, 0)), f)


class EchoRecorded:
    """A complete synthetic 7.I run: every cell's witness files, the
    observations the stage derives from them and its witness inventory,
    recorded by the stage's own `finish` and sealed as the wrapper seals it.
    `stories` replaces cells' stories (a measured failure is a consistent
    story whose witnesses miss a check)."""

    def __init__(self, test, stories=None, failed_named=(), peers=SYNTH_PEERS):
        """`peers` is the run's record of the peer binaries (`meta.lab.peers`;
        None: the run recorded none)."""
        self.repo, self.candidate, self.tree = echo_candidate_repo()
        peers = copy.deepcopy(peers)
        self.dir = tempfile.mkdtemp(prefix="t7i-")
        test.addCleanup(shutil.rmtree, self.dir, True)
        sec = echo_section()
        all_stories = dict(ECHO_STORIES)
        all_stories["t7-i-remote-handshake-observation"] = dict(
            all_stories["t7-i-remote-handshake-observation"], inits=(166.663, 229.913, 293.413))
        all_stories.update(stories or {})
        cells, wit = {}, {}
        for k, c in enumerate(sec["cells"], 1):
            synth_cell(self.dir, c["id"], k, all_stories[c["id"]])
            try:
                cells[c["id"]] = echo_lab.derive(self.dir, c["id"], peers)
                wit[c["id"]] = echo_lab.inventory(self.dir, c["id"])
            except echo_stage.WITNESS_FAILURES as e:
                # As the runner records a cell whose witnesses do not derive.
                cells[c["id"]] = {"cell": c["id"], "incomplete": "setup: %s: %s"
                                  % (type(e).__name__, e)}
        with open(os.path.join(self.dir, "lab-observations.json"), "w") as f:
            json.dump(cells, f, indent=1, sort_keys=True)
        with open(os.path.join(self.dir, echo_stage.WITNESSES), "w") as f:
            json.dump({"schema": 1, "harness": echo_stage.HARNESS_VERSION,
                       "stage": echo_stage.STAGE, "candidate": self.candidate, "cells": wit},
                      f, indent=1, sort_keys=True)
        names = sec["named_tests"]["names"]
        write_named(self.dir, named_log(names, failed_named), "")
        for n in ("host-state-before.txt", "host-state-after.txt"):
            with open(os.path.join(self.dir, n), "w") as f:
                f.write("same host\n")
        ident, bad = echo_stage.verify_identity(MANIFEST, self.repo, self.candidate)
        test.assertEqual(bad, [])
        meta = {"harness": echo_stage.HARNESS_VERSION, "stage": echo_stage.STAGE,
                "candidate": self.candidate, "base": "b" * 40, "candidate_tree": self.tree,
                "identity": ident, "identity_candidate": self.candidate,
                "identity_verified": True, "manifest_sha256": sha(MANIFEST),
                "named_tests": named_info(len(names), 101 if failed_named else 0),
                "lab": {"tag": "t7i"}}
        if peers is not None:
            meta["lab"]["peers"] = peers
        with contextlib.redirect_stdout(io.StringIO()):
            self.code = echo_stage.finish(self.dir, sec, meta)
        self.seal(self.code, self.code)

    def rebind(self, cid):
        """Bind cell `cid`'s files as they now are, keep the recorded
        observations, and produce and seal the verdict anew."""
        with open(self.path(echo_stage.WITNESSES)) as f:
            doc = json.load(f)
        doc["cells"][cid] = echo_lab.inventory(self.dir, cid)
        with open(self.path(echo_stage.WITNESSES), "w") as f:
            json.dump(doc, f, indent=1, sort_keys=True)
        with open(self.path("results.json")) as f:
            meta = json.load(f)["meta"]
        with contextlib.redirect_stdout(io.StringIO()):
            self.code = echo_stage.finish(self.dir, echo_section(), meta)
        self.seal(self.code, self.code)

    def path(self, name):
        return os.path.join(self.dir, *name.split("/"))

    def seal(self, matrix_exit, harness_exit):
        rec = {"schema": 1, "completed": True, "host_state": "unchanged",
               "matrix_exit": matrix_exit, "harness_exit": harness_exit,
               "results_sha256": sha(self.path("results.json")),
               "before_sha256": sha(self.path("host-state-before.txt")),
               "after_sha256": sha(self.path("host-state-after.txt"))}
        with open(self.path(matrix.CLEANUP_RECORD), "w") as f:
            json.dump(rec, f, indent=1, sort_keys=True)

    def cli(self, candidate=None, stage="echo", ev=None):
        cmd = [sys.executable, "-B", MATRIX_CLI, "--evaluate", "--scenarios", MANIFEST,
               "--candidate", candidate or self.candidate, "--repo", self.repo,
               "--evidence-dir", ev or self.dir]
        if stage:
            cmd += ["--stage", stage]
        r = subprocess.run(cmd, capture_output=True, text=True)
        return r.returncode, r.stdout


class EchoManifestTests(unittest.TestCase):
    def test_echo_section_valid_and_complete(self):
        self.assertEqual(echo_stage.validate(manifest()), [])
        ids = [c["id"] for c in echo_section()["cells"]]
        self.assertEqual(sorted(ids), sorted(echo_stage.MANDATORY_CELLS + echo_stage.DIAGNOSTIC_CELLS))
        self.assertEqual(tuple(echo_lab.MANDATORY), echo_stage.MANDATORY_CELLS)
        for n in echo_stage.REQUIRED_NAMED:
            self.assertIn(n, echo_section()["named_tests"]["names"])

    def test_hints_stage_unchanged_by_the_echo_section(self):
        self.assertEqual(matrix.validate(manifest()), [])
        self.assertEqual(matrix.STAGE, "7.L")

    def test_invalid_echo_sections(self):
        for edit, why in (
            (lambda s: s.pop("cells"), "cells"),
            (lambda s: s["cells"].pop(0), "missing"),
            (lambda s: s["named_tests"]["names"].pop(0), "required named"),
            (lambda s: s["cells"][0].update(mandatory=False), "mandatory"),
            (lambda s: s["cells"][-1].update(mandatory=True), "mandatory"),
            (lambda s: s["cells"][0].update(observations=["status"]), "observations"),
            (lambda s: s["cells"][0]["checks"].append({"metric": "x", "op": "~", "value": 1}), "op"),
            (lambda s: s["cells"][0].update(expected_status="PASS"), "outcome key"),
            (lambda s: s.update(stage="7.L"), "7.I"),
        ):
            m = manifest()
            edit(m["echo"])
            errors = echo_stage.validate(m)
            self.assertTrue(any(why in e for e in errors), (why, errors))


class EchoEvaluationTests(unittest.TestCase):
    def test_all_pass(self):
        sec = echo_section()
        cells = {c["id"]: echo_satisfying(c) for c in sec["cells"]}
        named = {n: "passed" for n in sec["named_tests"]["names"]}
        self.assertEqual(echo_stage.evaluate(sec, cells, named)["exit"], 0)

    def test_failure_incomplete_and_diagnostic(self):
        sec = echo_section()
        named = {n: "passed" for n in sec["named_tests"]["names"]}
        base = {c["id"]: echo_satisfying(c) for c in sec["cells"]}
        cells = copy.deepcopy(base)
        cells["t7-i-tunnel-host-v4-asym-a"]["observed"]["i_confirmed_max"] = 1300
        self.assertEqual(echo_stage.evaluate(sec, cells, named)["exit"], 1)
        cells = copy.deepcopy(base)
        cells["t7-i-ipv6-inner"] = {"incomplete": "setup: no peer"}
        self.assertEqual(echo_stage.evaluate(sec, cells, named)["exit"], 3)
        cells = copy.deepcopy(base)
        del cells["t7-i-remote-handshake-observation"]
        res = echo_stage.evaluate(sec, cells, named)
        self.assertEqual(res["exit"], 0, "the diagnostic cell never gates")
        self.assertEqual(res["cells"]["t7-i-remote-handshake-observation"]["status"], "INCOMPLETE")
        failed = dict(named)
        failed[echo_stage.REQUIRED_NAMED[0]] = "failed"
        self.assertEqual(echo_stage.evaluate(sec, base, failed)["exit"], 1)
        self.assertEqual(echo_stage.evaluate(sec, base, None)["exit"], 3)

    def test_status_parser_is_exact(self):
        st = {"pmtu_secondary_claims": "requests:3,claimed:2,verified:1,unowned:0",
              "pmtu_claimed_unmatched": ",".join("%s:0" % n for n in echo_lab.UNMATCHED)}
        self.assertEqual(echo_lab.summarize(st)["claims"]["verified"], 1)
        for bad in ("requests:3,claimed:2,verified:1", "requests:3,claimed:2,unowned:0,verified:1",
                    "requests:x,claimed:2,verified:1,unowned:0"):
            with self.assertRaises(echo_lab.SetupError):
                echo_lab.summarize(dict(st, pmtu_secondary_claims=bad))
        with self.assertRaises(echo_lab.SetupError):
            echo_lab.summarize({})

    def test_oracle_judges_layout_and_replies(self):
        import task7_vectors as vec
        req = vec.request(516, 4)
        rep = vec.reply(req)
        self.assertTrue(echo_lab.echo_fields(req)["df"])
        f = echo_lab.echo_fields(rep)
        self.assertEqual((f["type"], f["src"]), ("reply", "10.77.0.1"))


def dgram(ts, u, digest, sport=task6_lab.WG_A, dport=task6_lab.WG_B, first=4, s4=0):
    head = bytes(s4) + bytes([first]) + bytes(15)
    return {"ts": ts, "sport": sport, "dport": dport, "u": u, "first": head[0],
            "head": head.hex(), "digest": digest}


def req(ts, length, digest="r"):
    return (ts, length, digest)


class EchoMappingTests(unittest.TestCase):
    """A carrier is accepted only under verified isolation: exactly one
    same-size A -> B data datagram in the window, the bytes R received from
    A, and no other inner packet from A that it could carry."""

    def setUp(self):
        self.request = req(10.0, 516)
        self.inner = [(10.0, 516, "r")]

    def test_unique_genuine_carrier_is_named(self):
        m = echo_lab.mapping([dgram(9.98, 548, "x")], [dgram(9.99, 548, "x")],
                             [self.request], self.inner, 0)
        self.assertTrue(m["mapped"])
        self.assertEqual(m["carriers"][0]["outer_sha256_prefix"], "x")
        self.assertEqual(m["carriers"][0]["dt_ms"], 10.0)
        # S4: the data type sits after the S4 junk; the size includes it.
        m = echo_lab.mapping([dgram(9.98, 612, "x", s4=64)], [dgram(9.99, 612, "x", s4=64)],
                             [self.request], self.inner, 64)
        self.assertTrue(m["mapped"])

    def test_coordinator_fixture_no_data_message(self):
        # One unrelated U548 inside the window whose first byte names no
        # data message on the plain profile: no carrier at all.
        m = echo_lab.mapping([dgram(9.980, 548, "x", first=9)], [dgram(9.990, 548, "x", first=9)],
                             [self.request], self.inner, 0)
        self.assertIs(m["mapped"], False)
        self.assertEqual(m["unmapped_lens"], [516])

    def test_same_flow_ordinary_data_inside_window_is_unproven(self):
        # A valid same-flow data message of the same size and its unrelated
        # inner delivery inside the window; the echo's own carrier withheld.
        m = echo_lab.mapping([dgram(9.980, 548, "o")], [dgram(9.990, 548, "o")],
                             [self.request], self.inner + [(9.995, 516, "u")], 0)
        self.assertNotIn("mapped", m)
        self.assertEqual(m["unproven"], [{"len": 516, "candidates": 1, "competing_inner": 1}])
        # Even with the real carrier present the two cannot be told apart.
        m = echo_lab.mapping([dgram(9.980, 548, "o"), dgram(9.985, 548, "x")],
                             [dgram(9.990, 548, "o"), dgram(9.991, 548, "x")],
                             [self.request], self.inner + [(9.995, 516, "u")], 0)
        self.assertNotIn("mapped", m)

    def test_same_flow_same_size_outside_window(self):
        m = echo_lab.mapping([dgram(2.0, 548, "u")], [dgram(2.01, 548, "u")],
                             [self.request], self.inner + [(2.02, 516, "u")], 0)
        self.assertIs(m["mapped"], False)

    def test_competing_witnesses_without_unique_assignment(self):
        m = echo_lab.mapping([dgram(9.97, 548, "x"), dgram(9.98, 548, "y")],
                             [dgram(9.98, 548, "x"), dgram(9.99, 548, "y")],
                             [self.request], self.inner, 0)
        self.assertNotIn("mapped", m)
        self.assertEqual(m["unproven"][0]["candidates"], 2)

    def test_wrong_direction_and_other_flow(self):
        for d in (dgram(9.99, 548, "v", sport=task6_lab.WG_B, dport=task6_lab.WG_A),
                  dgram(9.99, 548, "v", sport=1234)):
            m = echo_lab.mapping([dict(d, ts=9.98)], [d], [self.request], self.inner, 0)
            self.assertIs(m["mapped"], False)

    def test_bytes_must_match_what_r_received_from_a(self):
        m = echo_lab.mapping([dgram(9.98, 548, "x")], [dgram(9.99, 548, "y")],
                             [self.request], self.inner, 0)
        self.assertIs(m["mapped"], False)
        m = echo_lab.mapping([dgram(9.995, 548, "x")], [dgram(9.99, 548, "x")],
                             [self.request], self.inner, 0)
        self.assertIs(m["mapped"], False)

    def test_one_datagram_serves_one_request(self):
        reqs = [req(10.0, 516, "r1"), req(10.2, 516, "r2")]
        inner = [(10.0, 516, "r1"), (10.2, 516, "r2")]
        m = echo_lab.mapping([dgram(9.98, 548, "x")], [dgram(9.99, 548, "x")], reqs, inner, 0)
        self.assertNotEqual(m.get("mapped"), True)

    def test_header_protected_profile_still_needs_isolation(self):
        # The type byte is masked: isolation alone decides.
        m = echo_lab.mapping([dgram(9.98, 548, "x", first=0x9C)], [dgram(9.99, 548, "x", first=0x9C)],
                             [self.request], self.inner, 0, type_known=False)
        self.assertTrue(m["mapped"])
        m = echo_lab.mapping([dgram(9.98, 548, "x", first=0x9C)], [dgram(9.99, 548, "x", first=0x9C)],
                             [self.request], self.inner + [(9.995, 516, "u")], 0, type_known=False)
        self.assertNotIn("mapped", m)

    def test_only_established_copies_are_discounted(self):
        reqs = [req(10.0, 64, "h"), req(10.0005, 64, "h")]
        inner = [(10.0, 64, "h"), (10.0005, 64, "h")]
        # An identical repeat with no forwarding evidence: two arrivals, one
        # carrier -- unproven, never a pass.
        m = echo_lab.mapping([dgram(9.98, 96, "x")], [dgram(9.99, 96, "x")], reqs, inner, 0)
        self.assertNotIn("mapped", m)
        self.assertEqual((m["observed"], m["requests"], m["hairpin_copies"]), (2, 2, 0))
        # The same pair with the second established as a forwarded copy.
        m = echo_lab.mapping([dgram(9.98, 96, "x")], [dgram(9.99, 96, "x")], reqs, inner, 0,
                             copies={(10.0005, "h")})
        self.assertEqual((m["mapped"], m["observed"], m["requests"], m["hairpin_copies"]),
                         (True, 2, 1, 1))

    def test_one_outer_payload_carries_one_request(self):
        # PR #129 F7-A: two requests a second apart; the second's only
        # candidate repeats the first's outer payload (a delayed copy seen
        # on both sides of R). One datagram cannot carry both: unproven,
        # not a measured failure and not a second carrier.
        reqs = [req(10.0, 516, "r1"), req(11.0, 516, "r2")]
        inner = [(10.0, 516, "r1"), (11.0, 516, "r2")]
        m = echo_lab.mapping([dgram(9.98, 548, "x"), dgram(10.98, 548, "x")],
                             [dgram(9.99, 548, "x"), dgram(10.99, 548, "x")], reqs, inner, 0)
        self.assertNotIn("mapped", m)
        self.assertEqual((m["proven"], m["unproven"]),
                         (1, [{"len": 516, "candidates": 0, "competing_inner": 0,
                               "reused_outer": 1}]))
        # Distinct payloads of the same size: both proven.
        m = echo_lab.mapping([dgram(9.98, 548, "x"), dgram(10.98, 548, "y")],
                             [dgram(9.99, 548, "x"), dgram(10.99, 548, "y")], reqs, inner, 0)
        self.assertEqual((m["mapped"], m["proven"]), (True, 2))
        # One datagram seen twice before its own request is one candidate.
        m = echo_lab.mapping([dgram(9.98, 548, "x")], [dgram(9.99, 548, "x"), dgram(9.995, 548, "x")],
                             [self.request], self.inner, 0)
        self.assertEqual((m["mapped"], m["proven"], m["carriers"][0]["dt_ms"]), (True, 1, 10.0))
        # No candidate row at all stays a measured failure.
        m = echo_lab.mapping([dgram(9.98, 548, "x")], [dgram(9.99, 548, "x")], reqs, inner, 0)
        self.assertEqual((m["mapped"], m["unmapped_lens"]), (False, [516]))

    def test_first_crossing_decides(self):
        # A payload R's B side showed, or R received, long before the window
        # is a repeat; one R's B side showed before R received it is a
        # candidate that proves nothing.
        case = lambda ra, rb: echo_lab.mapping(  # noqa: E731
            [dgram(t, 548, "x") for t in ra], [dgram(t, 548, "x") for t in rb],
            [self.request], self.inner, 0)
        for ra, rb, why in (
                ([7.0, 9.98], [7.01, 9.99], {"candidates": 0, "earlier_outer": 1}),
                ([7.0, 9.98], [9.99], {"candidates": 0, "earlier_outer": 1}),
                ([9.98], [7.01, 9.99], {"candidates": 0, "earlier_outer": 1}),
                ([9.985], [9.98, 9.99], {"candidates": 1, "out_of_order": 1})):
            m = case(ra, rb)
            self.assertNotIn("mapped", m)
            self.assertEqual(m["unproven"], [dict(why, len=516, competing_inner=0)])
        self.assertEqual(case([9.98, 11.0], [9.99, 11.01])["carriers"][0]["dt_ms"], 10.0)
        self.assertIs(case([7.0], [7.01])["mapped"], False)

    def test_addresses_bind_both_sides_when_given(self):
        own = {"src": "192.0.2.1", "dst": "192.0.2.2"}
        for ra, rb, mapped in ((own, own, True), (dict(own, dst="192.0.2.9"), own, False),
                               (dict(own, src="192.0.2.9"), own, False),
                               (own, dict(own, dst="192.0.2.9"), False),
                               (own, dict(own, src="192.0.2.9"), False)):
            rows = [dict(dgram(9.98, 548, "x"), **ra)], [dict(dgram(9.99, 548, "x"), **rb)]
            m = echo_lab.mapping(*rows, [self.request], self.inner, 0, a_addr="192.0.2.1",
                                 b_addr="192.0.2.2")
            self.assertIs(m["mapped"], mapped)
            self.assertTrue(echo_lab.mapping(*rows, [self.request], self.inner, 0)["mapped"])

    def test_other_family_traffic_competes(self):
        # The IPv6 echo's carrier withheld; a same-flow IPv4 packet of that
        # size and its delivery inside the window: unproven.
        m = echo_lab.mapping([dgram(9.98, 1200, "o")], [dgram(9.99, 1200, "o")],
                             [req(10.0, 1168, "e6")],
                             [(10.0, 1168, "e6"), (9.995, 1168, "v4")], 0)
        self.assertNotIn("mapped", m)


class EchoForwardingEvidenceTests(unittest.TestCase):
    """A repeated request is discounted only when B's tunnel shows B
    forwarding it: TTL exactly one lower, a valid checksum, and B's ICMP
    redirect quoting the request."""

    def run_capture(self, packets):
        d = tempfile.mkdtemp(prefix="t7i-fwd-")
        self.addCleanup(shutil.rmtree, d, True)
        p = os.path.join(d, "tun-b.pcap")
        write_capture(p, packets)
        return echo_lab.forwarded_copies(p, "10.250.1.1", "10.250.1.77", {"10.250.1.2"})

    def parts(self):
        r = _echo(4, "10.250.1.1", "10.250.1.77", 64, True, 7, 1, bytes([3]) * 16)
        c = bytearray(r)
        c[8] -= 1
        c[10:12] = bytes(2)
        c[10:12] = struct.pack("!H", _csum(bytes(c[:20])))
        body = bytearray(struct.pack("!BBHI", 5, 1, 0, 0) + r[:28])
        body[2:4] = struct.pack("!H", _csum(bytes(body)))
        red = _ip(4, "10.250.1.2", "10.250.1.1", 1, bytes(body))
        return r, bytes(c), red

    def test_forwarded_copy_with_redirect(self):
        r, c, red = self.parts()
        self.assertNotEqual(c, r)
        self.assertEqual(echo_lab.forwarding_digest(c), echo_lab.forwarding_digest(r))
        copies, pairs = self.run_capture([(10.0, r), (10.0001, red), (10.0002, c)])
        self.assertEqual(copies, {(10.0002, echo_lab.forwarding_digest(c))})
        self.assertEqual((pairs[0]["ttl_in"], pairs[0]["ttl_copy"]), (64, 63))

    def test_unsubstantiated_repeats_are_not_copies(self):
        r, c, red = self.parts()
        other = _echo(4, "10.250.1.1", "10.250.1.77", 64, True, 7, 2, bytes([4]) * 16)
        for name, pkts in (
                ("identical repeat with a redirect", [(10.0, r), (10.0001, red), (10.01, r)]),
                ("identical repeat, no redirect", [(10.0, r), (10.01, r)]),
                ("hop change, no redirect", [(10.0, r), (10.0002, c)]),
                ("redirect quoting another request", [(10.0, r), (10.0001, self.parts()[2].replace(
                    r[:28], other[:28])), (10.0002, c)]),
                ("copy after the window", [(10.0, r), (10.0001, red), (11.5, c)])):
            copies, _ = self.run_capture(pkts)
            self.assertEqual(copies, set(), name)


def synth_one(test, cid, **story_edit):
    """One synthetic cell's witnesses in a fresh directory, as a producer
    leaves them before sealing; its index in the manifest is its k."""
    ev = tempfile.mkdtemp(prefix="t7i-one-")
    test.addCleanup(shutil.rmtree, ev, True)
    k = [c["id"] for c in echo_section()["cells"]].index(cid) + 1
    story = dict(ECHO_STORIES[cid], **story_edit)
    synth_cell(ev, cid, k, story)
    return ev, k


def cell_verdict(ev, cid):
    """The production derivation and the manifest cell evaluator."""
    cell = {c["id"]: c for c in echo_section()["cells"]}[cid]
    try:
        obs = echo_lab.derive(ev, cid, SYNTH_PEERS)
    except echo_stage.WITNESS_FAILURES as e:
        return None, matrix.evaluate_cell(cell, {"incomplete": str(e)})
    return obs, matrix.evaluate_cell(cell, obs)


class EchoDeliveryTests(unittest.TestCase):
    """Q1: application delivery is counted from valid records of the
    configured stream, each corroborated by B's tunnel capture."""

    cid = "t7-i-tunnel-host-v4-asym-a"

    def verdict(self, **edit):
        ev, k = synth_one(self, self.cid, **edit)
        return cell_verdict(ev, self.cid), k

    def test_valid_delivery_passes(self):
        (obs, (st, why)), _ = self.verdict()
        self.assertEqual((st, obs["delivered_b"], obs["app_b"]["records"]), ("PASS", 3, 3))

    def test_unusable_records_cannot_establish_delivery(self):
        k = [c["id"] for c in echo_section()["cells"]].index(self.cid) + 1
        good = app_records(k, 1)[0][2]
        cases = {
            "null": b"null\n",
            "empty object": b"{}\n",
            "truncated line": (json.dumps(good) + "\n").encode()[:-9],
            "wrong traffic": (json.dumps(dict(good, tag=9)) + "\n").encode(),
            "wrong length": (json.dumps(dict(good, len=50)) + "\n").encode(),
            "incorrect payload digest": (json.dumps(dict(good, sha="0" * 64)) + "\n").encode(),
            "extra field": (json.dumps(dict(good, x=1)) + "\n").encode(),
            "boolean sequence": (json.dumps(dict(good, seq=True)) + "\n").encode(),
            "before the sender started": (json.dumps(dict(good, t=good["t"] - 10)) + "\n").encode(),
        }
        for name, body in cases.items():
            (obs, (st, why)), _ = self.verdict(recv=body)
            self.assertEqual(st, "INCOMPLETE", (name, why))
            self.assertIsNone(obs, name)

    def test_record_without_the_datagram_on_the_tunnel(self):
        (obs, (st, why)), _ = self.verdict(app_wire=False)
        self.assertEqual(st, "INCOMPLETE", why)
        self.assertIn("no matching inner datagram", why[0])

    def test_record_past_the_capture_horizon_is_not_counted(self):
        # The receiver got a packet after the tunnel capture's last written
        # packet (tcpdump still held it when stopped): reported apart,
        # never a delivery and never corrupt.
        k = [c["id"] for c in echo_section()["cells"]].index(self.cid) + 1
        recs = [r for _, _, r in app_records(k, 3)]
        late = dict(recs[-1], seq=3, t=1000.0 * k + 100.4,
                    sha=hashlib.sha256(task6_lab.payload(1, 3, 100)).hexdigest())
        body = "".join(json.dumps(r) + chr(10) for r in recs + [late]).encode()
        (obs, (st, why)), _ = self.verdict(recv=body)
        self.assertEqual((st, obs["delivered_b"], obs["app_b"]["after_horizon"]), ("PASS", 3, 1))
        # A forged record past the horizon alone establishes nothing.
        (obs, (st, why)), _ = self.verdict(recv=(json.dumps(late) + chr(10)).encode(), app_wire=False)
        self.assertEqual((st, obs["delivered_b"]), ("FAIL", 0))

    def test_valid_empty_record_is_a_measured_zero(self):
        # A valid empty receive log with a good capture: zero deliveries, a
        # measured failure of the delivery check, not corrupt evidence.
        (obs, (st, why)), _ = self.verdict(recv=b"", app_wire=False)
        self.assertEqual((st, obs["delivered_b"]), ("FAIL", 0))
        self.assertEqual(why, ["delivered_b = 0, not >= 1"])


# An unproven carrier leaves the confirmation it supports unwitnessed too.
CONF = "missing metric confirmations.supported"


class EchoCarrierDerivationTests(unittest.TestCase):
    """Q2 through the production derivation of complete synthetic witness
    files, before any sealing."""

    cid = "t7-i-tunnel-host-v4-asym-a"

    def test_genuine_carriers_pass(self):
        ev, _ = synth_one(self, self.cid)
        obs, (st, why) = cell_verdict(ev, self.cid)
        self.assertEqual(st, "PASS", why)
        self.assertEqual(obs["mapping"]["proven"], len(ECHO_STORIES[self.cid]["reqs"]))

    def test_withheld_carrier_with_same_flow_traffic_is_incomplete(self):
        ev, _ = synth_one(self, self.cid, withhold={1}, ordinary=[(1, 1168, 0.2)])
        obs, (st, why) = cell_verdict(ev, self.cid)
        self.assertEqual(st, "INCOMPLETE", why)
        self.assertEqual(why, ["missing metric mapping.mapped", CONF])

    def test_withheld_carrier_alone_is_a_measured_failure(self):
        ev, _ = synth_one(self, self.cid, withhold={1})
        obs, (st, why) = cell_verdict(ev, self.cid)
        self.assertEqual((st, why), ("FAIL", ["mapping.mapped = False, not == True", CONF]))

    def test_competing_carriers_are_incomplete(self):
        ev, _ = synth_one(self, self.cid, extra_outer=[(1, 1200, 0.1, 4, "ab")])
        obs, (st, why) = cell_verdict(ev, self.cid)
        self.assertEqual(st, "INCOMPLETE", why)

    def test_wrong_direction_traffic_cannot_substitute(self):
        ev, _ = synth_one(self, self.cid, withhold={1}, extra_outer=[(1, 1200, 0.1, 4, "ba")])
        obs, (st, why) = cell_verdict(ev, self.cid)
        self.assertEqual(st, "FAIL", why)

    def test_no_responder_hairpin_is_a_separate_diagnostic(self):
        cid = "t7-i-no-responder"
        checks = {c["id"]: c for c in echo_section()["cells"]}[cid]["checks"]
        self.assertNotIn("mapping.mapped", [c["metric"] for c in checks])
        ev, _ = synth_one(self, cid, hairpin="forwarded")
        obs, (st, why) = cell_verdict(ev, cid)
        self.assertEqual(st, "PASS", why)
        mp = obs["mapping"]
        self.assertEqual((obs["oracle"]["requests"], mp["observed"], mp["requests"], mp["proven"],
                          mp["hairpin_copies"], len(mp["forwarding_evidence"])), (6, 6, 3, 3, 3, 3))
        # Unsubstantiated repeats there: no copy is discounted and the
        # mapping is not proven (the cell has no mapping check).
        for hp in ("same_ttl", "no_redirect"):
            ev, _ = synth_one(self, cid, hairpin=hp)
            obs, (st, why) = cell_verdict(ev, cid)
            self.assertEqual((st, obs["mapping"]["hairpin_copies"]), ("PASS", 0), hp)
            self.assertNotIn("mapped", obs["mapping"], hp)

    def test_identical_repeat_in_tunnel_host_cell_is_incomplete(self):
        ev, _ = synth_one(self, self.cid, repeat=[(0, 0.010)])
        obs, (st, why) = cell_verdict(ev, self.cid)
        self.assertEqual((st, why), ("INCOMPLETE", ["missing metric mapping.mapped", CONF]))
        self.assertEqual((obs["oracle"]["requests"], obs["mapping"]["hairpin_copies"]), (5, 0))

    def test_ipv6_echo_positive_and_mixed_family_competitor(self):
        cid = "t7-i-ipv6-inner"
        ev, _ = synth_one(self, cid)
        obs, (st, why) = cell_verdict(ev, cid)
        self.assertEqual((st, obs["mapping"]["proven"]), ("PASS", 2), why)
        ev, _ = synth_one(self, cid, withhold={1}, ordinary=[(1, 1168, 0.2)], ordinary_family=4)
        obs, (st, why) = cell_verdict(ev, cid)
        self.assertEqual((st, why), ("INCOMPLETE", ["missing metric mapping.mapped", CONF]))
        self.assertEqual(obs["mapping"]["unproven"],
                         [{"len": 1168, "candidates": 1, "competing_inner": 1}])

    def test_reverse_traffic_competes_only_where_a_return_could_carry_it(self):
        # B -> A traffic no return datagram could carry -- read more than the
        # mapping window before the reply's datagram, or after it -- is no
        # competitor (in-window traffic: EchoConfirmationTests
        # .test_return_needs_unambiguous_attribution).
        for cid in ("t7-i-ipv6-inner", self.cid):
            for when in (0.6, -0.1):
                ev, _ = synth_one(self, cid, reverse=[(1, 1168, when)])
                obs, (st, why) = cell_verdict(ev, cid)
                self.assertEqual(st, "PASS", (cid, when, why))
            # Read 0.2 s before the reply's datagram: it could be inside it.
            ev, _ = synth_one(self, cid, reverse=[(1, 1168, 0.2)])
            obs, (st, why) = cell_verdict(ev, cid)
            self.assertEqual(st, "INCOMPLETE", (cid, why))


def _confirmed(u, verified, generation=1, scope="echo_tunnel_host", tier="i"):
    """A status sample showing tier-I confirmation `u` (None: ready only)."""
    if u is None:
        return raw_status("base", tier, secondary_state="ready", claims=(verified,) * 3 + (0,),
                          generation=generation)
    return raw_status("search", tier, scope, u, u, "ready", (verified + 1, verified, verified, 0),
                      generation)


class EchoConfirmationTests(unittest.TestCase):
    """B-1: every tier-I confirmation A's status shows needs a witnessed
    exchange of its own size in its own session -- the request, its proven
    forward carrier, the target's exact reply, the reply's datagram back at
    R's A side and, beyond the peer, the exchange at S -- before the sample
    that first shows it; and the verified-claim count may not exceed the
    witnessed exact replies. Through the production derivation, before any
    sealing."""

    def judge(self, cid, **edit):
        ev, _ = synth_one(self, cid, **edit)
        obs, (st, why) = cell_verdict(ev, cid)
        return obs, st, why

    def assertUnsupported(self, cid, needle, **edit):
        obs, st, why = self.judge(cid, **edit)
        self.assertEqual((st, why), ("INCOMPLETE", [CONF]), obs and obs["confirmations"])
        text = " | ".join(obs["confirmations"]["unsupported"])
        self.assertIn(needle, text)
        return obs

    def test_intact_exchanges_support_every_confirmation(self):
        for cid in ("t7-i-tunnel-host-v4-asym-a", "t7-i-tunnel-host-v4-asym-b",
                    "t7-i-ptb-blocked-echo-allowed", "t7-i-beyond-peer-segment",
                    "t7-i-stock-wg-plain", "t7-i-awg-s4-64", "t7-i-ipv6-inner"):
            obs, st, why = self.judge(cid)
            self.assertEqual(st, "PASS", (cid, why))
            c = obs["confirmations"]
            self.assertTrue(c["supported"], cid)
            self.assertEqual(c["unsupported"], [], cid)
            ep = c["episodes"]
            self.assertEqual(len(ep), 1, cid)
            self.assertIn("returned_s", ep[0], cid)
            self.assertEqual(ep[0]["l"], ep[0]["u"] - 32 - (64 if cid == "t7-i-awg-s4-64" else 0))
        # the reply's datagram came back across R; beyond the peer, via S
        obs, _, _ = self.judge("t7-i-beyond-peer-segment")
        self.assertIn("s_reply_s", obs["confirmations"]["episodes"][0])
        line = obs["confirmations"]["episodes"][0]["timeline"]
        order = ["b_request", "s_request", "s_reply", "b_reply", "r_b_side", "r_a_side", "shown"]
        self.assertEqual(sorted(line, key=line.get), order)

    def test_missing_intermediate_size_with_the_maximum_still_supported(self):
        # 1200 then 1392 confirmed; only the 1392 exchange is witnessed.
        obs = self.assertUnsupported(
            "t7-i-ptb-blocked-echo-allowed", "U1200",
            reqs=[(64, 1, 1), (1100, 1, 1), (1360, 1, 1)],
            samples=[_confirmed(None, 1), _confirmed(1200, 2), _confirmed(1392, 3)],
            times=[10.5, 11.5, 12.5])
        ep = {e["u"]: e for e in obs["confirmations"]["episodes"]}
        self.assertIn("missing", ep[1200])
        self.assertIn("no request of L 1168", ep[1200]["missing"])
        self.assertIn("returned_s", ep[1392])
        self.assertEqual(obs["observed"]["i_confirmed_max"], 1392)

    def test_unmatched_or_wrong_size_reply_supports_nothing(self):
        for bad in ("payload", "length", "seq"):
            obs = self.assertUnsupported("t7-i-tunnel-host-v4-asym-a", "no exact reply",
                                         bad_reply={1: bad})
            self.assertIn("U1200", obs["confirmations"]["unsupported"][0], bad)
        # the stock peer's fragmented reply is no exact reply either
        k = [c["id"] for c in echo_section()["cells"]].index("t7-i-stock-wg-plain") + 1
        ev, _ = synth_one(self, "t7-i-stock-wg-plain")
        exch = echo_lab.exchanges(os.path.join(ev, "lab", "t7-i-stock-wg-plain", "tun-b.pcap"),
                                  "10.250.%d.1" % k, "10.250.%d.2" % k)
        self.assertTrue(all(e["t_reply"] is not None for e in exch))
        frag = bytearray(_echo(4, "10.250.1.2", "10.250.1.1", 1440, False, 1, 1, bytes(16)))[:1420]
        frag[2:4] = struct.pack("!H", 1420)
        frag[6:8] = struct.pack("!H", 0x2000)
        req_f = echo_lab.echo_fields(_echo(4, "10.250.1.1", "10.250.1.2", 1440, True, 1, 1,
                                           bytes(16)))
        self.assertFalse(echo_lab.exact_reply(req_f, echo_lab.echo_fields(bytes(frag))))

    def test_wrong_session_witness_supports_nothing(self):
        # Generation 2 shows 1200 again; the only 1168 exchange belongs to
        # generation 1 (before generation 1's last sample).
        obs = self.assertUnsupported(
            "t7-i-tunnel-host-v4-asym-a", "U1200 (generation 2",
            samples=[_confirmed(None, 1), _confirmed(1200, 3), raw_status(
                "capability", "e", claims=(4, 3, 3, 0), generation=2), _confirmed(1200, 3, 2)],
            times=[10.5, 14.5, 20.0, 21.0])
        ep = obs["confirmations"]["episodes"]
        self.assertEqual([("returned_s" in e, e["generation"]) for e in ep],
                         [(True, "1"), (False, "2")])

    def test_later_only_witness_supports_nothing(self):
        # Shown at +0.6 s after readiness; its 1168 exchange comes later.
        self.assertUnsupported(
            "t7-i-tunnel-host-v4-asym-a", "cannot support it",
            samples=[_confirmed(None, 1), _confirmed(1200, 1), _confirmed(1200, 3)],
            times=[10.5, 10.6, 14.5])

    def test_reply_must_return_across_r(self):
        self.assertUnsupported("t7-i-tunnel-host-v4-asym-a", "no returning datagram at R's A side",
                               reqs=[(64, 1, 1), (1168, 1, 0), (1216, 1, 1), (1440, 1, 0)],
                               samples=_ready(verified=2))
        # a B -> A datagram of a size the reply cannot have is no return
        obs, st, why = self.judge("t7-i-tunnel-host-v4-asym-a",
                                  reqs=[(64, 1, 1), (1168, 1, 0), (1216, 1, 1), (1440, 1, 0)],
                                  samples=_ready(verified=2),
                                  extra_outer=[(1, 1180, -0.004, 4, "ba")])
        self.assertEqual(st, "INCOMPLETE", why)

    def test_return_needs_unambiguous_attribution(self):
        # PR #129 P2: R's two observations show that a datagram crossed, not
        # which inner packet it carried. The 1168 reply's own datagram is
        # withheld; an unrelated B -> A inner packet of a size a U1200
        # datagram carries crosses R just after the reply.
        cid = "t7-i-tunnel-host-v4-asym-a"
        lost = [(64, 1, 1), (1168, 1, 0), (1216, 1, 1), (1440, 1, 0)]
        rival = [(1, 1168, -0.004, True)]
        needle = "its returning datagram at R is not attributable"
        self.assertUnsupported(cid, needle, reqs=lost, samples=_ready(verified=2), reverse=rival)
        # The reply's own datagram crosses as well: two candidates, none taken.
        self.assertUnsupported(cid, needle, samples=_ready(verified=2), reverse=rival)
        # The same inner packet without a datagram that could carry it after
        # the reply still competes (it was read just after the reply).
        self.assertUnsupported(cid, needle, reverse=[(1, 1168, -0.004)])
        # Restored: PASS.
        obs, st, why = self.judge(cid)
        self.assertEqual(st, "PASS", why)
        # The measured failure is unchanged: no datagram at all.
        self.assertUnsupported(cid, "no returning datagram at R's A side", reqs=lost,
                               samples=_ready(verified=2))

    def test_return_padding_capped_at_the_sender_mtu(self):
        # wireguard-go pads to a multiple of 16 but never past its interface
        # MTU: L1416 under MTU 1420 is sealed as U1452, between the exact
        # seal (1448) and the full padding (1456). Seen in a fresh 7.I run
        # (stock-wg-plain, seq 16). The recorded MTU decides: only 1452.
        cid = "t7-i-stock-wg-plain"
        reqs = [(64, 1, 1), (1416, 1, 1)]
        samples = _ready(confirmed=1448, verified=2)
        obs, st, why = self.judge(cid, reqs=reqs, samples=samples, back_u={1: 1452})
        self.assertEqual(st, "PASS", why)
        for u in (1447, 1448, 1451, 1453, 1456, 1457):
            self.assertUnsupported(cid, "no returning datagram at R's A side (U 1452", reqs=reqs,
                                   samples=samples, back_u={1: u})

    def test_beyond_peer_needs_the_exchange_at_s(self):
        self.assertUnsupported("t7-i-beyond-peer-segment", "S's capture does not show",
                               s_drop={2})

    # Beyond the peer: B's request at +11.55 s (request index 2), S's
    # request +1 ms and reply +2 ms after it, B's reply +3 ms, R's B side
    # +5 ms, R's A side +10 ms; U1000 first shown at +15.55 s.
    BEYOND = "t7-i-beyond-peer-segment"

    def test_s_exchange_in_order_supports_the_confirmation(self):
        obs, st, why = self.judge(self.BEYOND)
        self.assertEqual(st, "PASS", why)
        ep = obs["confirmations"]["episodes"][0]
        self.assertEqual((ep["u"], ep["l"], ep["generation"]), (1000, 968, "1"))
        self.assertLessEqual(ep["timeline"]["b_request"], ep["timeline"]["s_request"])
        # equal timestamps, where the clock cannot resolve the order, are allowed
        obs, st, why = self.judge(self.BEYOND, s_shift={2: (-0.001, 0.001)})
        self.assertEqual(st, "PASS", why)
        line = obs["confirmations"]["episodes"][0]["timeline"]
        self.assertEqual((line["s_request"], line["s_reply"]), (line["b_request"], line["b_reply"]))

    def assertOutOfOrder(self, shift, needle):
        obs = self.assertUnsupported(self.BEYOND, needle, s_shift={2: shift})
        text = " | ".join(obs["confirmations"]["unsupported"])
        self.assertIn("U1000 (generation 1, shown at +15.550 s", text)
        # the out-of-order exchange counts as no witnessed reply either
        self.assertIn("verified 3 at", text)
        self.assertEqual(obs["confirmations"]["witnessed"], 2)
        return text

    def test_s_exchange_before_b_request_is_no_witness(self):
        self.assertOutOfOrder((-0.5, -0.5),
                              "S's request at +11.051000 s precedes B's request at +11.550000 s")

    def test_exact_s_exchange_after_the_confirmation_is_no_witness(self):
        # S's exact exchange at +16.551/+16.552 s, after U1000 was shown
        self.assertOutOfOrder((5, 5), "S's reply at +16.552000 s follows B's reply at "
                              "+11.553000 s and the router return at +11.560000 s")

    def test_s_reply_after_the_router_return_but_before_the_sample(self):
        # S replies 0.5 s late: after B's reply and R's return (+11.560 s),
        # still before the sample that first shows U1000 (+15.550 s).
        self.assertOutOfOrder((0, 0.5), "S's reply at +12.052000 s follows B's reply at "
                              "+11.553000 s and the router return at +11.560000 s")

    def test_verified_count_needs_distinct_witnessed_replies(self):
        cid = "t7-i-ipv6-inner"
        self.assertUnsupported(cid, "verified 3", samples=_ready(verified=3))
        # a duplicate reply or a repeated status sample adds nothing
        self.assertUnsupported(cid, "verified 3", samples=_ready(verified=3), dup_reply={1})
        obs, st, why = self.judge(cid, samples=_ready(verified=2) + [_ready(verified=2)[-1]] * 3,
                                  dup_reply={1})
        self.assertEqual(st, "PASS", why)
        self.assertEqual((obs["confirmations"]["witnessed"], obs["confirmations"]["confirmations"]),
                         (2, 1))

    def test_large_exchanges_removed(self):
        # The review's B-1 reproduction: only the readiness exchange remains
        # while the status still shows 1200 and 1472 confirmed.
        obs = self.assertUnsupported(
            "t7-i-ipv6-inner", "U1200", reqs=[(80, 1, 1)],
            samples=[_confirmed(None, 1), _confirmed(1200, 2), _confirmed(1472, 3)])
        text = " | ".join(obs["confirmations"]["unsupported"])
        self.assertIn("U1472", text)
        self.assertIn("verified 2", text)

    def test_measured_failure_path_is_kept(self):
        # A confirmation above the cell's bound stays a measured failure.
        obs, st, why = self.judge("t7-i-tunnel-host-v4-asym-a", samples=_ready(confirmed=1300))
        self.assertEqual(st, "FAIL", why)
        self.assertIn("observed.i_confirmed_max = 1300, not <= 1252", why)


class EchoSenderPaddingCliTests(unittest.TestCase):
    """PR #129 F7 follow-up through the sealed CLI: a reply's returning
    datagram is attributed only at the U its actual sender seals it in --
    the peer, device keys and TUN MTU recorded in the cell's own sender.json
    and kernel records -- and a missing, inconsistent or open fact leaves the
    cell INCOMPLETE."""

    STOCK = "t7-i-stock-wg-plain"

    def stock(self, back, **edit):
        """The coordinator's fixed-MTU story: two L1416 replies from the
        stock peer at TUN MTU 1420, returning at U `back`."""
        story = dict(reqs=[(64, 1, 1), (1416, 1, 1), (1416, 1, 1)],
                     samples=_ready(confirmed=1448, verified=3),
                     back_u={1: back[0], 2: back[1]})
        story.update(edit)
        return self.verdict(self.STOCK, story)

    def verdict(self, cid, story):
        rec = EchoRecorded(self, stories={cid: story})
        code, out = rec.cli()
        line = next((ln for ln in out.splitlines() if ln.startswith(cid + " ")), "")
        return rec.code, code, line.split()[1] if line else None, line

    def assertPass(self, got):
        self.assertEqual(got[:3], (0, 0, "PASS"), got[3])

    def assertNoPass(self, got):
        self.assertEqual(got[:3], (3, 3, "INCOMPLETE"), got[3])

    def test_fixed_mtu_returns(self):
        self.assertPass(self.stock((1452, 1452)))
        self.assertNoPass(self.stock((1451, 1452)))
        self.assertNoPass(self.stock((1457, 1452)))

    def test_consistently_wrong_return_length(self):
        for u in (1448, 1456):
            self.assertNoPass(self.stock((u, u)))

    def test_a_different_evidenced_mtu(self):
        # MTU 1418: L1416 pads to 1418, U1450; MTU 1500: the full 16, U1456.
        self.assertPass(self.stock((1450, 1450), mtu=1418))
        self.assertNoPass(self.stock((1452, 1452), mtu=1418))
        self.assertPass(self.stock((1456, 1456), mtu=1500))
        self.assertNoPass(self.stock((1452, 1452), mtu=1500))

    def test_competing_reverse_traffic(self):
        # An unrelated B -> A inner packet that a U1452 datagram could carry
        # (1412 bytes; any sender, any MTU) crosses just after the reply.
        self.assertNoPass(self.stock((1452, 1452), reverse=[(1, 1412, -0.004, True)]))
        self.assertNoPass(self.stock((1452, 1452), reverse=[(2, 1416, -0.004)]))
        self.assertPass(self.stock((1452, 1452), reverse=[(1, 1412, 0.6, True)]))

    def test_missing_or_inconsistent_sender_facts(self):
        self.assertNoPass(self.stock((1452, 1452), sender=None))
        self.assertNoPass(self.stock((1452, 1452), mtu_after=1500))
        self.assertNoPass(self.stock((1452, 1452), sender={"label": "old_boringtun"}))
        self.assertNoPass(self.stock((1452, 1452), sender={"peer": "old"}))
        self.assertNoPass(self.stock((1452, 1452), sender={"device_keys": "s4=64\n"}))
        self.assertNoPass(self.stock((1452, 1452), sender={"link_before": None}))
        self.assertNoPass(self.stock((1452, 1452), sender={"link_after": "[]\n"}))
        self.assertNoPass(self.stock((1452, 1452), sender={"binary_sha256": "x"}))
        self.assertNoPass(self.stock((1452, 1452), tun_iface="t7i99b"))
        moved = ip_link_json(999, "t7i8b", 1420)
        self.assertNoPass(self.stock((1452, 1452), sender={"link_after": moved}))

    def test_awg_and_old_peer_returns(self):
        # AWG S4 64 at MTU 1420: L1104 seals as U1200 (S4 included).
        awg = "t7-i-awg-s4-64"
        self.assertPass(self.verdict(awg, dict(ECHO_STORIES[awg])))
        self.assertNoPass(self.verdict(awg, dict(ECHO_STORIES[awg], back_u={1: 1136})))
        # The legacy BoringTun at MTU 1500 pads L1220 to 1232: U1264, not
        # the exact seal 1252.
        old = "t7-i-tunnel-host-v4-asym-b"
        self.assertPass(self.verdict(old, dict(ECHO_STORIES[old])))
        self.assertNoPass(self.verdict(old, dict(ECHO_STORIES[old], back_u={2: 1252})))

    def test_padding_rule_needs_known_device_keys(self):
        spec = dict(echo_lab.spec_of(self.STOCK), awg="jc=3\n")
        sender = {"peer": "awg", "label": "awg_go", "kind": "amneziawg-go",
                  "binary_sha256": AWG_SHA, "device_keys": "jc=3\n", "ifname": "t7i8b",
                  "link_before": ip_link_json(5, "t7i8b", 1420),
                  "link_after": ip_link_json(5, "t7i8b", 1420)}
        report = "tcpdump: listening on t7i8b, link-type RAW (Raw IP)\n"
        with self.assertRaisesRegex(echo_lab.SetupError, "leaves the sender's padding open"):
            echo_lab.sender_return_us(spec, {"s4": 0}, sender, report, SYNTH_PEERS)
        sender["device_keys"] = spec["awg"] = ""
        self.assertEqual(echo_lab.sender_return_us(spec, {"s4": 0}, sender, report,
                                                   SYNTH_PEERS)(1416),
                         {1452})


class EchoSenderDigestCliTests(unittest.TestCase):
    """PR #129 F7 follow-up through the sealed CLI: a cell's sender.json
    digest must be the binary the run recorded for the peer its scenario
    names (`meta.lab.peers[label].sha256`), in the production verdict and
    in the offline replay. A different valid digest, a missing, malformed
    or contradictory record, leaves that cell INCOMPLETE for the identity
    itself -- the run is produced and sealed consistently, so the replay
    reaches the cell and names the mismatch."""

    STOCK = "t7-i-stock-wg-plain"
    OLD = "t7-i-tunnel-host-v4-asym-b"
    AWG31 = "t7-i-awg-s4-64"
    DIAG = "t7-i-remote-handshake-observation"

    def run_of(self, stories=None, peers=SYNTH_PEERS):
        rec = EchoRecorded(self, stories=stories, peers=peers)
        code, out = rec.cli()
        lines = {ln.split()[0]: ln for ln in out.splitlines() if ln.startswith("t7-i-")}
        self.assertNotIn("not what the bound inputs give", out)
        self.assertNotIn("not a qualification evaluation", out)
        return rec.code, code, lines, out

    def story(self, cid, **sender):
        return {cid: dict(ECHO_STORIES[cid], sender=sender)}

    def assertCell(self, lines, cid, status, why=None):
        self.assertIn(cid, lines)
        self.assertEqual(lines[cid].split()[1], status, lines[cid])
        if why:
            self.assertIn(why, lines[cid])

    def test_matching_records_for_each_sender(self):
        produced, code, lines, _ = self.run_of()
        self.assertEqual((produced, code), (0, 0))
        for cid in (self.STOCK, self.OLD, self.AWG31):
            self.assertCell(lines, cid, "PASS")

    def test_a_different_valid_digest(self):
        # The coordinator's case: the stock cell's sender bound to the run's
        # valid old_boringtun digest, its AWG identity and traffic kept.
        produced, code, lines, _ = self.run_of(self.story(self.STOCK, binary_sha256=OLD_SHA))
        self.assertEqual((produced, code), (3, 3))
        self.assertCell(lines, self.STOCK, "INCOMPLETE",
                        "sender.json binds binary %s, the run recorded %s for peer awg_go"
                        % (OLD_SHA, AWG_SHA))
        self.assertCell(lines, self.OLD, "PASS")
        produced, code, lines, _ = self.run_of(self.story(self.OLD, binary_sha256=AWG_SHA))
        self.assertEqual((produced, code), (3, 3))
        self.assertCell(lines, self.OLD, "INCOMPLETE", "for peer old_boringtun")
        self.assertCell(lines, self.STOCK, "PASS")

    def test_malformed_digest(self):
        for bad in ("x", "B36FCC9A" + AWG_SHA[8:], AWG_SHA[:-1], None):
            produced, code, lines, _ = self.run_of(self.story(self.STOCK, binary_sha256=bad))
            self.assertEqual((produced, code), (3, 3), bad)
            self.assertCell(lines, self.STOCK, "INCOMPLETE", "binds no peer binary digest")

    def test_wrong_or_missing_peer_entry(self):
        def peers(**edit):
            out = copy.deepcopy(SYNTH_PEERS)
            for label, entry in edit.items():
                if entry is None:
                    out.pop(label)
                else:
                    out[label] = entry
            return out
        other = hashlib.sha256(b"another build").hexdigest()
        for edited, why in (
                (peers(awg_go=None), "the run recorded no peer awg_go"),
                (peers(awg_go="b36f"), "the run recorded no peer awg_go"),
                (peers(awg_go=dict(SYNTH_PEERS["awg_go"], sha256="x")),
                 "the run recorded no sha256 for peer awg_go"),
                (peers(awg_go=dict(SYNTH_PEERS["awg_go"], sha256=other)),
                 "sender.json binds binary %s, the run recorded %s" % (AWG_SHA, other)),
                # One binary recorded for two implementations: contradictory,
                # whichever entry the sender matches.
                (peers(old_boringtun=dict(SYNTH_PEERS["old_boringtun"], sha256=AWG_SHA)),
                 "the run recorded one binary for peers awg_go and old_boringtun")):
            produced, code, lines, _ = self.run_of(peers=edited)
            self.assertEqual((produced, code), (3, 3), why)
            self.assertCell(lines, self.STOCK, "INCOMPLETE", why)
        produced, code, lines, _ = self.run_of(peers=peers(awg_go=None))
        self.assertCell(lines, self.AWG31, "PASS")
        self.assertCell(lines, self.OLD, "PASS")
        produced, code, lines, _ = self.run_of(peers=None)
        self.assertEqual((produced, code), (3, 3))
        for cid in (self.STOCK, self.OLD, self.AWG31):
            self.assertCell(lines, cid, "INCOMPLETE", "recorded no peer binaries")

    def test_diagnostic_cell_keeps_its_effect(self):
        # A mismatch in the diagnostic-only cell leaves it INCOMPLETE and,
        # as before, does not decide the run.
        produced, code, lines, _ = self.run_of(self.story(self.DIAG, binary_sha256=AWG_SHA))
        self.assertEqual((produced, code), (0, 0))
        self.assertCell(lines, self.DIAG, "INCOMPLETE", "for peer old_boringtun")
        self.assertIn("(diagnostic)", lines[self.DIAG])

    def test_digest_rule_offline_from_the_record(self):
        # The check reads the run's record only: no peer executable exists.
        for label, digest in (("old_boringtun", OLD_SHA), ("awg_go", AWG_SHA),
                              ("awg31_go", AWG_SHA)):
            self.assertIsNone(echo_lab.sender_digest_error(label, digest, SYNTH_PEERS))
        self.assertIn("awg31_go", echo_lab.sender_digest_error("awg31_go", OLD_SHA, SYNTH_PEERS))


def _outer_rows(rows, u):
    """Indices, in time order, of a router capture's datagrams of U `u`
    (IPv4 UDP: 28 header bytes before the payload)."""
    return [k for k, (_, ip) in sorted(enumerate(rows), key=lambda r: r[1][0])
            if len(ip) == 28 + u]


def second_as_first(u):
    """Router capture edit: the second datagram of U `u` is gone and a
    delayed copy of the first -- its very bytes -- crosses at its time."""
    def edit(rows):
        i, j = _outer_rows(rows, u)
        rows[j] = (rows[j][0], rows[i][1])
        return rows
    return edit


def drop_second(u):
    """Router capture edit: the second datagram of U `u` never crossed."""
    def edit(rows):
        rows.pop(_outer_rows(rows, u)[1])
        return rows
    return edit


def copy_of(u, which, *dts):
    """Router capture edit: datagram `which` (0: the first) of U `u` crosses
    again, byte for byte, `dts` seconds later (negative: earlier); the
    originals stay."""
    def edit(rows):
        t, ip = rows[_outer_rows(rows, u)[which]]
        return rows + [(t + dt, ip) for dt in dts]
    return edit


def moved(u, which, dt):
    """Router capture edit: datagram `which` of U `u` crosses `dt` seconds
    later (negative: earlier) instead of at its own time."""
    def edit(rows):
        i = _outer_rows(rows, u)[which]
        rows[i] = (rows[i][0] + dt, rows[i][1])
        return rows
    return edit


def _reflow(ip, src=None, dst=None, payload=None):
    """An outer datagram with its addresses or its payload replaced; the
    ports, and whatever is not named, stay."""
    return _udp(4, src or socket.inet_ntoa(ip[12:16]), dst or socket.inet_ntoa(ip[16:20]),
                *struct.unpack("!HH", ip[20:24]), ip[28:] if payload is None else payload)


def stray(u, *dts):
    """Router capture edit: another datagram of U `u` on the last one's flow,
    a payload of its own, crosses at each of `dts` seconds from it."""
    def edit(rows):
        t, ip = rows[_outer_rows(rows, u)[-1]]
        return rows + [(t + dt, _reflow(ip, payload=_outer(0, 12, 1, u))) for dt in dts]
    return edit


def readdressed(u, **addr):
    """Router capture edit: every row of the last datagram of U `u` names
    another source (`src`) or destination (`dst`); same ports and bytes."""
    def edit(rows):
        last = rows[_outer_rows(rows, u)[-1]][1]
        return [(t, _reflow(ip, **addr) if ip == last else ip) for t, ip in rows]
    return edit


def other_flow(u, dt, **addr):
    """Router capture edit: the last datagram's bytes of U `u` also appear on
    another flow, `dt` seconds from it; the genuine row stays."""
    def edit(rows):
        t, ip = rows[_outer_rows(rows, u)[-1]]
        return rows + [(t + dt, _reflow(ip, **addr))]
    return edit


def chain(*edits):
    def edit(rows):
        for e in edits:
            rows = e(rows)
        return rows
    return edit


def reply_copy(length, seq, change=None, dt=0.001):
    """Tunnel capture edit: the echo reply of `length` and sequence `seq` is
    shown again `dt` seconds later, changed in place by `change` (None: an
    exact copy)."""
    def edit(rows):
        (t, ip), = [(t, ip) for t, ip in rows if (echo_lab.echo_fields(ip) or {}).get("type")
                    == "reply" and len(ip) == length and echo_lab.echo_fields(ip)["seq"] == seq]
        other = bytearray(ip)
        if change:
            change(other)
        return rows + [(t + dt, bytes(other))]
    return edit


def flip(offset):
    def change(b):
        b[offset] ^= 1
    return change


def ttl_down(b):
    """IPv4 TTL one lower with the header checksum recomputed: a valid
    packet, and a valid exact reply, that is not byte-identical."""
    b[8] -= 1
    b[10:12] = bytes(2)
    b[10:12] = struct.pack("!H", _csum(bytes(b[:20])))


def hop_limit_down(b):
    b[7] -= 1


class EchoStockCliCase(unittest.TestCase):
    """The stock fixture through the sealed CLI. Only capture rows (or named
    story inputs) change, before the producer derives anything; witness
    inventory, verdict and cleanup record are produced and sealed anew, and
    every negative is the cell's own verdict -- never a stale summary, broken
    identity or failed cleanup check."""

    STOCK = "t7-i-stock-wg-plain"
    V6 = "t7-i-ipv6-inner"
    AWAY = "repeats the outer payload of another reply's return"
    EARLIER = "crossed R before the reply or in another reply's return"
    RIVAL = "several candidates or competing reverse inner traffic"

    def stock(self, captures=None, **edit):
        """The independent review's stock fixture: readiness and two
        distinct L1416 exchanges a second apart at TUN MTU 1420, each reply
        returning at U1452; three verified claims, U1448 confirmed."""
        story = dict(reqs=[(64, 1, 1), (1416, 1, 1), (1416, 1, 1)],
                     samples=_ready(confirmed=1448, verified=3), back_u={1: 1452, 2: 1452},
                     captures=captures or {})
        story.update(edit)
        return self.run_cell(self.STOCK, story)

    def run_cell(self, cid, story):
        rec = EchoRecorded(self, stories={cid: story})
        code, out = rec.cli()
        lines = out.splitlines()
        self.assertEqual([ln for ln in lines if ln.startswith("INCOMPLETE:")], [], out)
        self.assertIn("offline evaluation exit %d" % code, lines, out)
        self.assertEqual(rec.code, code, out)
        line = next(ln for ln in lines if ln.startswith(cid + " "))
        with open(rec.path("lab-observations.json")) as f:
            obs = json.load(f)[cid]
        return code, line.split()[1], line, obs

    def assertPass(self, got, witnessed):
        code, status, line, obs = got
        self.assertEqual((code, status), (0, "PASS"), line)
        self.assertEqual(obs["confirmations"]["witnessed"], witnessed, obs["confirmations"])

    def assertNoPass(self, got, witnessed, seq, needle):
        code, status, line, obs = got
        self.assertEqual((code, status), (3, "INCOMPLETE"), line)
        c = obs["confirmations"]
        self.assertEqual(c["witnessed"], witnessed, c)
        self.assertIn("missing metric confirmations.supported", line)
        self.assertIn(needle, {u["seq"]: u["missing"] for u in c["unwitnessed"]}[seq])

    def assertUnmapped(self, got, unproven):
        """INCOMPLETE because the last request's carrier is unproven for
        exactly the reason `unproven`; two witnesses remain."""
        self.assertNoPass(got, 2, 3, "its forward carrier is not proven")
        self.assertIn("missing metric mapping.mapped", got[2])
        mp = got[3]["mapping"]
        self.assertNotIn("mapped", mp)
        self.assertEqual((mp["proven"], mp["unproven"]), (2, [dict(unproven, len=1416)]))

    def assertNoCarrier(self, got):
        """The measured failure: no carrier of the last request at all."""
        code, status, line, obs = got
        self.assertEqual((code, status), (1, "FAIL"), line)
        self.assertIn("mapping.mapped = False", line)
        self.assertEqual(obs["mapping"]["unmapped_lens"], [1416])
        self.assertEqual(obs["confirmations"]["witnessed"], 2)

    def assertCountedTooEarly(self, got):
        """INCOMPLETE because the count was shown before the third reply had
        returned; every exchange is witnessed."""
        code, status, line, obs = got
        self.assertEqual((code, status), (3, "INCOMPLETE"), line)
        self.assertEqual(obs["confirmations"]["witnessed"], 3)
        self.assertIn("but only 2 witnessed exact replies had returned by then", line)

    def both_sides(self, edit):
        return {"ra.pcap": edit, "rb.pcap": edit}

class EchoOuterIdentityCliTests(EchoStockCliCase):
    """PR #129 F7-A and F7-B.

    F7-A: one outer payload -- its whole SHA-256, wherever and however often
    it is captured -- carries at most one exchange per direction; a
    repeated payload cannot stand in for a missing carrier or return.
    F7-B: only a byte-identical copy of the reply is exempt from competing
    for its return; any other packet toward A may be inside it."""

    def test_distinct_pair_passes(self):
        got = self.stock()
        self.assertPass(got, 3)
        carriers = got[3]["mapping"]["carriers"]
        self.assertEqual(len({c["outer_sha256_prefix"] for c in carriers}), 3)

    def test_repeated_return_cannot_replace_a_missing_one(self):
        self.assertNoPass(self.stock(self.both_sides(drop_second(1452))), 2, 3,
                          "no returning datagram at R's A side (U 1452")
        self.assertNoPass(self.stock(self.both_sides(second_as_first(1452))), 2, 3, self.AWAY)
        self.assertPass(self.stock(), 3)

    def test_repeated_forward_payload_is_ambiguous_not_a_carrier(self):
        got = self.stock(self.both_sides(second_as_first(1448)))
        self.assertNoPass(got, 2, 3, "its forward carrier is not proven")
        self.assertIn("missing metric mapping.mapped", got[2])
        mp = got[3]["mapping"]
        self.assertNotIn("mapped", mp)
        self.assertEqual((mp["proven"], mp["unproven"]),
                         (2, [{"len": 1416, "candidates": 0, "competing_inner": 0,
                               "reused_outer": 1}]))
        # A carrier genuinely absent stays a measured failure.
        code, status, line, obs = self.stock(withhold={2})
        self.assertEqual((code, status), (1, "FAIL"), line)
        self.assertIn("mapping.mapped = False", line)
        self.assertEqual(obs["mapping"]["unmapped_lens"], [1416])
        self.assertPass(self.stock(), 3)

    def test_duplicate_rows_neither_add_a_claim_nor_hide_a_competitor(self):
        # A reply's own datagram seen twice is one return: still three.
        self.assertPass(self.stock(self.both_sides(copy_of(1452, 1, 0.002))), 3)
        # A delayed copy of the first return beside the second's own: the
        # copy adds nothing and takes nothing.
        self.assertPass(self.stock(self.both_sides(copy_of(1452, 0, 1.001))), 3)
        # A request's own carrier seen twice is one carrier.
        got = self.stock(self.both_sides(copy_of(1448, 1, 0.002)))
        self.assertPass(got, 3)
        self.assertEqual(got[3]["mapping"]["proven"], 3)
        # The duplicate does not hide a competing B -> A inner packet read
        # just after the second reply ...
        self.assertNoPass(self.stock(self.both_sides(copy_of(1452, 1, 0.002)),
                                     reverse=[(2, 1416, -0.004)]), 2, 3, self.RIVAL)
        # ... nor same-flow ordinary data before the second request.
        got = self.stock(self.both_sides(copy_of(1448, 2, 0.002)), ordinary=[(2, 1416, 0.2)])
        self.assertNoPass(got, 2, 3, "its forward carrier is not proven")
        self.assertEqual(got[3]["mapping"]["unproven"],
                         [{"len": 1416, "candidates": 2, "competing_inner": 1}])

    def test_only_an_exact_reply_copy_is_exempt(self):
        tun = lambda change: {"tun-b.pcap": reply_copy(1416, 2, change)}  # noqa: E731
        self.assertPass(self.stock(tun(None)), 3)
        for name, change in (("ICMP checksum", flip(22)), ("IPv4 header checksum", flip(10)),
                             ("TTL, checksum recomputed", ttl_down)):
            with self.subTest(name):
                self.assertNoPass(self.stock(tun(change)), 2, 2, self.RIVAL)
        self.assertPass(self.stock(), 3)

    def test_ipv6_hop_limit_copy_competes(self):
        story = dict(ECHO_STORIES[self.V6])
        tun = lambda change: dict(story, captures={  # noqa: E731
            "tun-b.pcap": reply_copy(1168, 2, change)})
        self.assertPass(self.run_cell(self.V6, tun(None)), 2)
        self.assertNoPass(self.run_cell(self.V6, tun(hop_limit_down)), 1, 2, self.RIVAL)
        self.assertPass(self.run_cell(self.V6, story), 2)

    def test_forwarded_copies_still_normalized(self):
        # The hairpin rule keeps its TTL/checksum normalization: B's
        # forwarded copies (TTL - 1, redirect) are still discounted.
        cid = "t7-i-no-responder"
        code, status, line, obs = self.run_cell(cid, dict(ECHO_STORIES[cid], hairpin="forwarded"))
        self.assertEqual((code, status), (0, "PASS"), line)
        mp = obs["mapping"]
        self.assertEqual((mp["requests"], mp["proven"], mp["hairpin_copies"]), (3, 3, 3))


class EchoPayloadChronologyCliTests(EchoStockCliCase):
    """A payload first crossed R when the whole captures first show it,
    whatever exchange window it is asked about and whether or not an
    exchange was ever credited with it. The stock fixture's last request and
    reply are at 8012.000 and 8012.003; its carrier crosses R at 8011.980
    and .990, its return at 8012.005 and .010."""

    def test_return_that_crossed_before_its_reply_existed(self):
        # The same U1452 bytes at 8009.005/.010, alone or with a further pair.
        for dts in ((-3.0,), (-3.0, 0.002)):
            edit = copy_of(1452, 1, *dts)
            with self.subTest(dts):
                self.assertNoPass(self.stock(self.both_sides(edit)), 2, 3, self.EARLIER)
        # An ordinary packet B sent then could be inside: still no witness.
        self.assertNoPass(self.stock(self.both_sides(edit), reverse=[(2, 1416, 2.996)]),
                          2, 3, self.EARLIER)
        # One side of R having shown it is enough.
        for side in ("ra.pcap", "rb.pcap"):
            with self.subTest(side):
                self.assertNoPass(self.stock({side: copy_of(1452, 1, -3.0)}), 2, 3, self.EARLIER)
        # Another payload of that size at that time says nothing about it.
        self.assertPass(self.stock(self.both_sides(stray(1452, -3.0))), 3)
        self.assertPass(self.stock(), 3)

    def test_forward_payload_that_crossed_before_its_window(self):
        why = {"candidates": 0, "competing_inner": 0, "earlier_outer": 1}
        for dts in ((-3.0,), (-3.0, 0.002)):
            edit = copy_of(1448, 1, *dts)
            with self.subTest(dts):
                self.assertUnmapped(self.stock(self.both_sides(edit)), why)
        ordinary = lambda rows: rows + [(8009.0, _udp(  # noqa: E731
            4, "10.250.8.1", "10.250.8.2", 40005, 40006, bytes(1416 - 28)))]
        self.assertUnmapped(self.stock(dict(self.both_sides(edit), **{"tun-b.pcap": ordinary})),
                            why)
        for side in ("ra.pcap", "rb.pcap"):
            with self.subTest(side):
                self.assertUnmapped(self.stock({side: copy_of(1448, 1, -3.0)}), why)
        # Only the early crossing, none in the window: no carrier at all.
        self.assertNoCarrier(self.stock(self.both_sides(moved(1448, 1, -3.0))))
        self.assertPass(self.stock(self.both_sides(stray(1448, -3.0))), 3)
        self.assertPass(self.stock(), 3)

    def test_uncredited_exchange_still_dates_its_return(self):
        # Beyond the peer, S's reply to sequence 2 is late: that exchange is
        # no witness and takes no datagram. Sequence 3's own return stands;
        # sequence 2's bytes in its place do not.
        cid = "t7-i-beyond-peer-segment"
        story = dict(reqs=[(64, 1, 1), (968, 1, 1), (968, 1, 1), (1168, 0, 0)],
                     samples=_ready("echo_tunnel_plus_path", 1000, verified=2),
                     s_shift={1: (0, 0.1)})
        got = self.run_cell(cid, story)
        self.assertPass(got, 2)
        self.assertIn("S's reply at", {u["seq"]: u["missing"] for u in
                                       got[3]["confirmations"]["unwitnessed"]}[2])
        got = self.run_cell(cid, dict(story, captures=self.both_sides(second_as_first(1008))))
        self.assertNoPass(got, 1, 3, self.EARLIER)
        self.assertPass(self.run_cell(cid, story), 2)

    def test_delayed_repeat_beside_the_genuine_datagram(self):
        # A datagram no exchange was credited with, seen earlier and again
        # inside the window: it neither carries nor competes. Seen only
        # inside the window it is a second candidate.
        self.assertPass(self.stock(self.both_sides(stray(1452, -3.0, 0.002))), 3)
        self.assertNoPass(self.stock(self.both_sides(stray(1452, 0.002))), 2, 3, self.RIVAL)
        got = self.stock(self.both_sides(stray(1448, -3.0, 0.002)))
        self.assertPass(got, 3)
        self.assertEqual(got[3]["mapping"]["proven"], 3)
        self.assertUnmapped(self.stock(self.both_sides(stray(1448, 0.002))),
                            {"candidates": 2, "competing_inner": 0})

    def test_duplicate_return_counts_from_its_first_arrival(self):
        twice = self.both_sides(copy_of(1452, 1, 0.002))
        self.assertPass(self.stock(twice, times=[10.2, 11.25, 12.010]), 3)
        self.assertCountedTooEarly(self.stock(twice, times=[10.2, 11.25, 12.009999]))

    def test_rival_competes_up_to_the_last_eligible_row(self):
        # The return is seen at 8012.005 and .007 on R's B side; a valid
        # reply copy with another TTL is read at the given time.
        for dt, competes in ((0.003, True), (0.004, True), (0.004001, False)):
            got = self.stock(dict(self.both_sides(copy_of(1452, 1, 0.002)), **{
                "tun-b.pcap": reply_copy(1416, 3, ttl_down, dt)}))
            with self.subTest(dt):
                if competes:
                    self.assertNoPass(got, 2, 3, self.RIVAL)
                else:
                    self.assertPass(got, 3)


class EchoOuterFlowCliTests(EchoStockCliCase):
    """Both of R's captures are read on the cell's own outer flow: ports and
    addresses, each direction. The same bytes on another flow are neither a
    witness nor a time."""

    AWAY_IP = "192.0.2.77"

    def wrong_address(self, u, side):
        """Source alone and destination alone wrong on `side`, the datagram
        seen once and twice: with no other candidate, no carrier (a measured
        failure) or no return (a missing witness)."""
        for field in ("src", "dst"):
            for rows in (1, 2):
                captures = self.both_sides(copy_of(u, 1, 0.002) if rows == 2 else list)
                captures[side] = chain(captures[side], readdressed(u, **{field: self.AWAY_IP}))
                with self.subTest(field=field, rows=rows):
                    got = self.stock(captures)
                    if u == 1448:
                        self.assertNoCarrier(got)
                    else:
                        self.assertNoPass(got, 2, 3, "no returning datagram at R's A side")

    def test_forward_wrong_address_on_the_a_side(self):
        self.wrong_address(1448, "ra.pcap")

    def test_forward_wrong_address_on_the_b_side(self):
        self.wrong_address(1448, "rb.pcap")

    def test_return_wrong_address_on_the_a_side(self):
        self.wrong_address(1452, "ra.pcap")

    def test_return_wrong_address_on_the_b_side(self):
        self.wrong_address(1452, "rb.pcap")

    def test_unrelated_row_gives_the_genuine_match_no_time(self):
        away = lambda u, dt: other_flow(u, dt, dst=self.AWAY_IP)  # noqa: E731
        self.assertPass(self.stock(), 3)
        # On R's A side between the return's own two times: the reply still
        # returned at .010, not at .007.
        early = {"ra.pcap": away(1452, -0.003)}
        got = self.stock(early, times=[10.2, 11.25, 12.010])
        self.assertPass(got, 3)
        line = got[3]["confirmations"]["episodes"][-1]["timeline"]
        self.assertEqual((line["r_b_side"], line["r_a_side"]), (11.555, 11.56))
        self.assertCountedTooEarly(self.stock(early, times=[10.2, 11.25, 12.009999]))
        # Seconds before, on both sides: not an earlier crossing either.
        for u in (1448, 1452):
            with self.subTest(u):
                self.assertPass(self.stock(self.both_sides(away(u, -3.0))), 3)
        # The carrier keeps its own crossing time.
        got = self.stock(self.both_sides(away(1448, -0.003)))
        self.assertPass(got, 3)
        self.assertEqual(got[3]["mapping"]["carriers"][-1]["dt_ms"], 10.0)


class EchoOuterEndpointCliTests(EchoStockCliCase):
    """cell.json's outer endpoints and cell index are evidence, not options:
    without both addresses of the lab cell the run captured, nothing is
    attributed and the cell is INCOMPLETE for that reason. (The helpers
    match by ports alone when a caller gives no addresses; a recorded cell
    never may.)"""

    AWAY_IP = "192.0.2.77"
    A8, B8 = "10.240.8.1", "10.241.8.2"
    BOTH = ("outer_a", "outer_b")
    # The four contradictory captures: the last carrier or return names
    # another destination on one side of R only.
    MOVED = tuple((u, side) for u in (1448, 1452) for side in ("ra.pcap", "rb.pcap"))

    def wrong(self, u, side):
        return {side: readdressed(u, dst=self.AWAY_IP)}

    def assertUnusable(self, got, reason):
        """INCOMPLETE for the metadata alone: no observation was derived, so
        nothing is mapped, measured or credited."""
        code, status, line, obs = got
        self.assertEqual((code, status), (3, "INCOMPLETE"), line)
        self.assertEqual(obs, {"cell": line.split()[0],
                               "incomplete": "setup: SetupError: cell.json: " + reason})
        self.assertIn("cell.json: " + reason, line)

    def assertCells(self, cases):
        """One sealed run per ten `cases` (cell fields as a function of k,
        reason as one of k), each in a mandatory cell of its own over clean
        captures: every one is INCOMPLETE for its own reason."""
        cids = echo_stage.MANDATORY_CELLS
        for i in range(0, len(cases), len(cids)):
            batch = list(zip(cids, enumerate(cases[i:i + len(cids)], 1)))
            rec = EchoRecorded(self, stories={cid: dict(ECHO_STORIES[cid], cell=fields(k))
                                              for cid, (k, (fields, _)) in batch})
            code, out = rec.cli()
            lines = out.splitlines()
            self.assertEqual((rec.code, code), (3, 3), out)
            self.assertIn("offline evaluation exit 3", lines)
            self.assertEqual([ln for ln in lines if ln.startswith("INCOMPLETE:")], [], out)
            with open(rec.path("lab-observations.json")) as f:
                obs = json.load(f)
            touched = {cid for cid, _ in batch}
            for ln in lines:
                if ln.startswith("t7-i-") and ln.split()[0] not in touched:
                    self.assertEqual(ln.split()[1], "PASS", ln)
            for cid, (k, (fields, reason)) in batch:
                line = next(ln for ln in lines if ln.startswith(cid + " "))
                with self.subTest(cell=cid, fields=str(fields(k))):
                    self.assertUnusable((code, line.split()[1], line, obs[cid]), reason(k))

    def test_unusable_addresses(self):
        # Neither a string nor an IPv4 address: either field alone, and both.
        cases = []
        for bad in (ABSENT, None, "", " ", "x", "10.240.8", "10.240.8.1/24", "fd61:6:8::1",
                    False, True, 0, 183502849, 1.5, [], [self.A8], {}):
            for keys in (("outer_a",), ("outer_b",), self.BOTH):
                shown = "absent" if bad is ABSENT else ascii(bad)
                why = "outer endpoint %s is not an IPv4 address (%s)" % (keys[0], shown)
                cases.append((lambda k, keys=keys, bad=bad: dict.fromkeys(keys, bad),
                              lambda k, why=why: why))
        self.assertCells(cases)

    def test_addresses_of_another_place(self):
        a, b = lambda k: "10.240.%d.1" % k, lambda k: "10.241.%d.2" % k
        off = lambda key, got, want: lambda k: (  # noqa: E731
            "outer endpoint %s is %s, not lab cell %d's %s" % (key, got(k), k, want(k)))
        self.assertCells([
            # Swapped, identical, another cell's, R's own and an unrelated one.
            (lambda k: {"outer_a": b(k), "outer_b": a(k)}, off("outer_a", b, a)),
            (lambda k: {"outer_b": a(k)}, off("outer_b", a, b)),
            (lambda k: {"outer_a": b(k)}, off("outer_a", b, a)),
            (lambda k: {"outer_a": a(k + 1)}, off("outer_a", lambda k: a(k + 1), a)),
            (lambda k: {"outer_b": b(k + 1)}, off("outer_b", lambda k: b(k + 1), b)),
            (lambda k: {"outer_a": a(k + 1), "outer_b": b(k + 1)},
             off("outer_a", lambda k: a(k + 1), a)),
            (lambda k: {"outer_a": "10.240.%d.2" % k},
             off("outer_a", lambda k: "10.240.%d.2" % k, a)),
            (lambda k: {"outer_b": self.AWAY_IP}, off("outer_b", lambda k: self.AWAY_IP, b)),
            # The inner addresses are no outer endpoints.
            (lambda k: {"outer_a": "10.250.%d.1" % k, "outer_b": "10.250.%d.2" % k},
             off("outer_a", lambda k: "10.250.%d.1" % k, a))])

    def test_unusable_cell_index(self):
        cases = [(lambda k, bad=bad: {"k": bad},
                  lambda k, bad=bad: "lab cell index k is not usable (%s)"
                  % ("absent" if bad is ABSENT else ascii(bad)))
                 for bad in (ABSENT, None, "", "8", False, True, 0, -1, 256, 8.0, [8], {})]
        # Another cell's index, alone or with that cell's own endpoints: the
        # interface A's tunnel was captured on still names this one.
        other = lambda k: ("lab cell index k is %d, but A's tunnel capture is not of "  # noqa: E731
                           "interface t7i%da" % (k + 1, k + 1))
        cases += [(lambda k: {"k": k + 1}, other),
                  (lambda k: {"k": k + 1, "outer_a": "10.240.%d.1" % (k + 1),
                              "outer_b": "10.241.%d.2" % (k + 1)}, other)]
        self.assertCells(cases)

    def test_the_capture_names_the_lab_cell(self):
        # Every field intact, but A's tunnel was captured on another cell's
        # interface, on one that only ends like this cell's, or on none named.
        for iface in ("t7i9a", "t7i8b", "xt7i8a", None):
            with self.subTest(iface):
                self.assertUnusable(self.stock(tun_a_iface=iface),
                                    "lab cell index k is 8, but A's tunnel capture is not of "
                                    "interface t7i8a")

    def test_unusable_addresses_never_credit_contradictory_captures(self):
        for bad in (None, ""):
            why = "outer endpoint outer_a is not an IPv4 address (%s)" % ascii(bad)
            for u, side in self.MOVED:
                with self.subTest(bad=bad, u=u, side=side):
                    self.assertUnusable(self.stock(self.wrong(u, side),
                                                   cell=dict.fromkeys(self.BOTH, bad)), why)

    def test_one_unusable_address_is_no_measured_failure(self):
        for key in self.BOTH:
            why = "outer endpoint %s is not an IPv4 address (None)" % key
            with self.subTest(key):
                self.assertUnusable(self.stock(cell={key: None}), why)
                self.assertUnusable(self.stock(self.wrong(1448, "ra.pcap"), cell={key: None}),
                                    why)

    def test_usable_addresses_judge_the_captures(self):
        named = {"k": 8, "outer_a": self.A8, "outer_b": self.B8}
        self.assertPass(self.stock(cell=named), 3)
        for u, side in self.MOVED:
            with self.subTest(u=u, side=side):
                got = self.stock(self.wrong(u, side), cell=named)
                if u == 1448:
                    self.assertNoCarrier(got)
                else:
                    self.assertNoPass(got, 2, 3, "no returning datagram at R's A side")
        self.assertPass(self.stock(cell=named), 3)

    def test_replay_checks_a_run_that_recorded_observations(self):
        # The run recorded what usable metadata gives; the inventory, the
        # verdict and the cleanup record are then made anew over cell.json
        # without its endpoints. The evaluator's own derivation refuses it.
        cell_of = lambda rec: rec.path(  # noqa: E731
            echo_lab.role_path(self.STOCK, "cell"))
        for captures, first in (({}, 0), (self.wrong(1448, "ra.pcap"), 1)):
            rec = EchoRecorded(self, stories={self.STOCK: dict(
                reqs=[(64, 1, 1), (1416, 1, 1), (1416, 1, 1)],
                samples=_ready(confirmed=1448, verified=3), back_u={1: 1452, 2: 1452},
                captures=captures)})
            self.assertEqual(rec.code, first)
            with open(cell_of(rec), "rb") as f:
                intact = f.read()
            for edit, want in (({"outer_a": None, "outer_b": None}, 3), ({}, first)):
                with open(cell_of(rec), "wb") as f:
                    f.write(json.dumps(dict(json.loads(intact), **edit)).encode()
                            if edit else intact)
                rec.rebind(self.STOCK)
                code, out = rec.cli()
                lines = out.splitlines()
                with self.subTest(first=first, edit=edit):
                    self.assertEqual((rec.code, code), (want, want), out)
                    self.assertIn("offline evaluation exit %d" % want, lines)
                    self.assertEqual([ln for ln in lines if ln.startswith("INCOMPLETE:")], [])
                    line = next(ln for ln in lines if ln.startswith(self.STOCK + " "))
                    self.assertEqual(line.split()[1],
                                     {0: "PASS", 1: "FAIL", 3: "INCOMPLETE"}[want], line)
                    if edit:
                        self.assertIn("witnesses: SetupError: cell.json: outer endpoint outer_a "
                                      "is not an IPv4 address (None)", line)

    def test_a_cell_record_that_is_no_record(self):
        ev, _ = synth_one(self, self.STOCK)
        for bad in ("[]", "null", "0", '""'):
            with open(os.path.join(ev, "lab", self.STOCK, "cell.json"), "w") as f:
                f.write(bad)
            with self.assertRaisesRegex(echo_lab.SetupError, "is not cell .* record"):
                echo_lab.derive(ev, self.STOCK, SYNTH_PEERS)

    def test_endpoints_are_the_lab_topology_s_own(self):
        class Lab:
            tag, ev = echo_lab.LAB_TAG, tempfile.mkdtemp(prefix="t7i-topology-")
        self.addCleanup(shutil.rmtree, Lab.ev, True)
        for k in (1, 8, 10, 11, 255):
            c = echo_lab.Cell7I(Lab, "cell-%d" % k, k)
            self.assertEqual(echo_lab.lab_endpoints(k), (c.addr4["a"], c.addr4["b"]))
            self.assertEqual(
                echo_lab.outer_endpoints({"k": c.k, "outer_a": c.addr4["a"],
                                          "outer_b": c.addr4["b"]},
                                         "tcpdump: listening on %s, link" % c.ifname["a"]),
                (c.addr4["a"], c.addr4["b"]))


class EchoReturnTests(unittest.TestCase):
    """`returning` alone: what each capture's first sight of a payload says."""

    def back(self, ra, rb, used=(), **kw):
        ports = dict(sport=task6_lab.WG_B, dport=task6_lab.WG_A)
        rows = lambda ts: [dgram(t, 96, "x", **ports) for t in ts]  # noqa: E731
        ra, rb = rows(ra), rows(rb)
        for d in ra + rb:
            d.update(kw.get("seen", {}))
        return echo_lab.returning(ra, rb, 10.0, 64, 0, True, set(used), sent_us={96},
                                  a_addr=kw.get("a"), b_addr=kw.get("b"))

    def test_first_crossing(self):
        self.assertEqual(self.back([10.005], [10.002]), (10.002, 10.005))
        self.assertEqual(self.back([10.005, 10.3], [10.002, 10.2]), (10.002, 10.005))
        self.assertIsNone(self.back([10.005], []))
        self.assertIsNone(self.back([10.6], [10.002]))
        self.assertEqual(self.back([10.005], [10.002], used={"x"}), "reused")
        for ra, rb in (([9.0, 10.005], [10.002]), ([10.005], [9.0, 10.002]),
                       ([9.005, 10.005], [9.0, 10.002])):
            self.assertEqual(self.back(ra, rb), "earlier")
        # R's A side first, or half a second behind the first crossing.
        self.assertEqual(self.back([10.001, 10.005], [10.002]), "disordered")
        self.assertEqual(self.back([10.6], [10.002, 10.4]), "disordered")

    def test_addresses_bind_only_when_given(self):
        seen = {"src": "192.0.2.2", "dst": "192.0.2.1"}
        at = ([10.005], [10.002])
        self.assertEqual(self.back(*at, seen=seen), (10.002, 10.005))
        self.assertEqual(self.back(*at, seen=seen, a="192.0.2.1", b="192.0.2.2"),
                         (10.002, 10.005))
        self.assertIsNone(self.back(*at, seen=seen, a="192.0.2.1", b="192.0.2.3"))
        self.assertIsNone(self.back(*at, seen=seen, a="192.0.2.3", b="192.0.2.2"))


class EchoQ12CliTests(unittest.TestCase):
    """Q1/Q2 through the real CLI on consistently produced and sealed
    synthetic runs: each defect withholds a full PASS, and the same run
    produced without it passes."""

    def test_unusable_receiver_record_is_incomplete(self):
        rec = EchoRecorded(self, stories={"t7-i-tunnel-host-v4-asym-a": dict(
            ECHO_STORIES["t7-i-tunnel-host-v4-asym-a"], recv=b"null\n")})
        self.assertEqual(rec.code, 3)
        code, out = rec.cli()
        self.assertEqual(code, 3, out)
        self.assertIn("t7-i-tunnel-host-v4-asym-a               INCOMPLETE", out)

    def test_unproven_carrier_is_incomplete(self):
        rec = EchoRecorded(self, stories={"t7-i-tunnel-host-v4-asym-b": dict(
            ECHO_STORIES["t7-i-tunnel-host-v4-asym-b"], withhold={1}, ordinary=[(1, 1168, 0.2)])})
        self.assertEqual(rec.code, 3)
        self.assertEqual(rec.cli()[0], 3)

    def test_mixed_family_competitor_is_incomplete(self):
        rec = EchoRecorded(self, stories={"t7-i-ipv6-inner": dict(
            ECHO_STORIES["t7-i-ipv6-inner"], withhold={1}, ordinary=[(1, 1168, 0.2)],
            ordinary_family=4)})
        self.assertEqual(rec.code, 3)
        code, out = rec.cli()
        self.assertEqual(code, 3, out)
        self.assertIn("t7-i-ipv6-inner                          INCOMPLETE", out)

    def test_identical_repeat_is_incomplete(self):
        rec = EchoRecorded(self, stories={"t7-i-tunnel-host-v4-asym-a": dict(
            ECHO_STORIES["t7-i-tunnel-host-v4-asym-a"], repeat=[(0, 0.010)])})
        self.assertEqual(rec.code, 3)
        code, out = rec.cli()
        self.assertEqual(code, 3, out)
        self.assertIn("t7-i-tunnel-host-v4-asym-a               INCOMPLETE", out)

    def test_unsupported_confirmations_are_incomplete_with_their_witness(self):
        # The B-1 shape, produced consistently and sealed: producer 3, CLI 3
        # naming the confirmation; the same run produced intact passes.
        cases = {
            "t7-i-ipv6-inner": dict(ECHO_STORIES["t7-i-ipv6-inner"], reqs=[(80, 1, 1)],
                                    samples=[_confirmed(None, 1), _confirmed(1200, 2),
                                             _confirmed(1472, 3)]),
            "t7-i-tunnel-host-v4-asym-a": dict(ECHO_STORIES["t7-i-tunnel-host-v4-asym-a"],
                                               bad_reply={1: "length"}),
            "t7-i-beyond-peer-segment": dict(ECHO_STORIES["t7-i-beyond-peer-segment"],
                                             s_drop={2}),
        }
        for cid, story in cases.items():
            rec = EchoRecorded(self, stories={cid: story})
            self.assertEqual(rec.code, 3, cid)
            code, out = rec.cli()
            self.assertEqual(code, 3, out)
            line = [x for x in out.splitlines() if x.startswith(cid)]
            self.assertEqual(len(line), 1, out)
            self.assertIn("INCOMPLETE", line[0])
            self.assertIn("unsupported: U", line[0])
        rec = EchoRecorded(self)
        self.assertEqual((rec.code, rec.cli()[0]), (0, 0))

    def test_later_or_wrong_session_witness_is_incomplete_after_sealing(self):
        later = dict(ECHO_STORIES["t7-i-tunnel-host-v4-asym-a"],
                     samples=[_confirmed(None, 1), _confirmed(1200, 1), _confirmed(1200, 3)],
                     times=[10.5, 10.6, 14.5])
        session = dict(ECHO_STORIES["t7-i-awg-s4-64"], samples=[
            _confirmed(None, 1), _confirmed(1200, 2),
            raw_status("capability", "e", claims=(3, 2, 2, 0), generation=2),
            _confirmed(1200, 2, 2)], times=[10.5, 12.5, 20.0, 21.0])
        for cid, story in (("t7-i-tunnel-host-v4-asym-a", later), ("t7-i-awg-s4-64", session)):
            rec = EchoRecorded(self, stories={cid: story})
            self.assertEqual((rec.code, rec.cli()[0]), (3, 3), cid)

    def test_s_exchange_out_of_order_is_incomplete_after_sealing(self):
        # Beyond the peer, S's exact exchange moved past the router return or
        # before B's request: producer 3, CLI 3 naming U, generation and the
        # conflicting times; the same run produced intact passes.
        cid = "t7-i-beyond-peer-segment"
        for shift, needle in (((0, 0.5), "S's reply at"), ((5, 5), "S's reply at"),
                              ((-0.5, -0.5), "S's request at")):
            rec = EchoRecorded(self, stories={cid: dict(ECHO_STORIES[cid], s_shift={2: shift})})
            self.assertEqual(rec.code, 3, shift)
            code, out = rec.cli()
            self.assertEqual(code, 3, out)
            line = [x for x in out.splitlines() if x.startswith(cid)]
            self.assertEqual(len(line), 1, out)
            self.assertIn("INCOMPLETE", line[0])
            self.assertIn("unsupported: U1000 (generation 1, shown at", line[0])
            self.assertIn(needle, line[0])
        rec = EchoRecorded(self)
        self.assertEqual((rec.code, rec.cli()[0]), (0, 0))

    def test_restored_production_passes(self):
        rec = EchoRecorded(self)
        self.assertEqual((rec.code, rec.cli()[0]), (0, 0))


class EchoHandshakeTests(unittest.TestCase):
    def test_one_observation_point_each_datagram_once(self):
        init = dict(sport=task6_lab.WG_B, dport=task6_lab.WG_A, first=1)
        ra = [dgram(66.6, 148, "a", **init), dgram(66.6, 148, "a", **init),
              dgram(129.9, 148, "b", **init), dgram(193.4, 148, "c", **init),
              dgram(10.0, 96, "d", **init), dgram(11.0, 148, "e")]
        inits = echo_lab.handshake_inits(ra)
        self.assertEqual([d["digest"] for d in inits], ["a", "b", "c"])
        phases = {"t_app": 0.0, "t_observe_end": 50.0, "t_idle_start": 51.0, "t_idle_end": 251.0}
        self.assertEqual(echo_lab.handshake_phases(inits, phases),
                         {"observe": 0, "idle": 3, "other": 0})

    def test_synthetic_run_counts_three(self):
        rec = EchoRecorded(self)
        with open(rec.path("lab-observations.json")) as f:
            u9 = json.load(f)["t7-i-remote-handshake-observation"]
        self.assertEqual(u9["b_handshake_inits"], 3)
        self.assertEqual(u9["b_handshake_phases"], {"observe": 0, "idle": 3, "other": 0})


class EchoFoldTests(unittest.TestCase):
    def test_fallback_waits_for_the_unreachable_secondary(self):
        f = echo_lab.Fold("fallback", 1200)
        self.assertFalse(f.add(raw_status("local_fallback", "l")))
        self.assertTrue(f.add(raw_status("local_fallback", "l", None, None, 1200, "unreachable")))


def read_bytes(path):
    with open(path, "rb") as f:
        return f.read()


def write_text(path, text):
    with open(path, "w") as f:
        f.write(text)


def append_text(path, text):
    with open(path, "a") as f:
        f.write(text)


class EchoOmissionRestorationTests(unittest.TestCase):
    """At least ten omissions of 7.I qualification evidence, each through the
    real CLI: each loses PASS (3, or 1 for a proven failure), and the exact
    restoration returns 0."""

    def run_case(self, damage, want):
        rec = EchoRecorded(self)
        self.assertEqual(rec.code, 0)
        self.assertEqual(rec.cli()[0], 0, "the untouched run passes")
        restore = damage(rec)
        code, out = rec.cli()
        self.assertEqual(code, want, out)
        restore()
        code, out = rec.cli()
        self.assertEqual(code, 0, out)

    def file_edit(self, rec, name, edit):
        path = rec.path(name)
        original = read_bytes(path)
        edit(path)

        def restore():
            with open(path, "wb") as f:
                f.write(original)
        return restore

    def json_edit(self, rec, name, fn):
        def edit(path):
            with open(path) as f:
                obj = json.load(f)
            fn(obj)
            with open(path, "w") as f:
                json.dump(obj, f, indent=1, sort_keys=True)
        return self.file_edit(rec, name, edit)

    def test_omit_mandatory_cell(self):
        self.run_case(lambda r: self.json_edit(
            r, "lab-observations.json", lambda o: o.pop("t7-i-awg-s4-64")), 3)

    def test_omit_capture_mapping(self):
        self.run_case(lambda r: self.json_edit(
            r, "lab-observations.json",
            lambda o: o["t7-i-tunnel-host-v4-asym-a"].pop("mapping")), 3)

    def test_omit_oracle_identity(self):
        self.run_case(lambda r: self.json_edit(
            r, "lab-observations.json", lambda o: o["t7-i-ipv6-inner"].pop("oracle")), 3)

    def test_omit_named_test_row(self):
        name = echo_stage.REQUIRED_NAMED[3]

        def damage(r):
            return self.file_edit(r, matrix.NAMED_STDOUT, lambda p: write_text(p, named_log(
                [n for n in echo_section()["named_tests"]["names"] if n != name])))
        self.run_case(damage, 3)

    def test_omit_named_stderr(self):
        def damage(r):
            original = read_bytes(r.path(matrix.NAMED_STDERR))
            os.remove(r.path(matrix.NAMED_STDERR))

            def restore():
                with open(r.path(matrix.NAMED_STDERR), "wb") as f:
                    f.write(original)
            return restore
        self.run_case(damage, 3)

    def test_omit_cleanup_record(self):
        def damage(r):
            original = read_bytes(r.path(matrix.CLEANUP_RECORD))
            os.remove(r.path(matrix.CLEANUP_RECORD))

            def restore():
                with open(r.path(matrix.CLEANUP_RECORD), "wb") as f:
                    f.write(original)
            return restore
        self.run_case(damage, 3)

    def test_host_inventory_changed(self):
        self.run_case(lambda r: self.file_edit(
            r, "host-state-after.txt", lambda p: open(p, "a").write("t7i0-a\n")), 3)

    def test_executable_identity_stage_mismatch(self):
        self.run_case(lambda r: self.json_edit(
            r, "results.json", lambda o: o["meta"].update(stage="7.L")), 3)

    def test_candidate_identity_entry(self):
        self.run_case(lambda r: self.json_edit(
            r, "results.json",
            lambda o: o["meta"]["identity"]["task7_echo_lab.py"].update(candidate_sha256="0" * 64)), 3)

    def test_recorded_verdict_tampered(self):
        self.run_case(lambda r: self.json_edit(
            r, "results.json", lambda o: o.update(exit=1)), 3)

    def test_terminal_exit_disagrees(self):
        def damage(r):
            restore = self.json_edit(r, matrix.CLEANUP_RECORD, lambda o: o.update(harness_exit=3))
            return restore
        self.run_case(damage, 3)

    def test_proven_cell_failure_is_one(self):
        # A measured failure: the asym-b witnesses consistently show I
        # confirming 1300, above the forward clamp's 1252.
        def damage(r):
            names = ("lab-observations.json", echo_stage.WITNESSES, "results.json",
                     matrix.CLEANUP_RECORD)
            original = {n: read_bytes(r.path(n)) for n in names}
            cid = "t7-i-tunnel-host-v4-asym-b"
            cell = os.path.join(r.dir, "lab", cid)
            saved = {n: read_bytes(os.path.join(cell, n)) for n in os.listdir(cell)}
            failing = EchoRecorded(self, stories={cid: dict(
                ECHO_STORIES[cid], samples=_ready(confirmed=1300))})
            self.assertEqual(failing.code, 1)
            shutil.rmtree(cell)
            shutil.copytree(os.path.join(failing.dir, "lab", cid), cell)
            for n in names:
                shutil.copyfile(failing.path(n), r.path(n))

            def restore():
                shutil.rmtree(cell)
                os.makedirs(cell)
                for n, b in saved.items():
                    with open(os.path.join(cell, n), "wb") as f:
                        f.write(b)
                for n, b in original.items():
                    with open(r.path(n), "wb") as f:
                        f.write(b)
            return restore
        self.run_case(damage, 1)


class EchoWitnessTests(unittest.TestCase):
    """The verdict depends on each cell's own witness files: through the real
    CLI on disposable copies, every missing, altered or misplaced witness
    -- with the summaries untouched -- leaves the run incomplete (3), and
    exact restoration returns 0."""

    def run_case(self, damage, want=3):
        rec = EchoRecorded(self)
        self.assertEqual(rec.code, 0)
        self.assertEqual(rec.cli()[0], 0, "the untouched run passes")
        summaries = {n: read_bytes(rec.path(n)) for n in
                     ("lab-observations.json", echo_stage.WITNESSES, "results.json")}
        restore = damage(rec)
        for n, b in summaries.items():
            self.assertEqual(read_bytes(rec.path(n)), b, "summary JSON unchanged")
        code, out = rec.cli()
        self.assertEqual(code, want, out)
        self.assertNotIn("offline evaluation exit 0", out)
        restore()
        code, out = rec.cli()
        self.assertEqual(code, 0, out)
        return out

    def remove(self, rec, rel):
        path = rec.path(rel)
        original = read_bytes(path)
        os.remove(path)

        def restore():
            with open(path, "wb") as f:
                f.write(original)
        return restore

    def rewrite(self, rec, rel, fn):
        path = rec.path(rel)
        original = read_bytes(path)
        with open(path, "wb") as f:
            f.write(fn(original))

        def restore():
            with open(path, "wb") as f:
                f.write(original)
        return restore

    def test_top_level_files_only(self):
        rec = EchoRecorded(self)
        self.assertEqual(rec.cli()[0], 0)
        top = tempfile.mkdtemp(prefix="t7i-top-")
        self.addCleanup(shutil.rmtree, top, True)
        for n in os.listdir(rec.dir):
            if os.path.isfile(rec.path(n)):
                shutil.copyfile(rec.path(n), os.path.join(top, n))
        code, out = rec.cli(ev=top)
        self.assertEqual(code, 3, out)
        self.assertNotIn(" PASS", out.replace("(diagnostic)", ""))

    def test_missing_mandatory_pcap(self):
        self.run_case(lambda r: self.remove(r, "lab/t7-i-tunnel-host-v4-asym-a/rb.pcap"))

    def test_changed_capture(self):
        def flip(b):
            b = bytearray(b)
            b[-1] ^= 0xFF
            return bytes(b)
        self.run_case(lambda r: self.rewrite(r, "lab/t7-i-awg-s4-64/tun-b.pcap", flip))

    def test_truncated_capture(self):
        self.run_case(lambda r: self.rewrite(r, "lab/t7-i-ipv6-inner/ra.pcap", lambda b: b[:-7]))

    def test_missing_tcpdump_report(self):
        self.run_case(lambda r: self.remove(r, "lab/t7-i-echo-blocked/rb.pcap.txt"))

    def test_missing_status_trace(self):
        self.run_case(lambda r: self.remove(r, "lab/t7-i-stock-wg-plain/status-trace.json"))

    def test_witness_from_another_cell(self):
        def damage(r):
            src = read_bytes(r.path("lab/t7-i-tunnel-host-v4-asym-b/tun-b.pcap"))
            return self.rewrite(r, "lab/t7-i-tunnel-host-v4-asym-a/tun-b.pcap", lambda b: src)
        self.run_case(damage)

    def test_missing_application_input(self):
        self.run_case(lambda r: self.remove(r, "lab/t7-i-ptb-blocked-echo-allowed/recv-b.jsonl"))

    def test_missing_oracle_input(self):
        self.run_case(lambda r: self.remove(r, "lab/t7-i-beyond-peer-segment/s.pcap"))

    def test_summary_contradicting_its_witnesses(self):
        # Summary and inventory rewritten consistently with each other, but
        # not with the witnesses: still incomplete.
        rec = EchoRecorded(self)
        self.assertEqual(rec.cli()[0], 0)
        with open(rec.path("lab-observations.json")) as f:
            obs = json.load(f)
        obs["t7-i-beyond-peer-segment"]["observed"]["i_confirmed_max"] = 900
        with open(rec.path(echo_stage.WITNESSES)) as f:
            cells, wit = obs, json.load(f)
        res = echo_stage.evaluate(echo_section(), echo_stage.witnessed(
            rec.dir, echo_section(), cells, wit, rec.candidate, SYNTH_PEERS),
            {n: "passed" for n in echo_section()["named_tests"]["names"]})
        self.assertEqual(res["cells"]["t7-i-beyond-peer-segment"]["status"], "INCOMPLETE")
        self.assertEqual(res["exit"], 3)


# ---------------------------------------------------------------- stage 7.R
#
# The same engine with the stage's own record: synthetic witnesses of the six
# responder cells, their derivation, and the evaluator through its real CLI.

import task7_responder_lab as rlab  # noqa: E402
import task7_responder_stage as rstage  # noqa: E402
import task7_vectors as codec  # noqa: E402

R_STAGE = rstage.RESPONDER
R_PEERS = {k: SYNTH_PEERS[k] for k in ("awg_go", "awg31_go")}
_R_CANDIDATE = []


def responder_candidate_repo():
    """A disposable candidate holding every 7.R identity file."""
    if not _R_CANDIDATE:
        d = tempfile.mkdtemp(prefix="t7r-repo-")
        atexit.register(shutil.rmtree, d, True)
        pm = os.path.join(d, "tests", "pmtu")
        os.makedirs(pm)
        for n in R_STAGE.identity_files:
            shutil.copyfile(os.path.join(PMTU, n), os.path.join(pm, n))
        shutil.copyfile(MANIFEST, os.path.join(d, *matrix.CANDIDATE_MANIFEST.split("/")))
        subprocess.run(GIT + ["init", "-q", d], check=True)
        subprocess.run(GIT + ["-C", d, "add", "-A"], check=True)
        subprocess.run(GIT + ["-C", d, "commit", "-q", "-m", "candidate"], check=True)
        _R_CANDIDATE.append((d, git_out(d, "rev-parse", "HEAD"),
                             git_out(d, "rev-parse", "HEAD^{tree}")))
    return _R_CANDIDATE[0]


def responder_section():
    return echo_stage.section(manifest(), R_STAGE)


def r_status(state, tier, confirmed=None, operational=1200, secondary="configured",
             claims=(0, 0, 0, 0), generation=1, key=7, scope=None, rr=None):
    st = raw_status(state, tier, scope if confirmed else None, confirmed, operational, secondary,
                    claims, generation)
    st.update({"pmtu_secondary": "responder", "pmtu_secondary_key_id": str(key),
               "pmtu_rr_upper_u": "none" if rr is None else str(rr),
               "pmtu_claimed_unmatched": ",".join("%s:0" % n for n in rlab.UNMATCHED)})
    return st


def bound(samples):
    """`samples` with the generations the controller would show, where a
    sample does not say: one path and profile, and an evidence generation
    raised by every new session or key and by every start or end of tier R.
    A field given as None is left out."""
    out, last, evidence = [], None, 4
    for t, st in samples:
        now = (st.get("pmtu_session_generation"), st.get("pmtu_secondary_key_id"),
               st.get("pmtu_tier") == "r"
               or st.get("pmtu_secondary_state", "configured") != "configured")
        evidence += last not in (None, now)
        last = now
        st = dict({"pmtu_path_generation": "3", "pmtu_profile_generation": "1",
                   "pmtu_evidence_generation": str(evidence)}, **st)
        out.append([t, {k: v for k, v in st.items() if v is not None}])
    return out


def r_up(sizes, scope="responder_tunnel_host", start=10, key=7, generation=1, verified=0, rr=None):
    """Samples of one run: E, readiness, then each confirmed size, one a
    second from `start` on (each half a second after its exchange)."""
    out = [(start - 5, r_status("capability", "e", generation=generation, key=key,
                                claims=(verified,) * 3 + (0,)))]
    n = verified + 1
    out.append((start + 0.5, r_status("base", "r", None, 1200, "ready", (n, n, n, 0),
                                      generation, key)))
    for i, u in enumerate(sizes, 1):
        n = verified + 1 + i
        out.append((start + i + 0.5, r_status("search", "r", u, u, "ready", (n, n, n, 0),
                                              generation, key, scope, rr)))
    return out


def r_down(start, requests, generation=1, verified=0):
    return [(start, r_status("local_fallback", "l", None, 1200, "unreachable",
                             (requests, verified, verified, 0), generation))]


def q(t, length, key=7, **kw):
    """One request `t` seconds into the cell; `ack` False: none on B's
    tunnel; `back` False: R drops the returning datagram; `back_u` its U;
    `epoch` the request's epoch (else one for each key)."""
    return dict({"t": t, "L": length, "key": key, "ack": True, "back": True}, **kw)


R_STORIES = {
    "t7-r-tunnel-host": dict(
        reqs=[q(10, 176), q(11, 1168), q(12, 1440)] + [q(t, 176, back=False, epoch=17) for t in (40, 41, 42)],
        samples=r_up((1200, 1472)) + [(30, r_status("complete", "r", 1472, 1472, "ready",
                                                    (3, 3, 3, 0), 1, 7, "responder_tunnel_host"))]
        + r_down(50, 6, 2, 3), then=(20, 20, 60), garbage=15),
    "t7-r-beyond-peer": dict(
        reqs=[q(10, 176), q(11, 1168, ack=False), q(12, 516), q(13, 968)],
        samples=r_up((), "responder_tunnel_plus_path")
        + [(12.5, r_status("search", "r", 548, 548, "ready", (3, 2, 2, 0), 1, 7,
                           "responder_tunnel_plus_path")),
           (13.5, r_status("search", "r", 1000, 1000, "ready", (4, 3, 3, 0), 1, 7,
                           "responder_tunnel_plus_path"))]),
    "t7-r-no-service": dict(reqs=[q(t, 176, ack=False) for t in (10, 11, 12)],
                            samples=r_down(20, 3)),
    "t7-r-wrong-credential": dict(reqs=[q(t, 176, ack=False) for t in (10, 11, 12)],
                                  samples=r_down(20, 3)),
    "t7-r-rotation": dict(
        reqs=[q(10, 176), q(11, 1168), q(40, 176, 8), q(41, 1168, 8)],
        samples=r_up((1200,)) + r_up((1200,), start=40, key=8, verified=2),
        then=(20, 20.1, 60)),
    "t7-r-awg31-envelope": dict(
        reqs=[q(10, 176, back_u=300), q(11, 1104, back_u=777), q(12, 1232, back_u=640),
              q(13, 1264, back_u=1100)],
        samples=r_up((1200, 1328, 1360), rr=1391)),
}


def synth_r_cell(ev, cid, k, story):
    """Write responder cell `cid`'s witness files as a run leaves them.
    `story` edits: `captures` {file: fn(rows)}, `log` fn(events) -> events,
    `cell` and `sender` {field: value}, `status` fn(samples) -> samples,
    `files` {name: bytes to append}."""
    spec = rlab.spec_of(cid)
    d = os.path.join(ev, "lab", cid)
    os.makedirs(d, exist_ok=True)
    s4 = 64 if "s4=64" in spec["awg"] else 0
    t0 = 1000.0 * k
    a4, b4 = echo_lab.lab_endpoints(k)
    source, beyond = "10.77.0.2", spec["target"] == "beyond"
    target = "10.78.0.10" if beyond else "10.77.0.1"
    pack = lambda x: socket.inet_aton(x)  # noqa: E731

    def dump(name, obj):
        with open(os.path.join(d, name), "w") as f:
            json.dump(obj, f, indent=1, sort_keys=True)

    dump("cell.json", dict({
        "cell": cid, "spec": spec, "k": k, "source": source, "target": target, "port": 4797,
        "family": 4, "s4": s4, "app": rlab.app_of(spec), "app_source": source,
        "app_dest": "10.77.0.1", "outer_a": a4, "outer_b": b4,
        "a_routed": ["10.77.0.2", "fd00:77::2"], "b_routed": ["10.77.0.1", "fd00:77::1"],
        "service_sha256": rlab.service_digest() if spec["service"] else None},
        **story.get("cell", {})))
    ifname = "t7r%db" % k
    label, kind = PEER_LABEL[spec["peer"]]
    dump("sender.json", dict({
        "peer": spec["peer"], "label": label, "kind": kind,
        "binary_sha256": SYNTH_PEERS[label]["sha256"], "device_keys": spec["awg"],
        "ifname": ifname, "link_before": ip_link_json(100 + k, ifname, 1420),
        "link_after": ip_link_json(100 + k, ifname, 1420)}, **story.get("sender", {})))
    then = story.get("then")
    dump("phases.json", {
        "t_send": t0 + 0.4, "t_app": t0 + 0.45, "t_observe_end": t0 + (then[0] if then else 90),
        "t_then": then and t0 + then[0], "t_switched": then and t0 + then[1],
        "t_then_end": then and t0 + then[2], "t_stop": t0 + 100})
    tun_a = [(t0 + t, _udp(4, "10.77.0.1", source, 40003, 9000,
                           task6_lab.payload(3, n, rlab.REVERSE["len"])))
             for n, t in enumerate(range(21, 60, 2) if spec["then"] == "ack_block" else ())]
    samples = story.get("status", list)(bound(story["samples"]))
    dump("status-trace.json", {"samples": [[t0 + t, st] for t, st in samples]})
    blocked = spec["then"] == "ack_block"
    ra, rb, tun_b, at_s, log = [], [], [], [], []

    def offloaded(ip):
        """`ip` as its own host's capture shows it: the UDP checksum left to
        the device, so the field holds the pseudo-header's sum alone."""
        part = _csum(ip[12:20] + struct.pack("!HH", 17, len(ip) - 20)) ^ 0xFFFF
        return ip[:26] + struct.pack("!H", part) + ip[28:]

    def outer(ts, src, dst, sport, dport, payload, both=True):
        pkt = _udp(4, src, dst, sport, dport, payload)
        first, second = (ra, rb) if src == a4 else (rb, ra)
        first.append((ts, pkt))
        if both:
            second.append((ts + 0.002, pkt))

    def event(ts, payload, sport, verdict, ack):
        f = codec.r_fields(payload)
        log.append(dict({
            "event": "datagram", "t_in": round(ts, 6), "t": round(ts + 0.0005, 6), "src": source,
            "sport": sport, "len": len(payload), "verdict": verdict,
            "sha256": hashlib.sha256(payload).hexdigest(), "ack_len": len(ack) if ack else None,
            "ack_sha256": hashlib.sha256(ack).hexdigest() if ack else None},
            **({"kind": f["kind"], "key_id": f["key_id"], "epoch": f["epoch"].hex(),
                "seq": f["seq"]} if f else {})))

    app = rlab.app_of(spec)
    with open(os.path.join(d, "recv-b.jsonl"), "w") as f:
        # The last one outlives the blocked phase, as every capture does.
        for seq, at in enumerate((3, 4, 5) + ((61,) if blocked else ())):
            ts, data = t0 + at, task6_lab.payload(app["tag"], seq, app["len"])
            ip = _udp(4, source, "10.77.0.1", 40000, app["port"], data)
            if blocked:
                tun_a.append((ts - 0.005, ip))
            outer(ts - 0.004, a4, b4, task6_lab.WG_A, task6_lab.WG_B,
                  _outer(s4, 8, seq + 1, 160 + s4))
            tun_b.append((ts, ip))
            f.write(json.dumps({"t": ts + 0.002, "len": len(data), "tag": app["tag"], "seq": seq,
                                "sha": hashlib.sha256(data).hexdigest()}) + "\n")
    if "garbage" in story:
        ts, data = t0 + story["garbage"], task6_lab.payload(9, 0, 200)
        tun_b.append((ts, _udp(4, source, target, 40002, 4797, data)))
        event(ts + 0.0002, data, 40002, "header", None)
    sides = at_s if beyond else tun_b
    for i, r in enumerate(story["reqs"], 1):
        t, length, key = t0 + r["t"], r["L"], r["key"]
        k_req, k_ack = codec.r_keys(rlab.credential(cid, key), key)
        named = r.get("epoch", key)
        epoch, sport = bytes([named]) * 16, 50000 + named
        req = codec.r_request(length - 28, length + 32 + s4, length, k_req, key, epoch,
                              bytes([i]) * 16, i)
        outer(t - 0.004, a4, b4, task6_lab.WG_A, task6_lab.WG_B,
              _outer(s4, 7, i, length + 32 + s4))
        tun_b.append((t, codec.udp_packet(pack(source), pack(target), sport, 4797, req)))
        if beyond:
            if length > echo_lab.SEGMENT_MTU:
                continue
            at_s.append((t + 0.001, codec.udp_packet(pack(source), pack(target), sport, 4797, req,
                                                     ttl=62)))
        if spec["service"] is None:
            continue
        if spec["service"] == "wrong":
            event(t + 0.0012, req, sport, "tag", None)
            continue
        if spec["then"] == "rotate" and (r["t"] > then[1] if key == 7 else r["t"] < then[0]):
            # The service no longer, or not yet, holds this key.
            event(t + 0.0012, req, sport, "key_id", None)
            continue
        ack = codec.r_ack(req, k_ack)
        event(t + 0.0012, req, sport, "accepted", ack)
        reply = codec.udp_packet(pack(target), pack(source), 4797, sport, ack, ident=i)
        sides.append((t + 0.0015, offloaded(reply)))
        if beyond:
            tun_b.append((t + 0.002, offloaded(codec.udp_packet(
                pack(target), pack(source), 4797, sport, ack, ident=i, ttl=62))))
        outer(t + 0.003, b4, a4, task6_lab.WG_B, task6_lab.WG_A,
              _outer(s4, 9, i, r.get("back_u", sealed_u(172, 1420, s4))), r["back"])
    if spec["service"]:
        keys = [[7]] + ([[7, 8], [8]] if spec["then"] == "rotate" else [])
        head = {"event": "start", "t": t0, "bind": target, "port": 4797, "keys": [7], "pid": 1}
        # The new key before the client's switch, the old one's removal after.
        extra = [{"event": "reload", "t": t0 + t, "keys": x}
                 for t, x in zip((then or (0, 0))[:2], keys[1:])]
        counts = {}
        for e in log:
            counts[e["verdict"]] = counts.get(e["verdict"], 0) + 1
        log = sorted([head] + extra + log, key=lambda e: e["t"])
        log.append({"event": "stop", "t": t0 + 100, "counts": counts})
        log = story.get("log", list)(log)
        with open(os.path.join(d, "service.jsonl"), "w") as f:
            f.write("".join(json.dumps(e, sort_keys=True) + "\n" for e in log))
        open(os.path.join(d, "service.err"), "w").close()
    with open(os.path.join(d, "a-candidate.log"), "w") as f:
        f.write("candidate log\n")
    for n, (ts, ip) in enumerate(tun_a[:-4] if blocked else ()):
        tun_b.append((ts - 0.006, offloaded(ip)))
        outer(ts - 0.005, b4, a4, task6_lab.WG_B, task6_lab.WG_A,
              _outer(s4, 14, n + 1, sealed_u(len(ip), 1420, s4)))
    edit = story.get("captures", {})
    for name, packets, iface in (("ra", ra, "ra"), ("rb", rb, "rb"), ("tun-a", tun_a, "t7r%da" % k),
                                 ("tun-b", tun_b, ifname)) + ((("s", at_s, "eth0"),) if beyond
                                                              else ()):
        write_capture(os.path.join(d, name + ".pcap"), edit.get(name, list)(packets), iface=iface)
    for name, data in story.get("files", {}).items():
        with open(os.path.join(d, name), "ab") as f:
            f.write(data)


class ResponderRecorded(EchoRecorded):
    """A complete synthetic 7.R run, recorded by the engine's own `finish`
    and sealed as the wrapper seals it; `stories` edits cells' stories."""

    def __init__(self, test, stories=None):
        self.repo, self.candidate, self.tree = responder_candidate_repo()
        self.dir = tempfile.mkdtemp(prefix="t7r-")
        test.addCleanup(shutil.rmtree, self.dir, True)
        sec, cells, wit = responder_section(), {}, {}
        for k, c in enumerate(sec["cells"], 1):
            cid = c["id"]
            synth_r_cell(self.dir, cid, k, dict(R_STORIES[cid], **(stories or {}).get(cid, {})))
            try:
                cells[cid] = rlab.derive(self.dir, cid, R_PEERS)
                wit[cid] = rlab.inventory(self.dir, cid)
            except echo_stage.WITNESS_FAILURES as e:
                cells[cid] = {"cell": cid, "incomplete": "setup: %s: %s" % (type(e).__name__, e)}
        self.dump("lab-observations.json", cells)
        self.dump(echo_stage.WITNESSES, {
            "schema": 1, "harness": R_STAGE.harness, "stage": R_STAGE.name,
            "candidate": self.candidate, "cells": wit})
        names = sec["named_tests"]["names"]
        write_named(self.dir, named_log(names), "")
        for n in ("host-state-before.txt", "host-state-after.txt"):
            write_text(self.path(n), "same host\n")
        ident, bad = echo_stage.verify_identity(MANIFEST, self.repo, self.candidate, R_STAGE)
        test.assertEqual(bad, [])
        self.finish({"harness": R_STAGE.harness, "stage": R_STAGE.name,
                     "candidate": self.candidate, "base": "b" * 40, "candidate_tree": self.tree,
                     "identity": ident, "identity_candidate": self.candidate,
                     "identity_verified": True, "manifest_sha256": sha(MANIFEST),
                     "named_tests": named_info(len(names)),
                     "lab": {"tag": "t7r", "peers": R_PEERS}})

    def dump(self, name, obj):
        with open(self.path(name), "w") as f:
            json.dump(obj, f, indent=1, sort_keys=True)

    def finish(self, meta):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.code = echo_stage.finish(self.dir, responder_section(), meta, st=R_STAGE)
        self.report = out.getvalue()
        self.seal(self.code, self.code)

    def cli(self, candidate=None, stage="responder", ev=None):
        return super().cli(candidate, stage, ev)

    def rederive(self, cid):
        """Judge the run again on cell `cid`'s present files, re-bound and
        re-sealed as a run of its own."""
        load = lambda n: json.loads(read_bytes(self.path(n)))  # noqa: E731
        cells, wit = load("lab-observations.json"), load(echo_stage.WITNESSES)
        cells[cid] = rlab.derive(self.dir, cid, R_PEERS)
        wit["cells"][cid] = rlab.inventory(self.dir, cid)
        self.dump("lab-observations.json", cells)
        self.dump(echo_stage.WITNESSES, wit)
        self.finish(load("results.json")["meta"])


def r_verdict(test, cid, **edit):
    """One synthetic cell with `edit`, derived and judged by its checks."""
    ev = tempfile.mkdtemp(prefix="t7r-one-")
    test.addCleanup(shutil.rmtree, ev, True)
    synth_r_cell(ev, cid, rlab.MANDATORY.index(cid) + 1, dict(R_STORIES[cid], **edit))
    cell = {c["id"]: c for c in responder_section()["cells"]}[cid]
    try:
        obs = rlab.derive(ev, cid, R_PEERS)
    except echo_stage.WITNESS_FAILURES as e:
        obs = {"incomplete": str(e)}
    return (obs,) + matrix.evaluate_cell(cell, obs)


NEGATIVE = ("t7-r-no-service", "t7-r-wrong-credential")
# E, then readiness asked for in vain, then the fallback.
R_WAITING = [(5, r_status("capability", "e"))] + [
    (t, r_status("readiness", "r", None, 1200, "pending", (n, 0, 0, 0)))
    for n, t in enumerate((10.5, 11.5, 12.5), 1)] + r_down(20, 3)


def _once(field, value):
    """An edit of the second waiting sample alone: `field` becomes `value`
    of it, and the next sample shows what it showed before."""
    def edit(samples):
        st = samples[2][1]
        assert st["pmtu_secondary_state"] == "pending"
        assert value(st[field]) != st[field]
        st[field] = value(st[field])
    return edit


# What only one sample of a cell that must claim nothing shows: the exit, and
# the reasons the evaluator gives.
R_TRANSIENT = {
    "ready": (_once("pmtu_secondary_state", lambda v: "ready"), 1, (
        "observed.secondary_ready_seen = True",
        "missing metric verification.supported",
        "unsupported: readiness shown at")),
    "a verified count, taken back": (
        _once("pmtu_secondary_claims", lambda v: v.replace("verified:0", "verified:1")), 3, (
            "missing metric confirmations.supported",
            "missing metric verification.supported",
            "unsupported: verified ran back at")),
    "an evidence generation, taken back": (
        _once("pmtu_evidence_generation", lambda v: str(int(v) + 1)), 3, (
            "missing metric verification.supported",
            "unsupported: the evidence generation ran back at")),
}


class ReverseEvidence:
    """Edits of the tunnel-host cell's captures in its blocked phase. The
    story there: ACKs at 40, 41 and 42 s, each sealed as U 208 that R's B
    side shows 1.5 ms later and R drops, and B's stream every 2 s from 21 s
    to 59 s, each packet on B's tunnel, then 1 ms later as U 128 on R's B
    side, 2 ms later on its A side and 3 ms later on A's tunnel."""

    CID, T0 = "t7-r-tunnel-host", 1020
    A, B = "10.240.1.1", "10.241.1.2"
    ACK, STREAM = 208, 128
    # The one field of the tunnel's flow each wrong flow changes.
    WRONG = {"source address": {"src": "10.241.1.9"}, "destination address": {"dst": "10.240.1.9"},
             "source port": {"sport": task6_lab.WG_B + 1},
             "destination port": {"dport": task6_lab.WG_A + 1}}

    @classmethod
    def outer(cls, payload, **flow):
        f = dict({"src": cls.B, "dst": cls.A, "sport": task6_lab.WG_B, "dport": task6_lab.WG_A},
                 **flow)
        return _udp(4, f["src"], f["dst"], f["sport"], f["dport"], payload)

    @classmethod
    def edit(cls, u, fn, only=None):
        """rows -> rows with `fn(ts, payload, first payload)` (a list of
        rows) for the blocked phase's B -> A datagrams of `u`, or just for
        those whose place in the capture is in `only`."""
        def run(rows):
            rows = sorted(rows, key=lambda r: r[0])
            mine = [r for r in rows if r[0] > cls.T0 and len(r[1]) == 28 + u
                    and r[1][12:16] == socket.inet_aton(cls.B)]
            at = {id(r): n for n, r in enumerate(mine)}
            return [x for r in rows for x in
                    (fn(r[0], r[1][28:], mine[0][1][28:])
                     if id(r) in at and (only is None or at[id(r)] in only) else [r])]
        return run

    @classmethod
    def moved(cls, u, only=None, dt=0.0, **flow):
        return cls.edit(u, lambda t, data, _: [(t + dt, cls.outer(data, **flow))], only)

    @classmethod
    def one_identity(cls, u):
        """Every datagram of `u` with the bytes of the phase's first."""
        return cls.edit(u, lambda t, _, first: [(t, cls.outer(first))])

    @staticmethod
    def plus(*extra):
        return lambda rows: rows + list(extra)

    @staticmethod
    def between(low, high):
        return lambda rows: [r for r in rows if not low <= r[0] <= high]

    def unproven(self, why, metric=None, both=False, **captures):
        """The cell loses PASS as INCOMPLETE, for the stated reason, with
        this half's counts withheld and the other half's intact."""
        obs, status, details = r_verdict(self, self.CID, captures={
            k.replace("_", "-"): v for k, v in captures.items()})
        self.assertEqual(status, "INCOMPLETE", details)
        block = obs["ack_block"]
        self.assertIn("missing metric ack_block." + (metric or self.METRIC), details)
        self.assertIn(why, json.dumps(block["unproven_why"]))
        self.assertNotIn(metric or self.METRIC, block)
        if not both:
            self.assertIn(self.OTHER, block)
        return block

    def verdict(self, want, captures=None, **edit):
        obs, status, details = r_verdict(self, self.CID, captures=captures or {}, **edit)
        self.assertEqual(status, want, details)
        return obs["ack_block"], details

    def copies(self, u, dt, **flow):
        """The phase's carriers of `u` at R's B side, `dt` later."""
        found = []

        def note(rows):
            self.moved(u)(rows)
            found.extend((r[0] + dt, self.outer(r[1][28:], **flow)) for r in rows
                         if r[0] > self.T0 and len(r[1]) == 28 + u
                         and r[1][12:16] == socket.inet_aton(self.B))
            return rows
        r_verdict(self, self.CID, captures={"rb": note})
        self.assertTrue(found)
        return found


# The coordinator's four contradictions of the 43220d6 package: the captures
# each edits, and the count it must withhold.
R_CONTRADICTIONS = {
    "wrong-ack-port": ({"rb": ReverseEvidence.moved(208, sport=task6_lab.WG_B + 1)}, "dropped"),
    "duplicate-ack-carrier": ({"rb": ReverseEvidence.one_identity(208)}, "dropped"),
    "wrong-stream-port": ({n: ReverseEvidence.moved(128, sport=task6_lab.WG_B + 1)
                           for n in ("ra", "rb")}, "reverse_delivered"),
    "duplicate-stream-carrier": ({n: ReverseEvidence.one_identity(128)
                                  for n in ("ra", "rb")}, "reverse_delivered"),
}


def on_wire(fn, forward, us, before=None, only=None):
    """Router capture edit: `fn(ip)` for the tunnel's datagrams A -> B
    (`forward`) or B -> A of a U in `us`, before the tunnel-host cell's block
    or after it (None: either, in any cell), or just for those whose place
    among them is in `only`. The edited packets keep a valid UDP checksum, so
    nothing but the edited field is wrong with them."""
    sport = struct.pack("!H", task6_lab.WG_A if forward else task6_lab.WG_B)

    def edit(rows):
        rows, n, out = sorted(rows, key=lambda r: r[0]), -1, []
        for t, ip in rows:
            if ip[20:22] == sport and len(ip) - 28 in us \
                    and before in (None, t < ReverseEvidence.T0):
                n += 1
                if only is None or n in only:
                    ip = checksummed(fn(ip))
            out.append((t, ip))
        return out
    return edit


def checksummed(ip):
    """An IPv4 UDP packet with the checksum of the datagram it declares."""
    start = (ip[0] & 0x0F) * 4
    size = struct.unpack("!H", ip[start + 4:start + 6])[0]
    udp = ip[start:start + 6] + b"\0\0" + ip[start + 8:start + size]
    value = _csum(ip[12:20] + struct.pack("!HH", 17, size) + udp) or 0xFFFF
    return ip[:start + 6] + struct.pack("!H", value) + ip[start + 8:]


def typed(value, at=0):
    """A packet's outer message type replaced by `value`, 32 bits, `at`
    bytes into the UDP payload."""
    return lambda ip: ip[:28 + at] + struct.pack("<I", value) + ip[32 + at:]


def declared(size):
    """A packet whose UDP header declares `size` bytes, none removed."""
    return lambda ip: ip[:24] + struct.pack("!H", size) + ip[26:]


REQUEST_US = (208, 1200, 1472)
# The coordinator's seven contradictions of the 4224062 package: message type
# 260 (04 01 00 00) for 4, and a UDP length of 40 before the same bytes.
R_INVALID = {
    "type260-ack": {"rb": on_wire(typed(260), False, (208,), False)},
    "type260-stream": {n: on_wire(typed(260), False, (128,)) for n in ("ra", "rb")},
    "type260-returns": {n: on_wire(typed(260), False, (208,), True) for n in ("ra", "rb")},
    "type260-requests-before": {n: on_wire(typed(260), True, REQUEST_US, True)
                                for n in ("ra", "rb")},
    "type260-requests-after": {n: on_wire(typed(260), True, REQUEST_US, False)
                               for n in ("ra", "rb")},
    "short-ack": {"rb": on_wire(declared(40), False, (208,), False)},
    "short-stream": {n: on_wire(declared(40), False, (128,)) for n in ("ra", "rb")},
}
R_INVALID_WHY = {"type260": "is no WireGuard message (type 260 at offset 0)",
                 "short": "declares 40 bytes, its IP packet carries"}


class ResponderWireTests(ReverseEvidence, unittest.TestCase):
    """R-TYPE and R-ULEN: a carrier is transport data by its whole 32-bit
    type behind the S4 bytes, inside the UDP datagram its header declares.
    Anything else on the tunnel's flow is invalid evidence, not a drop, a
    missing carrier or a delivery."""

    ENVELOPE = "t7-r-awg31-envelope"
    # Every kind of carrier: direction, sizes, before the block or after it.
    CARRIERS = {"request before": (True, REQUEST_US, True),
                "request after": (True, REQUEST_US, False),
                "returned ACK": (False, (208,), True), "blocked ACK": (False, (208,), False),
                "stream": (False, (128,), False)}

    def refused(self, why, cid=None, **captures):
        obs, status, details = r_verdict(self, cid or self.CID, captures={
            k.replace("_", "-"): v for k, v in captures.items()})
        self.assertEqual(status, "INCOMPLETE", details)
        self.assertIn(why, obs.get("incomplete", ""), details)

    def accepted(self, cid=None, **captures):
        obs, status, details = r_verdict(self, cid or self.CID, captures={
            k.replace("_", "-"): v for k, v in captures.items()})
        self.assertEqual(status, "PASS", details)
        return obs

    def each_carrier(self, fn, why):
        for name, (forward, us, before) in self.CARRIERS.items():
            sides = (("ra",), ("rb",), ("ra", "rb"))
            for at in sides if name != "blocked ACK" else (("rb",),):
                for only in (None, (1,)):
                    with self.subTest(name, sides=at, only=only):
                        self.refused(why, **{n: on_wire(fn, forward, us, before, only)
                                             for n in at})

    def contradictions(self, kind):
        for name, captures in R_INVALID.items():
            if name.startswith(kind):
                with self.subTest(name):
                    self.refused(R_INVALID_WHY[kind], **captures)

    def test_type_contradictions(self):
        self.contradictions("type260")

    def test_length_contradictions(self):
        self.contradictions("short")

    def test_type_of_each_carrier(self):
        self.each_carrier(typed(260), "no WireGuard message (type 260")

    def test_every_byte_of_the_type(self):
        for value in (4 | 1 << 8, 4 | 1 << 16, 4 | 1 << 24, 4 | 0xFF << 24, 5, 0, 1, 1 << 24):
            with self.subTest(hex(value)):
                self.refused("(type %d at offset 0)" % value, rb=on_wire(
                    typed(value), False, (208,), False, (0,)))
        # The unchanged type through the same edit is the genuine capture.
        self.assertEqual(self.accepted(rb=on_wire(typed(4), False, (208,)))["ack_block"][
            "dropped"], 3)

    def test_type_behind_the_s4_bytes(self):
        ours = (272, 1200, 1328, 1360)
        edit = lambda fn: {n: on_wire(fn, True, ours) for n in ("ra", "rb")}  # noqa: E731
        for value in (260, 4 | 1 << 16, 4 | 1 << 24):
            with self.subTest(value):
                self.refused("(type %d at offset 64)" % value, self.ENVELOPE,
                             **edit(typed(value, 64)))
        # The type where a message without junk has it is no type here.
        self.refused("at offset 64)", self.ENVELOPE, **edit(
            lambda ip: typed(0, 64)(typed(4)(ip))))
        # The junk itself may hold anything.
        for junk in (260, 1, 0xFFFFFFFF):
            with self.subTest(junk=junk):
                self.accepted(self.ENVELOPE, **edit(typed(junk)))

    def test_short_datagrams_have_no_type(self):
        for size in (0, 3, 4, 31):
            with self.subTest(size):
                self.refused("no WireGuard message", rb=self.plus((1035, self.outer(
                    _outer(0, 5, 1, 32)[:size]))))
        # A keepalive is the shortest message.
        self.accepted(rb=self.plus((1035, self.outer(_outer(0, 5, 1, 32)))))

    def test_control_messages(self):
        def message(kind, size, reverse):
            data = struct.pack("<I", kind) + bytes(size - 4)
            ends = (self.B, self.A, task6_lab.WG_B, task6_lab.WG_A)
            if not reverse:
                ends = (self.A, self.B, task6_lab.WG_A, task6_lab.WG_B)
            return _udp(4, *ends, data)
        for kind, size in ((1, 148), (2, 92), (3, 64)):
            for reverse in (True, False):
                with self.subTest(kind, reverse=reverse):
                    row = self.plus((1035, message(kind, size, reverse)))
                    self.accepted(ra=row, rb=row)
                    for bad in (message(kind, size - 1, reverse), message(kind, size + 1, reverse),
                                message(kind | 256, size, reverse)):
                        self.refused("no WireGuard message", rb=self.plus((1035, bad)))

    def test_a_long_handshake_is_no_request(self):
        """With random trailers a handshake message may have a request's
        size, and any byte at the S4 offset: only the whole type counts."""
        a, b = echo_lab.lab_endpoints(rlab.MANDATORY.index(self.ENVELOPE) + 1)
        t0 = 1000 * (rlab.MANDATORY.index(self.ENVELOPE) + 1)
        for low in (4, 0):
            data = struct.pack("<I", 1) + bytes(60) + struct.pack("<I", 0x0100 | low)
            row = self.plus((t0 + 11 - 0.003, _udp(4, a, b, task6_lab.WG_A, task6_lab.WG_B,
                                                   data + bytes(1200 - len(data)))))
            with self.subTest(low):
                self.accepted(self.ENVELOPE, ra=row, rb=row)

    def test_unrelated_traffic(self):
        for value in (260, 5, 4):
            noise = [(t, _udp(4, src, dst, 7777, 8888, struct.pack("<I", value) + bytes(204)))
                     for t in (1011, 1035, 1040.0031)
                     for src, dst in ((self.B, self.A), (self.A, self.B), ("10.9.9.1", "10.9.9.2"))]
            with self.subTest(value):
                self.assertEqual(self.accepted(ra=self.plus(*noise), rb=self.plus(*noise))[
                    "ack_block"]["dropped"], 3)

    def test_length_of_each_carrier(self):
        self.each_carrier(declared(40), "declares 40 bytes, its IP packet carries")

    def test_length_by_one_byte(self):
        for size in (8, 215):
            with self.subTest(size):
                self.refused("declares %d bytes, its IP packet carries 216" % size, rb=on_wire(
                    declared(size), False, (208,), False, (2,)))
        self.accepted(rb=on_wire(declared(216), False, (208,)))

    def test_length_on_other_flows_and_tunnels(self):
        short = lambda src, dst, sport, dport: checksummed(declared(40)(  # noqa: E731
            _udp(4, src, dst, sport, dport, bytes(100))))
        for n in ("ra", "rb"):
            with self.subTest(n):
                self.refused("declares 40 bytes", **{n: self.plus((1035, short(
                    self.B, self.A, 7777, 8888)))})
        for n in ("tun_a", "tun_b"):
            with self.subTest(n):
                self.refused("declares 40 bytes", **{n: self.plus((1035, short(
                    "10.77.0.2", "10.77.0.1", 40000, 9000)))})

    def test_bounds_of_the_ip_packet(self):
        """The IP header's own lengths bound the datagram: options are not
        payload, link padding is not data."""
        good = checksummed(_udp(4, self.B, self.A, 7777, 8888, b"abc"))

        def options(size):
            ip = bytearray(good[:20] + bytes(4) + good[20:])
            ip[0], ip[2:4], ip[10:12] = 0x46, struct.pack("!H", len(ip)), b"\0\0"
            ip[28:30] = struct.pack("!H", size)
            ip[10:12] = struct.pack("!H", _csum(bytes(ip[:24])))
            return bytes(ip)
        self.accepted(rb=self.plus((1035, options(11))))
        self.refused("declares 10 bytes, its IP packet carries 11",
                     rb=self.plus((1035, options(10))))
        six = _udp(6, "fd00::1", "fd00::2", 7777, 8888, b"abc")
        self.accepted(rb=self.plus((1035, six)))
        self.refused("declares 10 bytes, its IP packet carries 11", rb=self.plus((
            1035, six[:44] + struct.pack("!H", 10) + six[46:])))
        d = tempfile.mkdtemp(prefix="t7r-eth-")
        self.addCleanup(shutil.rmtree, d, True)
        path = os.path.join(d, "rb.pcap")
        for ip, fine in ((good, True), (good[:24] + b"\0\x0a" + good[26:], False)):
            frame = bytes(12) + b"\x08\x00" + ip + bytes(60 - 14 - len(ip))
            with open(path, "wb") as f:
                f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
                        + struct.pack("<IIII", 1, 0, len(frame), len(frame)) + frame)
            write_text(path + ".txt", "tcpdump: listening on rb, link-type EN10MB\n1 packet "
                       "captured\n1 packet received by filter\n0 packets dropped by kernel\n")
            try:
                rlab.udp_bounds(path)
                said = ""
            except rlab.SetupError as e:
                said = str(e)
            self.assertEqual("declares 10 bytes" in said, not fine, said)
            self.assertEqual(said == "", fine, said)

    def test_cutoff(self):
        # Every capture goes on past the phase: its last second is left out.
        self.assertEqual(self.accepted()["ack_block"]["cutoff_s"], 1.0)
        early = {n: lambda rows: [r for r in rows if r[0] < 1059.5] for n in rlab.CAPTURES}
        block = self.accepted(**{k.replace("-", "_"): v for k, v in early.items()})["ack_block"]
        self.assertEqual((block["cutoff_s"], block["at_edge"]), (2.006, 1))


class ResponderBlockedAckTests(ReverseEvidence, unittest.TestCase):
    """R-ACK: a dropped ACK is one accepted exchange's own datagram, seen at
    R's B side on the tunnel's flow and nowhere after it."""

    METRIC, OTHER = "dropped", "reverse_delivered"

    def test_genuine_drops(self):
        block, _ = self.verdict("PASS")
        self.assertEqual((block["dropped"], block["dropped_us"]), (3, [208]))
        self.assertEqual([(f["fate"], f["u"], f["to_rb_ms"]) for f in block["fates"]],
                         [("dropped", 208, 1.5)] * 3)
        self.assertEqual(len({f["outer_sha256_prefix"] for f in block["fates"]}), 3)

    def test_contradictions(self):
        for name in ("wrong-ack-port", "duplicate-ack-carrier"):
            captures, metric = R_CONTRADICTIONS[name]
            with self.subTest(name):
                self.unproven("", metric, **captures)

    def test_wrong_flow_at_rb(self):
        for name, flow in self.WRONG.items():
            for only in (None, (1,)):
                with self.subTest(name, only=only):
                    block = self.unproven("no datagram of its size on the tunnel's flow",
                                          rb=self.moved(self.ACK, only, **flow))
                    self.assertEqual(block["unproven"]["ack"], 1 if only else 3)

    def test_bytes_at_ra_on_another_flow_are_no_drop(self):
        self.unproven("on another flow", ra=self.plus(
            *self.copies(self.ACK, dt=0.002, **self.WRONG["source port"])))
        # From B's own port they are a leak of an ACK's size as well: measured.
        for name in ("destination port", "source address", "destination address"):
            with self.subTest(name):
                _, why = self.verdict("FAIL", {"ra": self.plus(
                    *self.copies(self.ACK, dt=0.002, **self.WRONG[name]))})
                self.assertIn("ack_block.ack_sized_at_ra", why[0])

    def test_repeats_of_one_datagram_are_one_drop(self):
        # Two more rows of the first ACK's datagram instead of the others' own.
        block = self.unproven("repeats an outer payload", rb=self.one_identity(self.ACK))
        self.assertEqual([f["fate"] for f in block["fates"]], ["dropped", None, None])
        # A duplicate row of each drop beside it changes nothing.
        twice = self.edit(self.ACK, lambda t, data, _: [(t, self.outer(data)),
                                                       (t + 0.0001, self.outer(data))])
        self.assertEqual(self.verdict("PASS", {"rb": twice})[0]["dropped"], 3)

    def test_earlier_observations_are_no_carrier(self):
        # The same bytes before the ACK: in this phase, before it, on the
        # other side of R, and on another flow.
        for name, side, t, flow in (
                ("this phase", "rb", 1035, {}), ("before the phase", "rb", 1005, {}),
                ("at RA before the phase", "ra", 1005, {}),
                ("another flow", "rb", 1005, {"sport": 7777, "dport": 8888})):
            with self.subTest(name):
                early = (t, self.copies(self.ACK, 0, **flow)[0][1])
                self.unproven("repeats an outer payload", **{side: self.plus(early)})

    def test_carrier_time(self):
        for dt in (-0.002, 0.6):
            with self.subTest(dt):
                self.unproven("no datagram of its size", rb=self.moved(self.ACK, (0,), dt))

    def test_size(self):
        for more in (-16, 16):
            with self.subTest(more):
                self.unproven("no datagram of its size", rb=self.edit(
                    self.ACK, lambda t, data, _: [(t, self.outer((data + bytes(16))[
                        :len(data) + more]))], (0,)), both=True)

    def test_missing_carrier(self):
        self.unproven("no datagram of its size", rb=self.edit(
            self.ACK, lambda t, data, _: [], (2,)))

    def test_competitors(self):
        # Another datagram of an ACK's size: near one, or explained by nothing.
        rival = self.outer(_outer(0, 77, 1, self.ACK))
        self.unproven("several candidates", rb=self.plus((1040.3, rival)))
        self.unproven("no packet of B's tunnel explains", rb=self.plus((1035, rival)))
        # Another packet that datagram could carry.
        other = _udp(4, "10.77.0.1", "10.77.0.2", 1, 2, bytes(144))
        self.unproven("competing inner traffic", tun_b=self.plus((1040.0010, other)))
        # The same ACK twice on B's tunnel: no service sends that.
        self.assertEqual(r_verdict(self, self.CID, captures={"tun-b": lambda rows: rows + [
            (t + 0.0001, ip) for t, ip in rows if 1040 < t < 1041 and len(ip) == 172]})[1],
            "INCOMPLETE")

    def test_unrelated_traffic_between_exchanges(self):
        noise = [(t, _udp(4, src, dst, 7777, 8888, _outer(0, 78, n, self.ACK)))
                 for n, t in enumerate((1040.001, 1040.0031, 1041.0031, 1041.5))
                 for src, dst in ((self.B, self.A), (self.A, self.B))]
        inner = (1040.001, _udp(4, "10.77.0.1", "10.77.0.2", 1, 2, bytes(600)))
        carrier = self.outer(_outer(0, 79, 1, sealed_u(628, 1420, 0)))
        block, _ = self.verdict("PASS", {"rb": self.plus(*noise)})
        self.assertEqual(block["dropped"], 3)
        # A larger packet of B's is dropped too, and is no ACK.
        block, _ = self.verdict("PASS", {"tun-b": self.plus(inner),
                                         "rb": self.plus((1040.002, carrier))})
        self.assertEqual((block["dropped"], block["dropped_us"]), (3, [208]))

    def test_an_ack_of_no_accepted_exchange(self):
        # Its request's forward carrier has a rival.
        obs, status, _ = r_verdict(self, self.CID, captures={
            n: lambda rows, d=d: rows + [(1040 - d, _udp(
                4, self.A, self.B, task6_lab.WG_A, task6_lab.WG_B, _outer(0, 80, 1, 208)))]
            for n, d in (("ra", 0.004), ("rb", 0.002))})
        self.assertEqual(status, "INCOMPLETE")
        self.assertIn("forward carrier is not proven",
                      json.dumps(obs["ack_block"]["unproven_why"]))
        self.assertNotIn("dropped", obs["ack_block"])

    def test_a_crossing_ack_is_a_measured_leak(self):
        reqs = [dict(r) for r in R_STORIES[self.CID]["reqs"]]
        reqs[-1]["back"] = True
        block, why = self.verdict("FAIL", reqs=reqs)
        self.assertEqual(([f["fate"] for f in block["fates"]], block["dropped"]),
                         (["dropped", "dropped", "crossed"], 2))
        self.assertIn("ack_block.acks_credited", why[0])


class ResponderReverseStreamTests(ReverseEvidence, unittest.TestCase):
    """R-STREAM: a delivered datagram of B's stream is one B's tunnel sent,
    that crossed R in its own datagram on the tunnel's flow, and that A's
    tunnel then showed."""

    METRIC, OTHER = "reverse_delivered", "dropped"

    def both(self, fn):
        return {"ra": fn, "rb": fn}

    def test_genuine_stream(self):
        block, _ = self.verdict("PASS")
        self.assertEqual((block["reverse_delivered"], block["stream_sent"], block["at_edge"]),
                         (20, 20, 0))
        self.assertEqual((block["crossed_us"], block["reverse_gap_max_s"]), ([128], 2.0))
        self.assertEqual(block["reverse_hops_max_ms"], [1.0, 2.0, 3.0])

    def test_stream_contradictions(self):
        for name in ("wrong-stream-port", "duplicate-stream-carrier"):
            captures, metric = R_CONTRADICTIONS[name]
            with self.subTest(name):
                self.unproven("", metric, **captures)

    def test_stream_on_a_wrong_flow(self):
        for name, flow in self.WRONG.items():
            for sides in (("rb",), ("ra",), ("ra", "rb")):
                for only in (None, (4,)):
                    with self.subTest(name, sides=sides, only=only):
                        self.unproven("another flow" if sides == ("ra",) else "no datagram of its",
                                      **{n: self.moved(self.STREAM, only, **flow) for n in sides})

    def test_stream_carrier_used_once(self):
        block = self.unproven("repeats an outer payload", **self.both(
            self.one_identity(self.STREAM)))
        self.assertEqual(block["unproven"]["ack"], 0)
        # Repeated rows beside every crossing change nothing.
        twice = self.edit(self.STREAM, lambda t, data, _: [(t, self.outer(data)),
                                                          (t + 0.0001, self.outer(data))])
        self.assertEqual(self.verdict("PASS", self.both(twice))[0]["reverse_delivered"], 20)

    def test_stream_carrier_seen_before_the_phase(self):
        for side in ("rb", "ra"):
            with self.subTest(side):
                early = (1005, self.copies(self.STREAM, 0)[3][1])
                self.unproven("repeats an outer payload", **{side: self.plus(early)})

    def test_stream_order(self):
        for name, side, dt, why in (
                ("RB before B's tunnel", "rb", -0.002, "no datagram of its size"),
                ("RB too late", "rb", 0.6, "no datagram of its size"),
                ("RA before RB", "ra", -0.0025, "out of order"),
                ("RA before B's tunnel", "ra", -0.1, "repeats an outer payload"),
                ("RA too late", "ra", 0.6, "out of order")):
            with self.subTest(name):
                self.unproven(why, **{side: self.moved(self.STREAM, (3,), dt)})
        for name, dt in (("A's tunnel before RA", -0.004), ("A's tunnel too late", 0.6)):
            with self.subTest(name):
                self.unproven("no crossing explains", tun_a=lambda rows, dt=dt: [
                    (t + dt if 1026 < t < 1028 else t, ip) for t, ip in rows])

    def test_stream_competitors(self):
        rival = self.outer(_outer(0, 81, 1, self.STREAM))
        self.unproven("several candidates", rb=self.plus((1031.1, rival)))
        self.unproven("no packet of B's tunnel explains", rb=self.plus((1032, rival)))
        self.unproven("no packet of B's tunnel explains", ra=self.plus((1032, rival)))
        other = _udp(4, "10.77.0.1", "10.77.0.2", 1, 2, bytes(64))
        self.unproven("competing inner traffic", tun_b=self.plus((1030.9942, other)))

    def test_stream_identity(self):
        """Each packet is the stream's by its tag, sequence, bytes and port,
        and A's tunnel delivers exactly it."""
        def rebuild(fn, at=1031):
            return lambda rows: [(t, fn(ip) if at - 0.01 <= t <= at else ip) for t, ip in rows]
        udp = lambda data, sport=40003: lambda ip: _udp(  # noqa: E731
            4, "10.77.0.1", "10.77.0.2", sport, 9000, data)
        good = task6_lab.payload(3, 5, 64)
        for name, fn in (
                ("tag", udp(task6_lab.payload(4, 5, 64))),
                ("sequence", udp(task6_lab.payload(3, 4, 64))),
                ("a byte", udp(good[:-1] + b"\0")),
                ("length", udp(good + b"\0")),
                ("source port", udp(good, 40004))):
            with self.subTest(name):
                self.unproven("no crossing explains", tun_a=rebuild(fn))
                self.unproven("no crossing explains", tun_b=rebuild(fn))
        self.assertEqual(self.verdict("PASS", {"tun-a": rebuild(udp(good))})[0][
            "reverse_delivered"], 20)

    def test_stream_missing_on_b_tunnel(self):
        self.unproven("no crossing explains", tun_b=self.between(1030.99, 1031))

    def test_one_crossing_is_one_delivery(self):
        self.unproven("no crossing explains", tun_a=lambda rows: rows + [
            (t + 0.0001, ip) for t, ip in rows if 1030 < t < 1032])

    def test_a_lost_stream_is_a_measured_failure(self):
        # Every capture agrees that B sent and R dropped, or that A lost it.
        some = tuple(range(8, 20))
        block, why = self.verdict("FAIL", {"tun-a": self.between(1036, 1060), "ra": self.edit(
            self.STREAM, lambda t, data, _: [], some)})
        self.assertEqual((block["dropped_us"], block["reverse_delivered"]), ([128, 208], 8))
        self.assertIn("reverse_gap_max_s", json.dumps(why))
        block, why = self.verdict("FAIL", {"tun-a": self.between(1036, 1060)})
        self.assertEqual((block["dropped_us"], block["reverse_delivered"]), ([208], 8))
        self.assertIn("reverse_gap_max_s", json.dumps(why))

    def test_capture_edge(self):
        # Captures that stop just before the phase does: the last packets,
        # whatever is missing of them, are reported apart.
        cut = {"tun-b": 1059, "rb": 1059, "ra": 1058.9965, "tun-a": 1058.5}
        captures = {n: lambda rows, t=t: [r for r in rows if r[0] < t] + (
            [(1058.4, _udp(4, "10.77.0.2", "10.77.0.1", 40000, 9999, b"x"))]
            if n == "tun-a" else []) for n, t in cut.items()}
        block, _ = self.verdict("PASS", captures)
        self.assertEqual((block["reverse_delivered"], block["at_edge"]), (19, 1))


def reverse_gap(gap):
    """The tunnel-host cell's captures with `gap` s between two deliveries of
    the reverse stream, those at 29 and 39 s: B sends nothing between them."""
    def edit(rows):
        moved = lambda ts: ts + gap - 10 if 1038.9 < ts < 1039.1 else ts  # noqa: E731
        return [(moved(ts), ip) for ts, ip in rows if not 1030.5 < ts < 1037.5]
    return {"captures": dict.fromkeys(("tun-b", "rb", "ra", "tun-a"), edit)}


class ResponderReverseGapTests(unittest.TestCase):
    """The longest silence of the reverse stream against its limit, 10 s."""

    def test_the_limit_is_not_rounded(self):
        for gap, want in ((9.9996, "PASS"), (10.0, "PASS"), (10.000001, "FAIL"),
                          (10.0004, "FAIL"), (10.001, "FAIL")):
            with self.subTest(gap=gap):
                obs, status, why = r_verdict(self, "t7-r-tunnel-host", **reverse_gap(gap))
                block = obs["ack_block"]
                self.assertEqual((block["reverse_gap_max_s"], block["reverse_delivered"]),
                                 (gap, 16))
                self.assertEqual((status, why), (want, [] if want == "PASS" else [
                    "ack_block.reverse_gap_max_s = %s, not <= 10" % gap]))


class ResponderManifestTests(unittest.TestCase):
    def test_section_valid_and_complete(self):
        self.assertEqual(echo_stage.validate(manifest(), R_STAGE), [])
        self.assertEqual([c["id"] for c in responder_section()["cells"]], list(rlab.MANDATORY))
        self.assertTrue(all(c["mandatory"] for c in responder_section()["cells"]))
        self.assertEqual(set(rlab.CELLS), set(rlab.MANDATORY))
        # The other stages' sections are judged by their own records only.
        self.assertEqual(echo_stage.validate(manifest()), [])
        self.assertEqual(matrix.validate(manifest()), [])

    def test_invalid_sections(self):
        for edit, why in (
                (lambda s: s["cells"].pop(0), "missing"),
                (lambda s: s["cells"][0].update(mandatory=False), "mandatory"),
                (lambda s: s["cells"][0].update(id="t7-r-other"), "unknown cell"),
                (lambda s: s["named_tests"]["names"].remove(rstage.REQUIRED_NAMED[0]),
                 "required named"),
                (lambda s: s["cells"][0].update(expected_status="PASS"), "outcome key"),
                (lambda s: s.update(stage="7.I"), "7.R"),
                (lambda s: s.update(harness="task7-echo/13"), "harness")):
            m = manifest()
            edit(m["responder"])
            errors = echo_stage.validate(m, R_STAGE)
            self.assertTrue(any(why in e for e in errors), (why, errors))
        m = manifest()
        del m["responder"]
        self.assertTrue(echo_stage.validate(m, R_STAGE))

    def test_every_cell_requires_supported_evidence(self):
        for c in responder_section()["cells"]:
            checks = {ch["metric"]: (ch["op"], ch["value"]) for ch in c["checks"]}
            with self.subTest(c["id"]):
                self.assertEqual(checks.get("confirmations.supported"), ("==", True))
                self.assertEqual(checks.get("verification.supported"), ("==", True))
                self.assertEqual(checks.get("observed.secondary_ready_seen"),
                                 ("==", c["id"] not in NEGATIVE))

    def test_responder_option_must_name_the_candidates_service(self):
        class A:
            responder = os.path.join(PMTU, "task7_responder.py")
        self.assertIsNone(rstage.prepare(A))
        for other in (None, os.path.join(PMTU, "task7_echo.py"), "/nonexistent"):
            A.responder = other
            self.assertIn("not the candidate's test service", rstage.prepare(A))


class ResponderCellTests(unittest.TestCase):
    """Each cell's own rules, on synthetic witnesses derived from the files."""

    def check(self, cid, want, text=None, **edit):
        obs, status, why = r_verdict(self, cid, **edit)
        self.assertEqual(status, want, why)
        if text:
            self.assertIn(text, json.dumps([why, obs.get("confirmations"), obs.get("incomplete")]))
        return obs

    def test_every_story_passes(self):
        for cid in rlab.MANDATORY:
            with self.subTest(cid):
                self.check(cid, "PASS")

    def test_service_acceptance_is_not_client_evidence(self):
        # The status claims a size whose request the service accepted and
        # answered, but R dropped the returning datagram.
        reqs = [dict(r) for r in R_STORIES["t7-r-tunnel-host"]["reqs"]]
        reqs[2]["back"] = False
        obs = self.check("t7-r-tunnel-host", "INCOMPLETE", "no returning datagram", reqs=reqs)
        self.assertEqual(obs["service"]["accepted"], 6, "the service did accept it")
        # And one confirmed only after the block, on a new session.
        late = R_STORIES["t7-r-tunnel-host"]["samples"] + [
            (55, r_status("search", "r", 1200, 1200, "ready", (7, 4, 4, 0), 3, 7,
                          "responder_tunnel_host"))]
        self.check("t7-r-tunnel-host", "FAIL", "ack_block", samples=late)

    def test_confirmation_needs_its_own_exact_exchange(self):
        cid = "t7-r-tunnel-host"
        base = R_STORIES[cid]["reqs"]
        self.check(cid, "INCOMPLETE", "no request of L 1440",
                   reqs=base[:2] + [q(12, 1200)] + base[3:])
        # The right request, carried by a datagram of another size.
        def other_carrier(rows):
            out = []
            for ts, ip in rows:
                if len(ip) == 1500:
                    ip = _udp(4, "10.240.1.1", "10.241.1.2", task6_lab.WG_A, task6_lab.WG_B,
                              ip[28:-16])
                out.append((ts, ip))
            return out
        self.check(cid, "FAIL", "without_carrier", captures={"ra": other_carrier,
                                                             "rb": other_carrier})

    def test_forged_and_altered_protocol_bytes(self):
        cid = "t7-r-tunnel-host"

        def flip(index, at):
            """The `index`-th packet from/to the service with one payload
            byte changed and its UDP checksum absent."""
            def edit(rows):
                rows, n = sorted(rows, key=lambda r: r[0]), 0
                for j, (ts, ip) in enumerate(rows):
                    if 4797 in struct.unpack("!HH", ip[20:24]) and ip[28:36] == codec.R_MAGIC:
                        if n == index:
                            ip = bytearray(ip)
                            ip[28 + at] ^= 1
                            ip[26:28] = b"\0\0"
                            rows[j] = (ts, bytes(ip))
                            return rows
                        n += 1
                raise AssertionError("no such packet")
            return edit
        # An ACK that is not the logged one; a request the log did not see.
        self.check(cid, "INCOMPLETE", "ACKs on the wire", captures={"tun-b": flip(1, 140)})
        self.check(cid, "INCOMPLETE", "different datagrams", captures={"tun-b": flip(0, 100)})
        # Protocol bytes on A's own tunnel: a leak, whatever else holds.
        leaked = codec.udp_packet(socket.inet_aton("10.77.0.1"), socket.inet_aton("10.77.0.2"),
                                  4797, 50007, codec.r_vectors() and codec.r_ack(
                                      codec.r_request(144, 204, 172, bytes(32)), bytes(32)))
        self.check(cid, "FAIL", "protocol_on_a_tun",
                   captures={"tun-a": lambda rows: rows + [(1010.0, leaked)]})

    def test_service_log_must_join_its_capture(self):
        cid = "t7-r-tunnel-host"

        def drop(events):
            i = next(i for i, e in enumerate(events) if e.get("verdict") == "accepted")
            events[-1]["counts"]["accepted"] -= 1
            return events[:i] + events[i + 1:]

        def relabel(old, new):
            def edit(events):
                e = next(e for e in events if e.get("verdict") == old)
                e["verdict"] = new
                c = events[-1]["counts"]
                c[old] -= 1
                c[new] = c.get(new, 0) + 1
                events[-1]["counts"] = {k: v for k, v in c.items() if v}
                return events
            return edit
        for log, why in ((drop, "different datagrams"),
                         (relabel("accepted", "tag"), "bytes give (authentic)"),
                         (relabel("accepted", "rate"), "rate that was not used"),
                         (relabel("accepted", "replay"), "new sequence number a replay"),
                         (relabel("accepted", "header"), "bytes give (authentic)"),
                         (relabel("accepted", "key_id"), "bytes give (authentic)"),
                         (relabel("header", "accepted"), "bytes give (header)"),
                         (relabel("header", "rate"), "bytes give (header)"),
                         (relabel("header", "length"), "bytes give (header)"),
                         (lambda e: e[:-1], "no final stop"),
                         (lambda e: e[1:], "one start"),
                         (lambda e: [dict(e[0], bind="10.77.0.9")] + e[1:], "is of 10.77.0.9"),
                         (lambda e: e[:-1] + [dict(e[-1], counts={})], "stop record counts")):
            self.check(cid, "INCOMPLETE", why, log=log)
        self.check(cid, "INCOMPLETE", "test service", cell={"service_sha256": "0" * 64})
        self.check(cid, "INCOMPLETE", "error stream", files={"service.err": b"Traceback\n"})

    def test_unanswered_request_is_no_header_reject(self):
        """The blocked-ACK cell needs one datagram refused for its header. An
        authentic request the service left unanswered is not one, whatever
        its log calls it."""
        cid = "t7-r-tunnel-host"
        reqs = [dict(r) for r in R_STORIES[cid]["reqs"]]
        self.check(cid, "PASS", reqs=reqs)

        def silent(rows):
            return [r for r in rows if not (r[1][20:22] == b"\x12\xbd" and 1041.5 < r[0])]
        for verdict in ("header", "length", "fields", "tag", "rate", "replay"):
            def relog(events, verdict=verdict):
                e = [e for e in events if e.get("verdict") == "accepted"][-1]
                e.update(verdict=verdict, ack_sha256=None, ack_len=None)
                c = events[-1]["counts"]
                c["accepted"] -= 1
                c[verdict] = c.get(verdict, 0) + 1
                return events
            self.check(cid, "INCOMPLETE", "the service", reqs=reqs, log=relog,
                       captures={"tun-b": silent})

    def test_service_verdicts_follow_the_contracts_order(self):
        """Section 8.5's steps from the bytes alone: each defect by its own
        name, two at once by the earlier step's."""
        k_req = bytes([5]) * 32
        keys = {7: (k_req, bytes(32))}
        good = codec.r_request(148, 208, 176, k_req, 7, b"e" * 16, b"n" * 16, 3)

        def put(at, value, data=good):
            return data[:at] + value + data[at + len(value):]
        cases = [(good, None), (good[:143], "length"), (put(0, b"X"), "header"),
                 (put(8, b"\2"), "header"), (put(9, b"\2"), "header"), (put(10, b"\x51"), "header"),
                 (put(12, b"\x08"), "key_id"), (put(64, b"\0"), "payload_len"),
                 (put(60, b"\0"), "inner_len"), (put(68, b"\1"), "fields"),
                 (put(72, b"\1"), "fields"), (put(80, b"\1"), "fields"),
                 (put(16, bytes(16)), "fields"), (put(32, bytes(16)), "fields"),
                 (put(48, bytes(8)), "fields"), (put(56, b"\1"), "tag"), (put(147, b"\0"), "tag")]
        import task7_responder
        service = task7_responder.Responder({7: bytes([9]) * 32}, 0.0)
        service.keys[7].k_req = k_req
        for data, want in cases:
            self.assertEqual(rlab.request_verdict(data, keys), want)
            self.assertEqual(service.answer(data, 0.0)[1], want or "accepted")
        self.assertEqual(rlab.request_verdict(put(64, b"\0", put(12, b"\x08")), keys), "key_id")
        self.assertEqual(rlab.request_verdict(good, {}), "key_id")

    def test_service_log_times_and_held_keys(self):
        cid = "t7-r-rotation"
        self.check(cid, "PASS")

        def at(event, n, t):
            def edit(events):
                [e for e in events if e["event"] == event][n]["t"] = t
                return sorted(events, key=lambda e: (e["event"] == "stop", e["t"]))
            return edit
        k = 1000.0 * (rlab.MANDATORY.index(cid) + 1)

        def field(name, value, verdict="accepted"):
            def edit(events):
                next(e for e in events if e.get("verdict") == verdict)[name] = value
                return events
            return edit
        for log in [field(*x) for x in (
                ("seq", 999), ("sport", 1), ("len", 1), ("src", "10.77.0.9"), ("kind", 2),
                ("key_id", 8), ("epoch", "00" * 16), ("ack_len", 145), ("ack_sha256", None))]:
            self.check(cid, "INCOMPLETE", "contradicts its datagram", log=log)
        for name, value in (("ack_len", 144), ("ack_sha256", "0" * 64), ("seq", 1)):
            self.check("t7-r-tunnel-host", "INCOMPLETE", "contradicts its datagram",
                       log=field(name, value, "header"))

        def swap(events):
            i = [i for i, e in enumerate(events) if e["event"] == "datagram"][:2]
            events[i[0]], events[i[1]] = events[i[1]], events[i[0]]
            return events
        for log, why in (
                # The new key loaded only after its first acceptance.
                (lambda e: at("reload", 0, k + 40.5)(at("reload", 1, k + 40.6)(e)),
                 "bytes give (key_id)"),
                # The old key removed while its requests are still accepted.
                (lambda e: at("reload", 1, k + 10.6)(at("reload", 0, k + 10.5)(e)),
                 "bytes give (key_id)"),
                (at("reload", 0, k + 20.05), "this run's times"),
                (at("reload", 1, k + 20.05), "this run's times"),
                (at("start", 0, k + 5), "this run's times"),
                (at("stop", 0, k + 99), "this run's times"),
                (at("stop", 0, k + 1), "time order"),
                (swap, "time order")):
            self.check(cid, "INCOMPLETE", why, log=log)
        self.check("t7-r-no-service", "PASS")
        self.check("t7-r-tunnel-host", "INCOMPLETE", "reloaded 1 times", log=lambda e: e[:-1] + [
            {"event": "reload", "t": e[-1]["t"], "keys": [7]}] + e[-1:])

    def test_offloaded_checksums_pass_only_for_the_services_own_packets(self):
        cid, seen = "t7-r-tunnel-host", []

        def rewrite(port_at, value):
            """The first packet whose port at `port_at` is the service's,
            its UDP checksum field set by `value`."""
            def edit(rows):
                rows = sorted(rows, key=lambda r: r[0])
                for j, (ts, ip) in enumerate(rows):
                    if ip[port_at:port_at + 2] == struct.pack("!H", 4797) \
                            and ip[28:36] == codec.R_MAGIC:
                        seen.append(ip[26:28])
                        rows[j] = (ts, ip[:26] + value(ip) + ip[28:])
                        return rows
                raise AssertionError("no such packet")
            return edit

        def partial(ip):
            return struct.pack("!H", _csum(ip[12:20] + struct.pack("!HH", 17, len(ip) - 20))
                               ^ 0xFFFF)

        def wrong(ip):
            return bytes([ip[26] ^ 1, ip[27]])
        # The ACK's field is the offloaded form already; a request never is.
        self.check(cid, "PASS", captures={"tun-b": rewrite(20, partial)})
        self.assertEqual(len(seen), 1)
        self.check(cid, "INCOMPLETE", "undecodable", captures={"tun-b": rewrite(20, wrong)})
        self.check(cid, "INCOMPLETE", "undecodable", captures={"tun-b": rewrite(22, partial)})

    def test_ack_block_needs_a_live_reverse_direction(self):
        # The stream's deliveries stop while the capture goes on: measured.
        self.check("t7-r-tunnel-host", "FAIL", "reverse_gap_max_s", captures={
            "tun-a": lambda rows: [r for r in rows if not 1040 < r[0] < 1060]})
        # The capture itself stops: nothing is known of the rest.
        for name in rlab.CAPTURES:
            self.check("t7-r-tunnel-host", "INCOMPLETE", "a capture ends", captures={
                name: lambda rows: [r for r in rows if r[0] < 1050]})

    def test_blocked_acks_stay_distinct_from_the_reverse_stream(self):
        cid = "t7-r-tunnel-host"
        block = self.check(cid, "PASS")["ack_block"]
        self.assertEqual((block["acks_on_b_tunnel"], block["acks_credited"], block["dropped"]),
                         (3, 0, 3))
        self.assertEqual((block["dropped_us"], block["crossed_us"]), ([208], [128]))
        # One ACK that crossed R is a leak in the block, whatever the client says.
        reqs = [dict(r) for r in R_STORIES[cid]["reqs"]]
        reqs[-1]["back"] = True
        obs = self.check(cid, "FAIL", "ack_block.acks_credited", reqs=reqs)
        self.assertEqual(obs["ack_block"]["crossed_us"], [128, 208])

        # A stream of an ACK's size could not be told from one.
        def widen(rows):
            return [(ts, _udp(4, "10.241.1.2", "10.240.1.1", task6_lab.WG_B, task6_lab.WG_A,
                              ip[28:] + bytes(80)) if len(ip) == 28 + 128 else ip)
                    for ts, ip in rows]
        self.check(cid, "FAIL", "ack_block.crossed_us", captures={"ra": widen, "rb": widen})

    def test_negative_cells_accept_nothing(self):
        up = r_up((1200,))
        for cid in ("t7-r-no-service", "t7-r-wrong-credential"):
            self.check(cid, "FAIL", "r_confirmed_max", samples=up + R_STORIES[cid]["samples"])
        # A wrong-credential run whose requests really were under that key.
        self.check("t7-r-wrong-credential", "INCOMPLETE", "bytes give (authentic)",
                   **self.right_key_story())

    def test_negative_cells_show_supported_silence(self):
        cells = {c["id"]: c for c in responder_section()["cells"]}
        for cid in NEGATIVE:
            obs, status, why = r_verdict(self, cid, samples=R_WAITING)
            self.assertEqual((status, why), ("PASS", []))
            for judged in ("confirmations", "verification"):
                with self.subTest(cid, without=judged):
                    less = dict(obs, **{judged: {k: v for k, v in obs[judged].items()
                                                 if k != "supported"}})
                    self.assertEqual(matrix.evaluate_cell(cells[cid], less),
                                     ("INCOMPLETE", ["missing metric %s.supported" % judged]))
            for name, (edit, want, reasons) in R_TRANSIENT.items():
                with self.subTest(cid, name=name):
                    samples = bound(R_WAITING)
                    edit(samples)
                    _, status, why = r_verdict(self, cid, samples=samples)
                    self.assertEqual(status, {1: "FAIL", 3: "INCOMPLETE"}[want], why)
                    self.assertIn(reasons[0], " ".join(why))

    @staticmethod
    def right_key_story():
        """Captures in which every request is signed with the key the
        service holds, against a log that calls them badly tagged."""
        k_req = codec.r_keys(rlab.credential("t7-r-wrong-credential", 7, True), 7)[0]

        def resign(rows):
            out = []
            for ts, ip in rows:
                if ip[28:36] == codec.R_MAGIC:
                    body = ip[28:-32]
                    ip = ip[:26] + b"\0\0" + body + codec.r_mac(k_req, b"request", body)
                out.append((ts, ip))
            return out

        def relog(events):
            import task7_responder
            for n, e in enumerate(x for x in events if x["event"] == "datagram"):
                body = codec.r_request(148, 208, 176, k_req, 7, bytes([7]) * 16,
                                       bytes([n + 1]) * 16, n + 1)
                assert task7_responder.request_tag(k_req, body[:-32]) == body[-32:]
                e["sha256"] = hashlib.sha256(body).hexdigest()
            return events
        return {"captures": {"tun-b": resign}, "log": relog}

    def test_beyond_peer_needs_s(self):
        cid = "t7-r-beyond-peer"
        # A size above the segment that S never saw cannot be confirmed.
        samples = R_STORIES[cid]["samples"] + [
            (14.5, r_status("search", "r", 1200, 1200, "ready", (4, 3, 3, 0), 1, 7,
                            "responder_tunnel_plus_path"))]
        self.check(cid, "FAIL", "r_confirmed_max", samples=samples)

        def early(rows):
            return [(ts - 0.5 if i == 0 else ts, ip) for i, (ts, ip) in enumerate(rows)]
        self.check(cid, "INCOMPLETE", "precedes B's request", captures={"s": early})

    def test_rotation_rules(self):
        cid = "t7-r-rotation"
        base, samples = R_STORIES[cid]["reqs"], R_STORIES[cid]["samples"]
        self.check(cid, "FAIL", "old_key_requests_after", reqs=base + [q(45, 176, 7)])
        self.check(cid, "FAIL", "new_key_requests_before", reqs=base + [q(15, 176, 8)])
        # A raise before new evidence, and a claim kept across the change.
        raised = [(t, dict(s, pmtu_operational_u="1300") if t == 35 else s) for t, s in samples]
        self.check(cid, "FAIL", "operational_raised", samples=raised)
        kept = [(t, r_status("search", "r", 1200, 1200, "ready", (2, 2, 2, 0), 1, 8,
                             "responder_tunnel_host") if t == 35 else s) for t, s in samples]
        self.check(cid, "FAIL", "first_after", samples=kept)

    def test_envelope_rules(self):
        cid = "t7-r-awg31-envelope"
        obs = self.check(cid, "PASS")
        self.assertEqual(obs["envelope"]["requests_and_acks"],
                         [[272, 300], [1200, 777], [1328, 640], [1360, 1100]])
        self.assertEqual(obs["envelope"]["smallest_possible"], 268)
        # A keepalive beside a return: which datagram held the ACK is open.
        t = 1000.0 * (rlab.MANDATORY.index(cid) + 1) + 12
        k = rlab.MANDATORY.index(cid) + 1
        a4, b4 = echo_lab.lab_endpoints(k)
        other = _udp(4, b4, a4, task6_lab.WG_B, task6_lab.WG_A, _outer(64, 12, 1, 500))
        self.check(cid, "INCOMPLETE", "not attributable", captures={
            "rb": lambda rows: rows + [(t + 0.010, other)],
            "ra": lambda rows: rows + [(t + 0.012, other)]})
        # A return of ordinary size only: no envelope was exercised.
        self.check(cid, "FAIL", "envelope", reqs=[
            dict(r, back_u=272) for r in R_STORIES[cid]["reqs"]])

    def test_the_smallest_return_with_random_trailers(self):
        """An ACK of L 172 behind S4 64 may return in any U from 268 up. The
        readiness request is no such return: it stays L 176, U 272."""
        cid = "t7-r-awg31-envelope"
        base = R_STORIES[cid]["reqs"]
        first = lambda u: [dict(base[0], back_u=u)] + base[1:]  # noqa: E731
        for u in (268, 269, 270, 271, 272):
            with self.subTest(u):
                obs = self.check(cid, "PASS", reqs=first(u))
                self.assertEqual(obs["envelope"]["min_u"], u)
                self.assertEqual(obs["envelope"]["requests_and_acks"][0], [272, u])
                self.assertEqual(obs["oracle"]["first_len"], 176)
        # One byte less cannot hold the ACK: the capture proves no return,
        # and a run that measured one all the same fails.
        obs, status, why = r_verdict(self, cid, reqs=first(267))
        self.assertEqual(status, "INCOMPLETE", why)
        self.assertNotIn(267, [u for _, u in obs["envelope"]["requests_and_acks"]])
        cell = {c["id"]: c for c in responder_section()["cells"]}[cid]
        measured = self.check(cid, "PASS")
        for u, want in ((0, "FAIL"), (267, "FAIL"), (268, "PASS"), (271, "PASS")):
            with self.subTest(measured=u):
                envelope = dict(measured["envelope"], min_u=u)
                self.assertEqual(matrix.evaluate_cell(cell, dict(measured, envelope=envelope))[0],
                                 want)

    def test_the_smallest_return_of_every_other_cell(self):
        for cid in rlab.MANDATORY:
            if cid != "t7-r-awg31-envelope":
                with self.subTest(cid):
                    self.assertEqual(self.check(cid, "PASS")["envelope"]["smallest_possible"], 208)

    def test_a_secret_in_any_witness_fails(self):
        cid = "t7-r-rotation"
        secret = rlab.credential(cid, 8)
        for name, data in (("a-candidate.log", secret.hex().upper().encode() + b"\n"),
                           ("a-candidate.log", codec.r_keys(secret, 8)[1])):
            obs = self.check(cid, "FAIL", "exposed", files={name: data})
            self.assertEqual(obs["exposed"], ["a-log"])


def recount(samples, counts):
    """`samples` with the verified (and claimed) count at the given times."""
    out = []
    for t, st in samples:
        if t in counts:
            st = dict(st, pmtu_secondary_claims=re.sub(
                "claimed:[0-9]+,verified:[0-9]+", "claimed:%d,verified:%d" % ((counts[t],) * 2),
                st["pmtu_secondary_claims"]))
        out.append((t, st))
    return out


ROTATION = R_STORIES["t7-r-rotation"]["samples"]
R_READINESS = r_status("readiness", "r", None, 1200, "pending", (2, 2, 2, 0), 1, 8)
R_PRIMARY = r_status("capability", "e", None, 1200, "configured", (2, 2, 2, 0), 1, 8)
# The rotation cell's samples: E at 5, readiness at 10.5 and U1200 at 11.5
# under the old key; switched at 20.1; E at 35, readiness at 40.5 and U1200 at
# 41.5 under the new one, whose requests go out at 40 and 41.
BEFORE_35, FROM_40 = [x for x in ROTATION if x[0] < 35], [x for x in ROTATION if x[0] > 35]
# What replaces the sample at 35 when E is not seen first, and the exit: a
# sign of tier R sooner than E can fail is a measured violation, a later one
# leaves the order unknown.
R_UNORDERED = {
    "R at once": ([(20.2, R_READINESS), (35, R_READINESS)], 1),
    "R at once, E later": ([(20.2, R_READINESS), (35, R_PRIMARY)], 1),
    "R at 14.9 s": ([(35, R_READINESS)], 3),
    "R at 11.9 s, E later": ([(32, R_READINESS), (35, R_PRIMARY)], 3),
    "nothing": ([], 3),
    "E only after the request": ([(40.2, R_PRIMARY)], 3),
}
# Verified counts at 40.5 and 41.5 that do not carry the new key's claims
# (3 and 4 do), and what the evaluator says.
R_UNCOUNTED = {
    "frozen": ({40.5: 2, 41.5: 2}, "readiness shown at"),
    "one short": ({40.5: 3, 41.5: 3}, "U1200 shown at"),
    "one short, then the final count": ({40.5: 2, 41.5: 4}, "readiness shown at"),
    "one behind": ({40.5: 2, 41.5: 3}, "readiness shown at"),
    "back below the old count": ({40.5: 1, 41.5: 2}, "ran back"),
    "back by one": ({40.5: 3, 41.5: 2}, "ran back"),
    "one too many": ({40.5: 3, 41.5: 5}, "witnessed"),
}


class ResponderRotationOrderTests(unittest.TestCase):
    """E first after a rotation is seen in the samples, before tier R."""

    cid = "t7-r-rotation"

    def judged(self, samples, **edit):
        return r_verdict(self, self.cid, samples=samples, **edit)

    def test_primary_seen_first(self):
        obs, status, why = self.judged(ROTATION)
        self.assertEqual((status, why), ("PASS", []))
        rot = obs["rotation"]
        self.assertEqual((rot["primary_first"], rot["primary_after_s"], rot["first_r_after_s"]),
                         (True, 14.9, 19.9))

    def test_no_primary_first(self):
        for name, (samples, want) in R_UNORDERED.items():
            with self.subTest(name):
                obs, status, why = self.judged(BEFORE_35 + samples + [
                    x for x in FROM_40 if x[0] > (samples or [(0,)])[-1][0]])
                self.assertEqual(status, {1: "FAIL", 3: "INCOMPLETE"}[want], why)
                self.assertNotIn("primary_first", obs["rotation"])
                self.assertIn("primary_missing", obs["rotation"])
                self.assertIn("first_r_after_s" if want == 1 else "primary_first", " ".join(why))

    def test_what_is_no_primary(self):
        # Another state, tier or key, a responder already selected, a size
        # still confirmed, or a field that is not there.
        good = R_PRIMARY
        for name, st in {
                "state": dict(good, pmtu_state="recovery"), "tier": dict(good, pmtu_tier="l"),
                "old key": dict(good, pmtu_secondary_key_id="7"),
                "selected": dict(good, pmtu_secondary_state="ready"),
                "confirmed": dict(good, pmtu_confirmed_u="1200"),
                "no state": {k: v for k, v in good.items() if k != "pmtu_state"},
                "no tier": {k: v for k, v in good.items() if k != "pmtu_tier"},
                "no key": {k: v for k, v in good.items() if k != "pmtu_secondary_key_id"},
                "no secondary state": {k: v for k, v in good.items()
                                       if k != "pmtu_secondary_state"}}.items():
            with self.subTest(name):
                obs, status, why = self.judged(BEFORE_35 + [(35, st)] + FROM_40)
                self.assertNotEqual(status, "PASS")
                self.assertNotIn("primary_first", obs.get("rotation", {}))

    def test_polling(self):
        # Any one sample of E is enough, many are one observation, and E's
        # recovery or tier R's own wait may follow it.
        wait = dict(R_PRIMARY, pmtu_state="recovery")
        for name, samples in {
                "early": [(20.1, R_PRIMARY)], "late": [(39.9, R_PRIMARY)],
                "many": [(t, R_PRIMARY) for t in range(21, 40)],
                "then recovery": [(21, R_PRIMARY), (36, wait)],
                "then the wait": [(21, R_PRIMARY), (39.9, R_READINESS)]}.items():
            with self.subTest(name):
                _, status, why = self.judged(BEFORE_35 + samples + FROM_40)
                self.assertEqual((status, why), ("PASS", []))

    def early(self, source, delay):
        """The rotation with its first sign of tier R `delay` s after the
        switch at 20.1 s, in the samples or as the new key's request."""
        at, seen = 20.1 + delay, BEFORE_35 + [(25, R_PRIMARY)]
        if source == "sample":
            return dict(samples=seen + [(at, R_READINESS)] + FROM_40)
        reqs = R_STORIES[self.cid]["reqs"]
        return dict(samples=seen + FROM_40, reqs=reqs[:2] + [q(at, 176, 8)] + reqs[3:])

    def test_the_minimum_is_not_rounded(self):
        for source, name in (("sample", "first_r_shown_after_s"),
                             ("request", "first_new_request_after_s")):
            for delay, want in ((9.999, "FAIL"), (9.9996, "FAIL"), (9.999999, "FAIL"),
                                (10.0, "PASS"), (10.000001, "PASS"), (11, "PASS")):
                with self.subTest(source, delay=delay):
                    obs, status, why = self.judged(**self.early(source, delay))
                    rot = obs["rotation"]
                    self.assertEqual((rot["first_r_after_s"], rot.get(name),
                                      rot["primary_first"]),
                                     (delay, delay, True))
                    self.assertEqual(status, want, why)
                    if want == "FAIL":
                        self.assertIn("rotation.first_r_after_s = %s" % delay, " ".join(why))

    def test_the_earlier_sign_counts(self):
        both = self.early("request", 12)
        both["samples"] = self.early("sample", 9.9996)["samples"]
        self.assertEqual(self.judged(**both)[1], "FAIL")
        both = self.early("request", 9.9996)
        both["samples"] = self.early("sample", 12)["samples"]
        self.assertEqual(self.judged(**both)[1], "FAIL")
        # No sign at all is no measurement.
        obs, status, why = self.judged(BEFORE_35 + [(35, R_PRIMARY)],
                                       reqs=R_STORIES[self.cid]["reqs"][:2])
        self.assertIsNone(obs["rotation"]["first_r_after_s"])
        self.assertNotEqual(status, "PASS")

    def test_a_new_session_too(self):
        up = r_up((1200,), start=40, key=8, verified=2, generation=2)
        self.assertEqual(self.judged(BEFORE_35 + up)[1:], ("PASS", []))


class ResponderVerificationTests(unittest.TestCase):
    """What tier R shows needs ACKs the client itself counted as verified."""

    def judged(self, samples, cid="t7-r-rotation", **edit):
        return r_verdict(self, cid, samples=samples, **edit)

    def passes(self, samples, claims, cid="t7-r-rotation", **edit):
        obs, status, why = self.judged(samples, cid, **edit)
        self.assertEqual((status, why), ("PASS", []), obs.get("verification"))
        self.assertEqual([c["claim"] for c in obs["verification"]["claims"]], claims)

    def test_uncounted_claims_of_the_new_key(self):
        for name, (counts, text) in R_UNCOUNTED.items():
            with self.subTest(name):
                obs, status, why = self.judged(recount(ROTATION, counts))
                self.assertEqual(status, "INCOMPLETE", why)
                said = json.dumps([obs.get(k, {}).get("unsupported")
                                   for k in ("verification", "confirmations")])
                self.assertIn(text, said)

    def test_a_late_increment_does_not_help(self):
        # The count is complete one sample later, and in the end.
        end = r_status("complete", "r", 1200, 1200, "ready", (4, 4, 4, 0), 1, 8,
                       "responder_tunnel_host")
        samples = recount(ROTATION, {41.5: 3}) + [(42.5, end), (55, end)]
        obs, status, why = self.judged(samples)
        self.assertEqual(status, "INCOMPLETE", why)
        self.assertEqual(obs["final"]["claims"]["verified"], 4)
        self.assertEqual(len(obs["verification"]["unsupported"]), 1)
        self.assertIn("U1200 shown at", obs["verification"]["unsupported"][0])

    def test_missing_counts(self):
        for name, edit in {
                "no line": lambda s: s.pop("pmtu_secondary_claims"),
                "no verified": lambda s: s.update(
                    pmtu_secondary_claims="requests:4,claimed:4,unowned:0"),
                "no number": lambda s: s.update(
                    pmtu_secondary_claims="requests:4,claimed:4,verified:x,unowned:0"),
                "no key": lambda s: s.pop("pmtu_secondary_key_id")}.items():
            with self.subTest(name):
                st = dict(ROTATION[-1][1])
                edit(st)
                _, status, why = self.judged(ROTATION[:-1] + [(41.5, st)])
                self.assertNotEqual(status, "PASS", why)

    def test_polls_may_repeat_or_aggregate(self):
        both = ["readiness", "U1200"] * 2
        self.passes(ROTATION, both)
        self.passes(sorted(ROTATION + [(t + 0.2, st) for t, st in ROTATION],
                           key=lambda x: x[0]), both)
        # One sample shows readiness and the size at once, with both counts.
        merged = [x for x in ROTATION if x[0] != 40.5]
        self.passes(merged, both)
        for n in (2, 3):
            obs, status, why = self.judged(recount(merged, {41.5: n}))
            self.assertEqual(status, "INCOMPLETE", why)
            self.assertEqual(len(obs["verification"]["unsupported"]), 4 - n)

    def test_the_other_positive_cells(self):
        for cid in ("t7-r-tunnel-host", "t7-r-beyond-peer", "t7-r-awg31-envelope"):
            samples = R_STORIES[cid]["samples"]
            self.assertEqual(self.judged(samples, cid)[1], "PASS")
            sized = [t for t, st in samples if st["pmtu_confirmed_u"] not in ("none", "")]
            for t in sized[:2]:
                with self.subTest(cid, t=t):
                    n = [rlab.summarize(st, rlab.UNMATCHED)["claims"]["verified"]
                         for x, st in samples if x < t][-1]
                    obs, status, why = self.judged(recount(samples, {t: n}), cid)
                    self.assertEqual(status, "INCOMPLETE", why)
                    self.assertIn("no increment of its own",
                                  " ".join(obs["verification"]["unsupported"]))

    def test_the_negative_cells_claim_nothing(self):
        for cid in ("t7-r-no-service", "t7-r-wrong-credential"):
            self.passes(R_STORIES[cid]["samples"], [], cid)

    # The rule itself, on exchanges and counts alone.

    def rule(self, exch, samples):
        """`exch`: (key, L, request, returned) and perhaps its epoch, else a
        new one with each readiness; `samples`: (t, generation, key, verified,
        secondary state, confirmed U) and perhaps fields of their own."""
        epochs = [sum(1 for e in exch[:i + 1] if e[1] == 176) for i in range(len(exch))]
        exch = [{"key_id": e[0], "len": e[1], "t_request": e[2], "t_returned": e[3], "seq": i,
                 "epoch": (tuple(e[4:]) or (n,))[0]}
                for i, (e, n) in enumerate(zip(exch, epochs), 1)]
        raw = [(t, dict(r_status("search", "r" if state == "ready" else "e", u, u or 1200, state,
                            (n, n, n, 0), g, k, "responder_tunnel_host"), **dict(*own)))
               for t, g, k, n, state, u, *own in samples]
        got = rlab.verification(bound(raw), exch, 0, 0.0)
        self.assertEqual("supported" in got, not got["unsupported"])
        return got["unsupported"]

    def test_one_increment_carries_one_claim(self):
        # The ACK of a repeated size was counted before; the next size's own
        # was not, although the total covers every claim.
        exch = [(7, 176, 1, 1.1), (7, 1168, 2, 2.1), (7, 1168, 5, 5.1), (7, 1440, 6, 6.1)]
        head = [(0, 1, 7, 0, "configured", None), (1.5, 1, 7, 1, "ready", None),
                (2.5, 1, 7, 2, "ready", 1200), (5.5, 1, 7, 3, "ready", 1200)]
        self.assertEqual(self.rule(exch, head + [(6.5, 1, 7, 4, "ready", 1472)]), [])
        self.assertIn("U1472", " ".join(self.rule(exch, head + [(6.5, 1, 7, 3, "ready", 1472)])))

    def test_no_credit_of_an_earlier_run(self):
        # The old key's last ACK is counted together with the new key's: of
        # three increments one is the old one's.
        exch = [(7, 176, 1, 1.1), (7, 1168, 2, 2.1),
                (8, 176, 60, 60.1), (8, 1168, 61, 61.1)]
        old = [(0, 1, 7, 0, "configured", None), (1.5, 1, 7, 1, "ready", None)]
        self.assertEqual(self.rule(exch, old + [(62, 1, 8, 4, "ready", 1200)]), [])
        self.assertEqual(len(self.rule(exch, old + [(62, 1, 8, 3, "ready", 1200)])), 1)
        # The same between two sessions of one key.
        exch = [(7,) + e[1:] for e in exch]
        old = old + [(3, 1, 7, 2, "ready", 1200)]
        self.assertEqual(self.rule(exch, old + [(62, 2, 7, 4, "ready", 1200)]), [])
        for n in (2, 3):
            self.assertEqual(len(self.rule(exch, old + [(62, 2, 7, n, "ready", 1200)])), 4 - n)
        # An ACK asked for in the old session and returned in the new one may
        # explain an increment too.
        exch = [(7, 176, 1, 1.1), (7, 1168, 2.9, 3.2), (7, 176, 60, 60.1)]
        old = old[:2] + [(3, 1, 7, 1, "ready", None)]
        self.assertEqual(self.rule(exch, old + [(62, 2, 7, 3, "ready", None)]), [])
        self.assertEqual(len(self.rule(exch, old + [(62, 2, 7, 2, "ready", None)])), 1)

    def test_the_ack_of_another_key_size_or_time(self):
        samples = [(0, 1, 7, 0, "configured", None), (19.5, 1, 7, 0, "configured", None),
                   (20, 1, 8, 0, "configured", None), (62, 1, 8, 1, "ready", None)]
        self.assertEqual(self.rule([(8, 176, 60, 60.1)], samples), [])
        for wrong in ((7, 176, 60, 60.1), (8, 1168, 60, 60.1), (8, 176, 19, 60.1),
                      (8, 176, 60, 62.1)):
            with self.subTest(wrong):
                self.assertIn("no ACK of its own", " ".join(self.rule([wrong], samples)))

    def test_a_run_counts_no_more_than_returned_in_it(self):
        # The total fits what returned since the start, the run's does not.
        exch = [(7, 176, 1, 1.1), (7, 1168, 2, 2.1), (8, 176, 60, 60.1)]
        samples = [(0, 1, 7, 0, "configured", None), (1.5, 1, 7, 1, "ready", None),
                   (30, 1, 7, 1, "ready", None), (62, 1, 8, 3, "ready", None)]
        self.assertIn("only 1 witnessed", " ".join(self.rule(exch, samples)))
        # Said once, however long it lasts.
        more = samples + [(t, 1, 8, 3, "ready", None) for t in (63, 64)]
        self.assertEqual(self.rule(exch, more), self.rule(exch, samples))
        samples[-1] = (62, 1, 8, 2, "ready", None)
        self.assertEqual(self.rule(exch, samples), [])

    def test_a_second_readiness_needs_a_second_ack(self):
        samples = [(0, 1, 7, 0, "configured", None), (1.5, 1, 7, 1, "ready", None),
                   (3, 1, 7, 1, "configured", None), (62, 1, 7, 2, "ready", None)]
        self.assertEqual(self.rule([(7, 176, 1, 1.1), (7, 176, 60, 60.1)], samples), [])
        self.assertEqual(len(self.rule([(7, 176, 1, 1.1)], samples)), 2)
        # In one binding too, where the epoch stays.
        same = {"pmtu_evidence_generation": "5"}
        samples = [samples[0], samples[1] + (same,), (3, 1, 7, 1, "pending", None, same),
                   samples[3] + (same,)]
        self.assertEqual(self.rule([(7, 176, 1, 1.1, "a"), (7, 176, 60, 60.1, "a")], samples), [])
        self.assertEqual(len(self.rule([(7, 176, 1, 1.1)], samples)), 2)


def later(samples, t, **fields):
    """`samples` from `t` on with other generations: `path`, `profile`,
    `evidence` or `session` as the number to show, or None to leave out."""
    names = {"session": "pmtu_session_generation", "key": "pmtu_secondary_key_id"}
    fields = {names.get(k, "pmtu_%s_generation" % k): v if v is None else str(v)
              for k, v in fields.items()}
    return [(at, dict(st, **(fields if at >= t else {}))) for at, st in bound(samples)]


# The rotation's samples and two repeats of its last one. Generations by then:
# session 1, path 3, profile 1, evidence 7.
R_LASTING = ROTATION + [(t, ROTATION[-1][1]) for t in (45, 50)]
# A binding that changes under what tier R shows, and what the evaluator says.
# The first four are what the controller resets on; without fresh ACKs none of
# them keeps a claim. The rest no controller shows at all.
R_REBOUND = {
    "path": (dict(path=4, evidence=9), "no ACK of its own"),
    "profile": (dict(profile=2, evidence=8), "no ACK of its own"),
    "session": (dict(session=2, evidence=8), "no ACK of its own"),
    "evidence alone": (dict(evidence=9), "no ACK of its own"),
    "path, evidence kept": (dict(path=4), "path changed"),
    "profile, evidence kept": (dict(profile=2), "profile changed"),
    "session, evidence kept": (dict(session=2), "session changed"),
    "path back": (dict(path=2, evidence=9), "path generation ran back"),
    "no live path": (dict(path=0, evidence=9), "without a live binding"),
}


class ResponderBindingTests(unittest.TestCase):
    """What tier R shows ends with its path, profile, session, credential and
    evidence generation; nothing of one binding serves another."""

    judged = ResponderVerificationTests.judged
    passes = ResponderVerificationTests.passes
    rule = ResponderVerificationTests.rule

    def refused(self, samples, text, cid="t7-r-rotation", **edit):
        obs, status, why = self.judged(samples, cid, **edit)
        self.assertEqual(status, "INCOMPLETE", why)
        self.assertIn(text, json.dumps(obs.get("verification", obs)))
        return obs

    def test_an_unchanged_binding_may_be_shown_again(self):
        self.passes(R_LASTING, ["readiness", "U1200"] * 2)

    def test_a_change_after_the_last_size(self):
        for name, (fields, text) in R_REBOUND.items():
            with self.subTest(name):
                obs = self.refused(later(R_LASTING, 45, **fields), text)
                self.assertIn("no ACK of its own", json.dumps(obs["verification"]))

    def test_a_change_between_readiness_and_the_next_size(self):
        # U1200's own ACK is counted, but its binding never became ready.
        for name in ("path", "profile", "session", "evidence alone"):
            fields, text = R_REBOUND[name]
            with self.subTest(name):
                obs = self.refused(later(R_LASTING, 41.5, **fields), text)
                self.assertIn("readiness shown at", json.dumps(obs["verification"]["unsupported"]))

    def test_a_generation_of_another_credential(self):
        # The new key's fresh ACKs under the old key's evidence generation, or
        # E's own first sample under it: neither is a later one than E's.
        for evidence in (4, 5):
            self.refused(later(R_LASTING, 40.5, evidence=evidence),
                         "tier R in evidence generation %d, but E was seen in 6" % evidence)
        self.refused(later(later(R_LASTING, 35, evidence=5), 40.5, evidence=7), "key changed")
        back = BEFORE_35 + [(35, R_PRIMARY), (36, dict(R_PRIMARY, pmtu_evidence_generation="5"))]
        self.refused(back + FROM_40, "evidence generation ran back")

    def test_a_change_under_readiness_alone(self):
        ready = [x for x in R_LASTING if x[0] <= 40.5]
        ready += [(41, ready[-1][1]), (42, ready[-1][1])]
        reqs = R_STORIES["t7-r-rotation"]["reqs"][:3]
        self.assertEqual(self.judged(ready, reqs=reqs)[0]["verification"]["unsupported"], [])
        obs = self.judged(later(ready, 42, evidence=9), reqs=reqs)[0]
        self.assertIn("readiness shown at", " ".join(obs["verification"]["unsupported"]))

    def test_every_field_is_required(self):
        # Left out, or no number, for one sample, for the run or throughout.
        for field in ("session", "key", "path", "profile", "evidence"):
            for since in (0, 40.5, 50):
                with self.subTest(field, since=since):
                    self.refused(later(R_LASTING, since, **{field: None}), "is absent")
            for value in ("none", "", "-1", "07", "1.0"):
                with self.subTest(field, value=value):
                    self.refused(later(R_LASTING, 40.5, **{field: value}), "is no number")

    def test_the_blocked_rekey(self):
        # The story rekeys while its ACKs are lost; a size kept across the
        # rekey, or across a new evidence generation, has no ACK behind it.
        cid = "t7-r-tunnel-host"
        samples = R_STORIES[cid]["samples"]
        self.passes(samples, ["readiness", "U1200", "U1472"], cid)
        kept = samples[-2][1]
        moved = lambda **fields: later(samples[:-1] + [(35, kept)], 35, **fields) + later(  # noqa: E731
            samples, 50, evidence=8)[-1:]
        for fields in (dict(evidence=6), dict(path=4, evidence=6), dict(profile=2, evidence=6)):
            with self.subTest(**fields):
                self.refused(moved(**fields), "no ACK of its own", cid)
        # In a new session that is also a confirmation while no ACK returned.
        obs, status, why = self.judged(moved(session=2, evidence=6), cid)
        self.assertEqual((status, obs["ack_block"]["new_confirmations"]), ("FAIL", 1), why)
        self.assertNotIn("supported", obs["verification"])

    def test_a_new_binding_with_acks_of_its_own(self):
        # A path change that starts over from E and asks again is supported,
        # under its own epoch only.
        fresh = dict(pmtu_path_generation="4", pmtu_evidence_generation="8")
        again = dict(fresh, pmtu_evidence_generation="9")
        samples = [(0, 1, 7, 0, "configured", None), (1.5, 1, 7, 1, "ready", None),
                   (2.5, 1, 7, 2, "ready", 1200), (3.5, 1, 7, 2, "configured", None, fresh),
                   (4.5, 1, 7, 2, "configured", None, fresh), (62, 1, 7, 3, "ready", None, again),
                   (63, 1, 7, 4, "ready", 1200, again)]
        exch = [(7, 176, 1, 1.1, "a"), (7, 1168, 2, 2.1, "a"),
                (7, 176, 61, 61.1, "b"), (7, 1168, 62.5, 62.6, "b")]
        self.assertEqual(self.rule(exch, samples), [])
        old = [e[:4] + ("a",) for e in exch]
        self.assertIn("readiness shown at", " ".join(self.rule(old, samples)))
        # One binding asks under one epoch.
        self.assertIn("U1200 shown at", " ".join(self.rule(
            exch[:3] + [exch[3][:4] + ("c",)], samples)))

    def test_an_epoch_of_an_earlier_binding(self):
        # Asked and returned after the change, but under the old epoch.
        samples = [(0, 1, 7, 0, "configured", None), (1.5, 1, 7, 1, "ready", None),
                   (3, 2, 7, 1, "configured", None), (4, 2, 7, 1, "configured", None),
                   (62, 2, 7, 2, "ready", None)]
        ask = [(7, 176, 1, 1.1, "a"), (7, 176, 60, 60.1, "b")]
        self.assertEqual(self.rule(ask, samples), [])
        self.assertEqual(len(self.rule([ask[0], ask[1][:4] + ("a",)], samples)), 1)
        # Even when the old binding claimed nothing with it.
        waiting = [samples[0], (1.5, 1, 7, 1, "pending", None)] + samples[2:]
        self.assertEqual(self.rule(ask, waiting), [])
        self.assertEqual(len(self.rule([ask[0], ask[1][:4] + ("a",)], waiting)), 1)

    def test_a_poll_is_no_packet_time(self):
        # A sample is recorded after its status was read: the first request of
        # tier R may precede the last sample of E, never the one before it.
        samples = [(8, 1, 7, 0, "configured", None), (9, 1, 7, 0, "configured", None),
                   (10, 1, 7, 1, "ready", None)]
        for at in (8.001, 8.998, 9.0, 9.5):
            self.assertEqual(self.rule([(7, 176, at, 9.6)], samples), [], at)
        for at in (7.5, 8.0):
            self.assertEqual(len(self.rule([(7, 176, at, 9.6)], samples)), 1, at)
        # Only there: not after a new session or key, nor out of tier R.
        for before in ((9, 1, 8, 0, "configured", None), (9, 2, 7, 0, "configured", None),
                       (9, 1, 7, 0, "pending", None, {"pmtu_evidence_generation": "4"})):
            with self.subTest(before):
                after = (10, 2, 7, 1, "ready", None, {"pmtu_evidence_generation": "9"})
                if before[4] == "pending":
                    after = (10, 1) + after[2:]
                elif before[1] == 2:
                    after = (10, 3) + after[2:]
                self.assertEqual(self.rule([(7, 176, 9.5, 9.6)],
                                           [samples[0], before, after]), [])
                self.assertEqual(len(self.rule([(7, 176, 8.998, 9.6)],
                                               [samples[0], before, after])), 1)

    def test_what_no_controller_shows(self):
        ok = {"session": 1, "key": 7, "path": 3, "profile": 1, "evidence": 5}
        quiet = {"tier": "e", "secondary_state": "configured"}
        said = lambda *bs: rlab.unbound([(  # noqa: E731
            "%d s" % i, dict(ok, **b), quiet) for i, b in enumerate(bs)])
        for good in (({}, {}), ({}, {"evidence": 6}), ({}, {"path": 4, "evidence": 6}),
                     ({}, {"key": 6, "evidence": 6}), ({"session": 0}, {}),
                     ({}, {"session": 0, "evidence": 6}, {"session": 2, "evidence": 7})):
            self.assertEqual(said(*good), [], good)
        for bad in (({}, {"evidence": 4}), ({}, {"path": 2, "evidence": 6}),
                    ({}, {"profile": 0, "evidence": 6}), ({}, {"key": 8}), ({}, {"path": 4}),
                    ({"session": 2}, {"evidence": 6}), ({}, {"session": 0}),
                    ({"session": 2}, {"session": 0, "evidence": 6}, {"evidence": 7})):
            self.assertEqual(len(said(*bad)), 1, bad)
        for field in ("session", "path", "profile", "evidence"):
            for s in (dict(quiet, tier="r"), dict(quiet, secondary_state="ready")):
                self.assertEqual(len(rlab.unbound([("0 s", dict(ok, **{field: 0}), s)])), 1)
            self.assertEqual(rlab.unbound([("0 s", dict(ok, **{field: 0}), quiet)]), [])


def selection(polls, first=40.5, **fields):
    """The rotation with E polled at 35 s and at `polls`, then its samples of
    tier R from `first` on with other `fields` (`later`'s). E is generation 6
    there, and the first request of the new key goes out at 40 s."""
    return later(BEFORE_35 + [(t, R_PRIMARY) for t in (35,) + tuple(polls)]
                 + [x for x in FROM_40 if x[0] >= first], first, **fields)


# What the samples say of R's selection, and the exit. A poll recorded after
# the first request may overlap it once; two bound it.
R_SELECTIONS = {
    "a new generation": (selection(()), 0),
    "a new generation, some later": (selection((), evidence=9), 0),
    "a new generation, one delayed poll of E": (selection((40.2,)), 0),
    "a new generation, two polls of E after the ACK": (selection((40.1, 40.2)), 3),
    "E's generation": (selection((), evidence=6), 3),
    "E's generation, one delayed poll of E": (selection((40.2,), evidence=6), 3),
    "E's generation, two polls of E after the ACK": (selection((40.1, 40.2), evidence=6), 3),
    "E's generation, U1200 sampled at once": (selection((), 41.5, evidence=6), 3),
    "an earlier generation": (selection((), evidence=5), 3),
}


def clocked(*order):
    """The rotation with pending samples 9.059917 s (a) and 10.060917 s (b)
    after the switch at 20.1 s, listed in `order`."""
    at = {"a": 20.1 + 9.059917, "b": 20.1 + 10.060917}
    return BEFORE_35 + [(28, R_PRIMARY)] + [(at[n], R_READINESS) for n in order] + FROM_40


def swapped(samples, i):
    """`samples` with rows `i` and `i + 1` in each other's place, unchanged."""
    out = bound(samples)
    out[i], out[i + 1] = out[i + 1], out[i]
    return out


class ResponderTraceTests(unittest.TestCase):
    """The recorded status trace is admitted before anything is read from it:
    its clock never runs back, and tier R is never at work in a generation E
    was seen in."""

    cid = "t7-r-rotation"

    def judged(self, samples, cid=None, **edit):
        return r_verdict(self, cid or self.cid, samples=samples, **edit)

    def refused(self, text, samples, cid=None, **edit):
        obs, status, why = self.judged(samples, cid, **edit)
        self.assertEqual(status, "INCOMPLETE", why)
        self.assertIn(text, obs.get("incomplete", ""))

    def admission(self, trace):
        """Why `admitted` refuses `trace`, or None if it takes it unchanged."""
        try:
            self.assertIs(rlab.admitted(trace), trace)
        except (task6_lab.SetupError, OverflowError) as e:
            return "%s: %s" % (type(e).__name__, e)

    def test_an_early_sign_behind_a_later_one(self):
        for order, want in (("ab", "FAIL"), ("ba", "INCOMPLETE"), ("b", "PASS")):
            with self.subTest(order):
                obs, status, why = self.judged(clocked(*order))
                self.assertEqual(status, want, why)
                if want == "FAIL":
                    self.assertEqual(obs["rotation"]["first_r_after_s"], 9.059917)
        self.refused("the status clock runs back", clocked("b", "a"))

    def test_the_clock_never_runs_back(self):
        # Wherever it happens, in every cell, and by however little.
        for i in range(len(ROTATION) - 1):
            with self.subTest(at=i):
                self.refused("the status clock runs back", swapped(ROTATION, i))
        for cid in rlab.MANDATORY:
            samples = R_STORIES[cid]["samples"]
            again = [(samples[-1][0] - 1e-6, samples[-1][1])]
            with self.subTest(cid):
                self.refused("the status clock runs back", samples + again, cid)

    def test_close_and_equal_times(self):
        t, last = ROTATION[-1]
        for step in (0, 1e-6, 0.001):
            with self.subTest(step=step):
                self.assertEqual(self.judged(ROTATION + [(t + step, last)] * 2)[1:], ("PASS", []))
        # E's last sample and R's first at one recorded instant.
        self.assertEqual(self.judged(selection((40.5,)))[1:], ("PASS", []))

    def test_every_time_is_a_finite_number(self):
        rows = bound(ROTATION)
        self.assertIsNone(self.admission(rows))
        for i in (0, 3, len(rows) - 1):
            for bad in (None, True, False, "35", "", [], {}, float("nan"), float("inf"),
                        float("-inf"), 10 ** 400):
                with self.subTest(at=i, time=str(bad)[:9]):
                    trace = rows[:i] + [[bad, rows[i][1]]] + rows[i + 1:]
                    self.assertEqual(self.admission(json.loads(json.dumps(trace))),
                                     "SetupError: status sample %d has no finite time" % i)
        for bad in (None, 5, {}, [], [1.0], [1.0, rows[0][1], 2], [1.0, None], [1.0, "status"]):
            with self.subTest(row=str(bad)[:20]):
                self.assertEqual(self.admission([bad] + rows),
                                 "SetupError: status sample 0 is no time and status")

    def test_selection_raises_the_evidence_generation(self):
        for name, (samples, want) in R_SELECTIONS.items():
            with self.subTest(name):
                obs, status, why = self.judged(samples)
                self.assertEqual(status, {0: "PASS", 3: "INCOMPLETE"}[want], why)
                if name.startswith(("E's", "an earlier")):
                    self.assertIn("but E was seen in 6", obs.get("incomplete", ""))
        # What the late polls refuse is the readiness alone: its ACK is E's.
        obs = self.judged(R_SELECTIONS["a new generation, two polls of E after the ACK"][0])[0]
        self.assertIn("readiness shown at", obs["verification"]["unsupported"][0])

    def test_every_first_sample_of_tier_r(self):
        # Waiting, ready or confirmed, and with polls between that show
        # neither tier; by any one of the fields that say tier R is at work.
        for name, st in {
                "pending": R_READINESS, "ready": FROM_40[0][1], "confirmed": FROM_40[1][1],
                "the tier alone": dict(R_PRIMARY, pmtu_tier="r"),
                "the state alone": dict(R_PRIMARY, pmtu_state="readiness"),
                "the responder alone": dict(R_PRIMARY, pmtu_secondary_state="ready")}.items():
            for between in ([], [(36, dict(R_PRIMARY, pmtu_tier="none", pmtu_state="recovery"))]):
                with self.subTest(name, between=len(between)):
                    trace = bound(BEFORE_35 + [(35, R_PRIMARY)] + between) + [
                        [37, dict(st, pmtu_path_generation="3", pmtu_profile_generation="1",
                                  pmtu_evidence_generation="6")]]
                    self.assertIn("shows tier R in evidence generation 6, but E was seen in 6",
                                  self.admission(trace) or "")
                    trace[-1][1]["pmtu_evidence_generation"] = "7"
                    self.assertIsNone(self.admission(trace))

    def test_an_early_sign_in_e_s_generation(self):
        # Inconsistent evidence measures nothing, however soon R is shown.
        early = ResponderRotationOrderTests("early").early
        for delay in (5, 9.9996, 12):
            samples = early("sample", delay)["samples"]
            with self.subTest(delay=delay):
                self.assertEqual(self.judged(samples)[1], "PASS" if delay == 12 else "FAIL")
                self.refused("but E was seen in 6", later(samples, 20.1 + delay, evidence=6))

    def test_no_transition_is_invented(self):
        # A trace that starts in tier R, or leaves it for the fallback in the
        # same generation, shows no selection; nor does E's own failure.
        st = lambda *a, **kw: dict(bound([(0, r_status(*a, **kw))])[0][1],  # noqa: E731
                                   pmtu_evidence_generation="5")
        up = st("base", "r", None, 1200, "ready")
        down = st("local_fallback", "l", None, 1200, "unreachable")
        for trace in ([[1, up]], [[1, up], [2, up]], [[1, up], [2, down]],
                      [[1, st("capability", "e")], [2, down]],
                      [[1, st("capability", "e")], [2, st("local_fallback", "l")]]):
            self.assertIsNone(self.admission(trace))
        self.assertEqual(self.judged(ROTATION[1:])[1:], ("PASS", []))

    def test_in_the_cells_that_confirm_nothing(self):
        for cid in ("t7-r-no-service", "t7-r-wrong-credential"):
            story = R_STORIES[cid]["samples"]
            end = story[-1][0]
            wait = [(end - 8, r_status("capability", "e")),
                    (end - 6, r_status("readiness", "r", None, 1200, "pending"))]
            with self.subTest(cid):
                self.assertEqual(self.judged(wait + story[-1:], cid)[1:], ("PASS", []))
                self.refused("but E was seen in 4", later(wait + story[-1:], end - 6, evidence=4),
                             cid)


class ResponderOmissionRestorationTests(EchoOmissionRestorationTests):
    """Omissions and contradictions of 7.R evidence through the real CLI:
    each loses PASS with the stated exit, and exact restoration returns 0."""

    def run_case(self, damage, want=3):
        rec = ResponderRecorded(self)
        self.assertEqual(rec.code, 0, rec.report)
        self.assertEqual(rec.cli()[0], 0, "the untouched run passes")
        restore = damage(rec)
        code, out = rec.cli()
        self.assertEqual(code, want, out)
        self.assertNotIn("offline evaluation exit 0", out)
        restore()
        code, out = rec.cli()
        self.assertEqual(code, 0, out)

    def removed(self, name):
        def damage(r):
            data = read_bytes(r.path(name))
            os.remove(r.path(name))

            def restore():
                with open(r.path(name), "wb") as f:
                    f.write(data)
            return restore
        return damage

    def meta(self, fn):
        return lambda r: self.json_edit(r, "results.json", lambda o: fn(o["meta"]))

    def test_omit_mandatory_cell(self):
        self.run_case(lambda r: self.json_edit(
            r, "lab-observations.json", lambda o: o.pop("t7-r-awg31-envelope")))

    def test_omit_capture_mapping(self):
        self.run_case(self.removed("lab/t7-r-beyond-peer/s.pcap"))

    def test_omit_oracle_identity(self):
        self.run_case(self.meta(lambda m: m["identity"].pop("task7_vectors.py")))

    def test_omit_named_test_row(self):
        name = rstage.REQUIRED_NAMED[3]
        self.run_case(lambda r: self.file_edit(r, matrix.NAMED_STDOUT, lambda p: write_text(
            p, named_log([n for n in responder_section()["named_tests"]["names"] if n != name]))))

    def test_omit_named_stderr(self):
        self.run_case(self.removed(matrix.NAMED_STDERR))

    def test_omit_cleanup_record(self):
        self.run_case(self.removed(matrix.CLEANUP_RECORD))

    def test_host_inventory_changed(self):
        self.run_case(lambda r: self.file_edit(
            r, "host-state-after.txt", lambda p: append_text(p, "t7r1-a\n")))

    def test_omit_host_inventory(self):
        self.run_case(self.removed("host-state-before.txt"))

    def test_executable_identity_stage_mismatch(self):
        self.run_case(self.meta(lambda m: m.update(stage="7.I")))

    def test_candidate_identity_entry(self):
        self.run_case(self.meta(lambda m: m["identity"]["task7_responder.py"].update(
            candidate_sha256="0" * 64)))

    def test_peer_executable_identity(self):
        self.run_case(self.meta(lambda m: m["lab"]["peers"]["awg_go"].update(sha256="0" * 64)))

    def test_recorded_verdict_tampered(self):
        self.run_case(lambda r: self.json_edit(r, "results.json", lambda o: o.update(exit=1)))

    def test_terminal_exit_disagrees(self):
        self.run_case(lambda r: self.json_edit(
            r, matrix.CLEANUP_RECORD, lambda o: o.update(harness_exit=3)))

    def test_omit_service_log(self):
        self.run_case(self.removed("lab/t7-r-rotation/service.jsonl"))

    def test_altered_service_log(self):
        self.run_case(lambda r: self.file_edit(
            r, "lab/t7-r-wrong-credential/service.jsonl",
            lambda p: write_text(p, read_bytes(p).decode().replace('"tag"', '"rate"'))))

    def test_omit_status_trace(self):
        self.run_case(self.removed("lab/t7-r-no-service/status-trace.json"))

    def test_omit_application_record(self):
        self.run_case(self.removed("lab/t7-r-tunnel-host/recv-b.jsonl"))

    def test_other_candidate_and_stage(self):
        rec = ResponderRecorded(self)
        self.assertEqual(rec.cli(candidate="a" * 40)[0], 3)
        self.assertEqual(rec.cli(stage="echo")[0], 3)
        self.assertEqual(rec.cli(stage="hints")[0], 3)
        self.assertEqual(rec.cli()[0], 0)

    def resealed(self, want, text, **stories):
        """A run re-derived, re-bound and re-sealed on contradictory
        witnesses: consistent with itself, and never a PASS."""
        rec = ResponderRecorded(self, {k.replace("_", "-"): v for k, v in stories.items()})
        self.assertEqual(rec.code, want, rec.report)
        code, out = rec.cli()
        self.assertEqual(code, want, out)
        self.assertIn(text, out)

    def test_resealed_reverse_contradictions(self):
        """The four contradictions of the blocked phase, each re-derived,
        re-bound and re-sealed; the untouched run beside them passes."""
        for name, (captures, metric) in R_CONTRADICTIONS.items():
            with self.subTest(name):
                self.resealed(3, "missing metric ack_block." + metric,
                              t7_r_tunnel_host={"captures": captures})
        self.resealed(0, "offline evaluation exit 0")

    def invalid_datagrams(self, kind):
        for name, captures in R_INVALID.items():
            if name.startswith(kind):
                with self.subTest(name):
                    self.resealed(3, R_INVALID_WHY[kind], t7_r_tunnel_host={"captures": captures})

    def test_resealed_message_types(self):
        """The five contradictions of a carrier's type, each re-derived,
        re-bound and re-sealed."""
        self.invalid_datagrams("type260")

    def test_resealed_udp_lengths(self):
        """The two contradictions of a carrier's UDP length."""
        self.invalid_datagrams("short")

    def test_resealed_rotation_without_primary(self):
        """A rotation that never shows E first, re-derived, re-bound and
        re-sealed; the untouched run beside them passes."""
        for name in ("R at once", "R at 14.9 s", "R at 11.9 s, E later", "nothing"):
            samples, want = R_UNORDERED[name]
            with self.subTest(name):
                self.resealed(want, "rotation.first_r_after_s" if want == 1 else
                              "missing metric rotation.primary_first",
                              t7_r_rotation={"samples": BEFORE_35 + samples + FROM_40})
        self.resealed(0, "offline evaluation exit 0")

    def test_resealed_uncounted_claims(self):
        """New claims without fresh verified ACKs, the same way."""
        for name in ("frozen", "one short, then the final count", "back by one"):
            with self.subTest(name):
                self.resealed(3, "missing metric verification.supported", t7_r_rotation={
                    "samples": recount(ROTATION, R_UNCOUNTED[name][0])})
        self.resealed(3, "missing metric verification.supported", t7_r_tunnel_host={
            "samples": recount(R_STORIES["t7-r-tunnel-host"]["samples"], {12.5: 2})})
        self.resealed(0, "offline evaluation exit 0")

    def test_resealed_changes_of_binding(self):
        """A claim carried into another binding, the same way; the unchanged
        binding shown again passes."""
        for name, (fields, _) in R_REBOUND.items():
            with self.subTest(name):
                self.resealed(3, "missing metric verification.supported", t7_r_rotation={
                    "samples": later(R_LASTING, 45, **fields)})
        for name in ("path", "profile", "evidence alone"):
            with self.subTest(name + ", before the size"):
                self.resealed(3, "missing metric verification.supported", t7_r_rotation={
                    "samples": later(R_LASTING, 41.5, **R_REBOUND[name][0])})
        for field in ("session", "path", "profile", "evidence"):
            with self.subTest("no " + field):
                self.resealed(3, "pmtu_%s_generation is absent" % field, t7_r_rotation={
                    "samples": later(R_LASTING, 40.5, **{field: None})})
        self.resealed(0, "offline evaluation exit 0", t7_r_rotation={"samples": R_LASTING})

    def test_resealed_minimum_delay(self):
        early = ResponderRotationOrderTests("early").early
        for source in ("sample", "request"):
            for delay, want in ((9.999, 1), (9.9996, 1), (10.0, 0)):
                with self.subTest(source, delay=delay):
                    self.resealed(want, "rotation.first_r_after_s = %s" % delay if want else
                                  "offline evaluation exit 0", t7_r_rotation=early(source, delay))

    def test_resealed_status_clock(self):
        """An early sign of tier R in its place, listed behind a later one, and
        left out; then a clock that runs back somewhere else."""
        back = "the status clock runs back at sample"
        for samples, want, text in (
                (clocked("a", "b"), 1, "rotation.first_r_after_s = 9.059917"),
                (clocked("b", "a"), 3, back),
                (clocked("b"), 0, "offline evaluation exit 0"),
                (swapped(ROTATION, 1), 3, back),
                (swapped(ROTATION, len(ROTATION) - 2), 3, back)):
            with self.subTest([t for t, _ in samples]):
                self.resealed(want, text, t7_r_rotation={"samples": samples})
        self.resealed(3, back, t7_r_no_service={"samples": R_STORIES[
            "t7-r-no-service"]["samples"] + [(1, r_status("capability", "e"))]})

    def test_resealed_selection(self):
        for name, (samples, want) in R_SELECTIONS.items():
            text = "offline evaluation exit 0" if not want else "but E was seen in 6" \
                if not name.startswith("a new") else "missing metric verification.supported"
            with self.subTest(name):
                self.resealed(want, text, t7_r_rotation={"samples": samples})

    def test_resealed_reverse_gap(self):
        for gap, want in ((10.0, 0), (10.0004, 1), (10.001, 1)):
            with self.subTest(gap=gap):
                self.resealed(want, "ack_block.reverse_gap_max_s = %s" % gap if want else
                              "offline evaluation exit 0", t7_r_tunnel_host=reverse_gap(gap))

    def test_resealed_acceptance_without_return(self):
        reqs = [dict(r) for r in R_STORIES["t7-r-rotation"]["reqs"]]
        reqs[3]["back"] = False
        self.resealed(3, "no returning datagram", t7_r_rotation={"reqs": reqs})

    def test_resealed_confirmation_without_service(self):
        self.resealed(1, "r_confirmed_max", t7_r_no_service={"samples": r_up((1200,)) + r_down(
            20, 3)})

    def test_resealed_transients_of_the_negative_cells(self):
        """One contradictory sample in a cell that must claim nothing, the
        run re-derived, re-bound and re-sealed on it: never a PASS, for the
        reason named, and the exact files put back pass again."""
        rec = ResponderRecorded(self, {cid: {"samples": R_WAITING} for cid in NEGATIVE})
        self.assertEqual((rec.code, rec.cli()[0]), (0, 0), rec.report)
        for cid in NEGATIVE:
            trace = "lab/%s/status-trace.json" % cid
            kept = {n: read_bytes(rec.path(n)) for n in (
                trace, "lab-observations.json", echo_stage.WITNESSES, "results.json",
                matrix.CLEANUP_RECORD)}
            for name, (edit, want, reasons) in R_TRANSIENT.items():
                with self.subTest(cid, name=name):
                    o = json.loads(kept[trace])
                    edit(o["samples"])
                    rec.dump(trace, o)
                    rec.rederive(cid)
                    code, out = rec.cli()
                    self.assertEqual((rec.code, code), (want, want), out)
                    for reason in reasons:
                        self.assertIn(reason, out)
                    for n, data in kept.items():
                        with open(rec.path(n), "wb") as f:
                            f.write(data)
                    code, out = rec.cli()
                    self.assertEqual(code, 0, out)

    def test_resealed_measured_failure_of_the_negative_cells(self):
        """Fully supported evidence of the wrong outcome is a FAIL."""
        for cid in NEGATIVE:
            samples = R_WAITING[:-1] + [(20, r_status(
                "local_fallback", "l", None, 1300, "unreachable", (3, 0, 0, 0)))]
            with self.subTest(cid):
                self.resealed(1, "final.operational_u = 1300",
                              **{cid.replace("-", "_"): {"samples": samples}})

    def test_proven_cell_failure_is_one(self):
        self.resealed(1, "old_key_requests_after", t7_r_rotation={
            "reqs": R_STORIES["t7-r-rotation"]["reqs"] + [q(45, 176, 7)]})
