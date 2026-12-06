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


class EchoRecorded:
    """A complete synthetic 7.I run, recorded by the stage's own `finish`
    and sealed as the wrapper seals it."""

    def __init__(self, test, cell_edit=None, failed_named=()):
        self.repo, self.candidate, self.tree = echo_candidate_repo()
        self.dir = tempfile.mkdtemp(prefix="t7i-")
        test.addCleanup(shutil.rmtree, self.dir, True)
        sec = echo_section()
        cells = {c["id"]: echo_satisfying(c) for c in sec["cells"]}
        if cell_edit:
            cell_edit(cells)
        with open(os.path.join(self.dir, "lab-observations.json"), "w") as f:
            json.dump(cells, f, indent=1, sort_keys=True)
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
                "named_tests": named_info(len(names), 101 if failed_named else 0)}
        with contextlib.redirect_stdout(io.StringIO()):
            self.code = echo_stage.finish(self.dir, sec, meta)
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

    def cli(self, candidate=None, stage="echo"):
        cmd = [sys.executable, "-B", MATRIX_CLI, "--evaluate", "--scenarios", MANIFEST,
               "--candidate", candidate or self.candidate, "--repo", self.repo,
               "--evidence-dir", self.dir]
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
        self.assertEqual(echo_lab.mapping([{"sport": 51820, "u": 548}], [516], 0)["mapped"], True)
        self.assertEqual(echo_lab.mapping([{"sport": 51820, "u": 548}], [516], 64)["mapped"], False)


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
        def damage(r):
            original = {n: read_bytes(r.path(n)) for n in
                        ("lab-observations.json", "results.json", matrix.CLEANUP_RECORD)}
            failing = EchoRecorded(self, cell_edit=lambda c: c["t7-i-tunnel-host-v4-asym-b"]
                                   ["observed"].update(i_confirmed_max=1300))
            self.assertEqual(failing.code, 1)
            for n in original:
                shutil.copyfile(failing.path(n), r.path(n))

            def restore():
                for n, b in original.items():
                    with open(r.path(n), "wb") as f:
                        f.write(b)
            return restore
        self.run_case(damage, 1)
