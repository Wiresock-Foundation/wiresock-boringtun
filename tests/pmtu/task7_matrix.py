#!/usr/bin/env python3
# Copyright (c) 2026 Vadim Smirnov (doing business as WireSock). All rights reserved.
# SPDX-License-Identifier: BSD-3-Clause
"""DPLPMTUD stage 7.L (Linux OS hints) matrix: validation, orchestration, verdicts.

    python3 tests/pmtu/task7_matrix.py --validate --scenarios tests/pmtu/task7_scenarios.json
    python3 tests/pmtu/task7_matrix.py --run --stage hints --candidate FULL_SHA --base BASE_SHA \\
        --repo REPO --scenarios FILE --evidence-dir ABS_DIR --work-dir ABS_DIR
    python3 tests/pmtu/task7_matrix.py --evaluate --candidate FULL_SHA --repo REPO \\
        --scenarios FILE --evidence-dir ABS_DIR

The manifest declares intent -- the mandatory cells, the Q-L questions, the
named Rust tests and the checks each observation is held to -- never an
outcome (`expected_status`, `status`, `result` and `verdict` are refused).
A verdict comes only from observations: the error-queue probe's answers
(task7_errqueue_probe.py), the real-kernel lab cells (task7_lab.py, their
packet facts decoded by task6_pcap.py) and the exit status of exactly
named Rust tests of the candidate.

Exit status: 0 every mandatory cell, question and named test passed; 1 an
observation proved a failure; 3 coverage, prerequisites or input missing or
invalid (INCOMPLETE). `--validate` alone exits 0 for a valid manifest and
claims nothing about any network. An offline `--evaluate` needs the
recorded run's own completed cleanup record (final-cleanup.json) bound to
its results by hash, with a terminal exit consistent with the verdict.
"""

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import time

HARNESS_VERSION = "task7-matrix/1"
SCHEMA_VERSION = 1
STAGE = "7.L"
QUESTIONS = ["Q-L%d" % i for i in range(1, 9)]
MANDATORY_CELLS = [
    "t7-l-ptb-v4-connected-matched",
    "t7-l-ptb-v6-connected",
    "t7-l-ptb-min-quote-flow-only",
    "t7-l-quote-coverage-shaped-s4",
    "t7-l-spoof-offpath-rejected",
    "t7-l-stale-cache-after-ptb",
    "t7-l-blocked-icmp-no-responder",
    "t7-l-mixed-peers-shared-untouched",
    "t7-l-preempted-send",
]
REGRESSION_CELLS = ["t7-l-e-hints-on-ipv%d-connected-%d" % (f, m)
                    for f in (4, 6) for m in (1500, 1420, 1280)]
CELL_ID = re.compile(r"^t7-l-[a-z0-9][a-z0-9-]{0,78}$")
OPS = {"==", "!=", "<=", ">=", "<", ">", "contains"}
FORBIDDEN_KEYS = {"expected_status", "status", "result", "verdict"}
METHODS = {"real_kernel", "real_kernel_crafted_icmp", "real_kernel_and_crafted_icmp",
           "fault_injected_and_real_kernel_probe"}
OBSERVATIONS = {"status", "capture", "application", "named_test", "probe"}
IDENTITY_FILES = ("task7_matrix.py", "task7_lab.py", "task7_errqueue_probe.py",
                  "task7_matrix.sh", "task6_lab.py", "task6_pcap.py")
CLEANUP_RECORD = "final-cleanup.json"
MISSING = object()


class ManifestError(Exception):
    pass


def load(path):
    with open(path) as f:
        return json.load(f)


def _forbidden(obj, where, errors):
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in FORBIDDEN_KEYS:
                errors.append("%s: outcome key %r is not allowed in a manifest" % (where, k))
            _forbidden(v, "%s.%s" % (where, k), errors)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            _forbidden(v, "%s[%d]" % (where, i), errors)


def validate(manifest):
    """The list of problems with `manifest` (empty when valid)."""
    errors = []
    if not isinstance(manifest, dict):
        return ["manifest is not an object"]
    _forbidden(manifest, "manifest", errors)
    if manifest.get("schema") != SCHEMA_VERSION:
        errors.append("schema must be %d" % SCHEMA_VERSION)
    if manifest.get("harness") != HARNESS_VERSION:
        errors.append("harness must be %r" % HARNESS_VERSION)
    if manifest.get("stage") != STAGE or manifest.get("stage_feature") != "hints":
        errors.append("stage must be 7.L / hints")
    probe = manifest.get("probe") or {}
    if probe.get("questions") != QUESTIONS or probe.get("mandatory") is not True:
        errors.append("probe must list Q-L1..Q-L8, mandatory")
    named = manifest.get("named_tests") or {}
    names = named.get("names")
    if not isinstance(names, list) or not names or len(set(names)) != len(names):
        errors.append("named_tests.names must be a non-empty list of unique names")
    elif any(not isinstance(n, str) or "::" not in n for n in names):
        errors.append("named_tests.names must be full harness names")
    if not isinstance(named.get("features"), str):
        errors.append("named_tests.features must be a feature list")
    cells = manifest.get("cells")
    if not isinstance(cells, list):
        return errors + ["cells must be a list"]
    seen = set()
    for i, c in enumerate(cells):
        where = "cells[%d]" % i
        if not isinstance(c, dict):
            errors.append("%s is not an object" % where)
            continue
        cid = c.get("id")
        if not isinstance(cid, str) or not CELL_ID.match(cid):
            errors.append("%s: bad id %r" % (where, cid))
            continue
        if cid in seen:
            errors.append("%s: duplicate id %s" % (where, cid))
        seen.add(cid)
        if c.get("method") not in METHODS:
            errors.append("%s: unknown method %r" % (cid, c.get("method")))
        obs = c.get("observations")
        if not isinstance(obs, list) or not obs or not set(obs) <= OBSERVATIONS:
            errors.append("%s: observations must name independent sources" % cid)
        elif c.get("method", "").startswith("real_kernel") and not \
                {"status", "capture", "application"} <= set(obs):
            errors.append("%s: a lab cell needs status, capture and application" % cid)
        if c.get("mandatory") is not True:
            errors.append("%s: every 7.L cell is mandatory" % cid)
        checks = c.get("checks")
        if not isinstance(checks, list) or not checks:
            errors.append("%s: no checks" % cid)
            continue
        for j, ch in enumerate(checks):
            w = "%s.checks[%d]" % (cid, j)
            if not isinstance(ch, dict) or not isinstance(ch.get("metric"), str):
                errors.append("%s: a check needs a metric" % w)
                continue
            if ch.get("op") not in OPS:
                errors.append("%s: unknown op %r" % (w, ch.get("op")))
            if ("value" in ch) == ("ref" in ch):
                errors.append("%s: exactly one of value or ref" % w)
    for cid in MANDATORY_CELLS + REGRESSION_CELLS:
        if cid not in seen:
            errors.append("mandatory cell %s is missing" % cid)
    return errors


# ---------------------------------------------------------------- evaluation


def lookup(obj, path):
    """`a.b.c` in nested dicts (a key may itself contain '::' or '-')."""
    cur = obj
    parts = path.split(".")
    i = 0
    while i < len(parts):
        if not isinstance(cur, dict):
            return MISSING
        # The longest key made of the next parts that exists.
        for j in range(len(parts), i, -1):
            key = ".".join(parts[i:j])
            if key in cur:
                cur = cur[key]
                i = j
                break
        else:
            return MISSING
    return cur


def compare(a, op, b):
    if op == "contains":
        return isinstance(a, list) and b in a
    if op == "==":
        return a == b
    if op == "!=":
        return a != b
    if not isinstance(a, (int, float)) or isinstance(a, bool) or a is None:
        return False
    return {"<=": a <= b, ">=": a >= b, "<": a < b, ">": a > b}[op]


def evaluate_cell(cell, obs):
    """(status, details): PASS, FAIL, INCOMPLETE or UNAVAILABLE."""
    if obs is None:
        return "INCOMPLETE", ["no observation recorded"]
    if "incomplete" in obs:
        return "INCOMPLETE", [obs["incomplete"]]
    if "unavailable" in obs:
        if cell.get("unavailable_when"):
            return "UNAVAILABLE", [obs["unavailable"]]
        return "INCOMPLETE", ["unavailable, which this cell does not allow: %s"
                              % obs["unavailable"]]
    missing, failed = [], []
    for ch in cell["checks"]:
        a = lookup(obs, ch["metric"])
        if a is MISSING:
            missing.append("missing metric %s" % ch["metric"])
            continue
        b = lookup(obs, ch["ref"]) if "ref" in ch else ch["value"]
        if b is MISSING:
            missing.append("missing reference %s" % ch["ref"])
            continue
        if not compare(a, ch["op"], b):
            failed.append("%s = %r, not %s %r" % (ch["metric"], a, ch["op"], b))
    if failed:
        return "FAIL", failed + missing
    if missing:
        return "INCOMPLETE", missing
    return "PASS", []


def evaluate(manifest, observations, probe, named):
    """Every cell's status, the question rows, the named-test rows and the
    overall exit (0/1/3)."""
    cells = {}
    for c in manifest["cells"]:
        if c["method"] == "fault_injected_and_real_kernel_probe":
            obs = {"named": named or {}, "probe": probe or {}}
            if not named or not probe:
                obs = {"incomplete": "named tests or probe answers not recorded"}
        else:
            obs = (observations or {}).get(c["id"])
        st, why = evaluate_cell(c, obs)
        cells[c["id"]] = {"status": st, "details": why, "method": c["method"]}
    questions = {}
    for q in manifest["probe"]["questions"]:
        st = (probe or {}).get(q, {}).get("status")
        questions[q] = {"ANSWERED": "PASS", "UNRESOLVED": "FAIL"}.get(st, "INCOMPLETE")
    tests = {}
    for n in manifest["named_tests"]["names"]:
        r = (named or {}).get(n)
        tests[n] = {"passed": "PASS", "failed": "FAIL"}.get(r, "INCOMPLETE")
    statuses = ([v["status"] for v in cells.values()] + list(questions.values())
                + list(tests.values()))
    if "FAIL" in statuses:
        code = 1
    elif "INCOMPLETE" in statuses:
        code = 3
    else:
        code = 0
    return {"cells": cells, "questions": questions, "named_tests": tests, "exit": code}


# ---------------------------------------------------------------- run


def sha256_file(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def git(repo, *args):
    return subprocess.run(["git", "-c", "safe.directory=*", "-C", repo] + list(args),
                          capture_output=True, check=True).stdout


def harness_identity(here, repo, candidate):
    """Each running harness file and whether it is the candidate's blob."""
    out = {}
    for name in IDENTITY_FILES:
        rel = "tests/pmtu/" + name
        running = sha256_file(os.path.join(here, name))
        try:
            blob = hashlib.sha256(git(repo, "show", "%s:%s" % (candidate, rel))).hexdigest()
        except subprocess.CalledProcessError:
            blob = None
        out[name] = {"running_sha256": running, "candidate_sha256": blob}
    return out


def identity_errors(identity):
    return ["%s differs from the candidate's" % n for n, v in identity.items()
            if v["running_sha256"] != v["candidate_sha256"]]


def parse_named(text, names):
    """{name: passed|failed} from libtest output, only for `names`."""
    out = {}
    for m in re.finditer(r"^test (\S+) \.\.\. (ok|FAILED|ignored)$", text, re.M):
        if m.group(1) in names:
            out[m.group(1)] = {"ok": "passed", "FAILED": "failed"}.get(m.group(2), "ignored")
    return out


def run_named(src, target, features, names, log):
    """Build the candidate's test binary and run exactly `names`."""
    env = dict(os.environ, CARGO_TARGET_DIR=target)
    build = subprocess.run(["cargo", "+stable", "test", "--locked", "-p", "boringtun", "--lib",
                            "--no-default-features", "--features", features, "--no-run",
                            "--message-format=json"], cwd=src, env=env,
                           capture_output=True, text=True)
    with open(log + ".build", "w") as f:
        f.write(build.stderr)
    exe = None
    fresh = None
    for line in build.stdout.splitlines():
        try:
            m = json.loads(line)
        except ValueError:
            continue
        if m.get("reason") == "compiler-artifact" and m.get("executable") and \
                m.get("target", {}).get("name") == "boringtun":
            exe, fresh = m["executable"], m.get("fresh")
    if build.returncode != 0 or not exe:
        return None, {"error": "test build failed (exit %d)" % build.returncode}
    listing = subprocess.run([exe, "--list"], capture_output=True, text=True).stdout
    present = {l[:-len(": test")] for l in listing.splitlines() if l.endswith(": test")}
    absent = [n for n in names if n not in present]
    r = subprocess.run([exe, "--exact", "--test-threads=1"] + list(names),
                       capture_output=True, text=True)
    with open(log, "w") as f:
        f.write(r.stdout + r.stderr)
    named = parse_named(r.stdout, set(names))
    return named, {"exe": exe, "exe_sha256": sha256_file(exe), "fresh": fresh,
                   "absent": absent, "exit": r.returncode, "selected": len(named)}


def export_candidate(repo, candidate, dest):
    os.makedirs(dest)
    tar = git(repo, "archive", "--format=tar", candidate)
    subprocess.run(["tar", "-xm", "-C", dest], input=tar, check=True)


def run(args):
    here = os.path.dirname(os.path.abspath(__file__))
    manifest = load(args.scenarios)
    errors = validate(manifest)
    ev, work = args.evidence_dir, args.work_dir
    os.makedirs(ev, exist_ok=True)
    meta = {"harness": HARNESS_VERSION, "stage": STAGE, "candidate": args.candidate,
            "base": args.base, "started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    if errors:
        meta["manifest_errors"] = errors
        return finish(ev, manifest, meta, None, None, None, forced=3)
    try:
        tree = git(args.repo, "rev-parse", args.candidate + "^{tree}").decode().strip()
        git(args.repo, "merge-base", "--is-ancestor", args.base, args.candidate)
    except subprocess.CalledProcessError as e:
        meta["input_error"] = "candidate/base: %s" % e
        return finish(ev, manifest, meta, None, None, None, forced=3)
    meta["candidate_tree"] = tree
    meta["identity"] = harness_identity(here, args.repo, args.candidate)
    meta["manifest_sha256"] = sha256_file(args.scenarios)
    bad = identity_errors(meta["identity"])
    if bad:
        meta["identity_errors"] = bad
        return finish(ev, manifest, meta, None, None, None, forced=3)
    src = os.path.join(work, "src")
    export_candidate(args.repo, args.candidate, src)
    ns_file = os.path.join(ev, "namespaces.txt")
    # The kernel contract first (Q-L1..Q-L8).
    probe_ev = os.path.join(ev, "probe")
    pr = subprocess.run([sys.executable, "-B", os.path.join(src, "tests/pmtu/task7_errqueue_probe.py"),
                         "run", "--tag", "t7q", "--evidence-dir", probe_ev, "--ns-file", ns_file],
                        capture_output=True, text=True)
    with open(os.path.join(ev, "probe.log"), "w") as f:
        f.write(pr.stdout + pr.stderr)
    meta["probe_exit"] = pr.returncode
    probe = None
    if os.path.exists(os.path.join(probe_ev, "answers.json")):
        probe = load(os.path.join(probe_ev, "answers.json"))
    # Exactly named Rust tests of the candidate.
    named, info = run_named(src, os.path.join(work, "target-tests"),
                            manifest["named_tests"]["features"],
                            manifest["named_tests"]["names"], os.path.join(ev, "named-tests.log"))
    meta["named_tests"] = info
    # The lab cells.
    sys.path.insert(0, os.path.join(src, "tests/pmtu"))
    import task7_lab  # the candidate's own copy, identity checked above

    class A:
        pass
    a = A()
    a.tag, a.work_dir, a.repo = "t7l", work, args.repo
    lab = task7_lab.Lab7(ev, src, a)
    lab.ns_file = ns_file
    try:
        cells = lab.run_cells([c["id"] for c in manifest["cells"]])
    finally:
        lab.cleanup()
    meta["lab"] = lab.meta
    with open(os.path.join(ev, "lab-observations.json"), "w") as f:
        json.dump(cells, f, indent=1, sort_keys=True, default=task7_lab.default)
    return finish(ev, manifest, meta, cells, probe, named)


def finish(ev, manifest, meta, cells, probe, named, forced=None):
    result = evaluate(manifest, cells, probe, named) if forced is None else \
        {"cells": {}, "questions": {}, "named_tests": {}, "exit": forced}
    result["meta"] = meta
    tmp = os.path.join(ev, "results.json.tmp")
    with open(tmp, "w") as f:
        json.dump(result, f, indent=1, sort_keys=True)
    os.replace(tmp, os.path.join(ev, "results.json"))
    for cid, v in sorted(result["cells"].items()):
        print("%-44s %s %s" % (cid, v["status"], "; ".join(v["details"])[:300]))
    for q, v in sorted(result["questions"].items()):
        print("%-44s %s" % (q, v))
    bad = {n: v for n, v in result["named_tests"].items() if v != "PASS"}
    print("named tests: %d, not passed: %s" % (len(result["named_tests"]), bad or "none"))
    print("matrix exit %d" % result["exit"])
    return result["exit"]


# ---------------------------------------------------------------- offline


def cleanup_record_errors(ev, code):
    """Why the recorded run's terminal cleanup record does not support an
    offline verdict of `code` (empty when it does)."""
    path = os.path.join(ev, CLEANUP_RECORD)
    try:
        rec = load(path)
    except (OSError, ValueError):
        return ["no completed cleanup record (%s)" % CLEANUP_RECORD]
    errors = []
    if rec.get("completed") is not True:
        errors.append("cleanup not completed")
    if rec.get("host_state") != "unchanged":
        errors.append("host state %r" % rec.get("host_state"))
    for name, key in (("results.json", "results_sha256"),
                      ("host-state-before.txt", "before_sha256"),
                      ("host-state-after.txt", "after_sha256")):
        try:
            digest = sha256_file(os.path.join(ev, name))
        except OSError:
            digest = None
        if digest is None or digest != rec.get(key):
            errors.append("%s is not the one the cleanup record binds" % name)
    if rec.get("matrix_exit") != code:
        errors.append("recorded matrix exit %r, evaluated %d" % (rec.get("matrix_exit"), code))
    if rec.get("harness_exit") != code:
        errors.append("recorded harness exit %r, evaluated %d" % (rec.get("harness_exit"), code))
    return errors


def evaluate_only(args):
    manifest = load(args.scenarios)
    errors = validate(manifest)
    if errors:
        for e in errors:
            print("INVALID: " + e)
        return 3
    ev = args.evidence_dir
    try:
        old = load(os.path.join(ev, "results.json"))
    except (OSError, ValueError):
        print("INCOMPLETE: no results.json")
        return 3
    meta = old.get("meta", {})
    if meta.get("candidate") != args.candidate:
        print("INCOMPLETE: the record is of candidate %r" % meta.get("candidate"))
        return 3
    if identity_errors(meta.get("identity") or {}) or not meta.get("identity"):
        print("INCOMPLETE: the recorded harness identity does not match its candidate")
        return 3
    try:
        cells = load(os.path.join(ev, "lab-observations.json"))
        probe = load(os.path.join(ev, "probe", "answers.json"))
        with open(os.path.join(ev, "named-tests.log")) as f:
            named = parse_named(f.read(), set(manifest["named_tests"]["names"]))
    except (OSError, ValueError) as e:
        print("INCOMPLETE: %s" % e)
        return 3
    res = evaluate(manifest, cells, probe, named)
    code = res["exit"]
    for cid, v in sorted(res["cells"].items()):
        print("%-44s %s" % (cid, v["status"]))
    errs = cleanup_record_errors(ev, code)
    if errs:
        for e in errs:
            print("INCOMPLETE: " + e)
        return 3
    print("offline evaluation exit %d" % code)
    return code


def main(argv=None):
    ap = argparse.ArgumentParser()
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--validate", action="store_true")
    mode.add_argument("--run", action="store_true")
    mode.add_argument("--evaluate", action="store_true")
    ap.add_argument("--scenarios", required=True)
    ap.add_argument("--stage")
    ap.add_argument("--candidate")
    ap.add_argument("--base")
    ap.add_argument("--repo")
    ap.add_argument("--evidence-dir")
    ap.add_argument("--work-dir")
    a = ap.parse_args(argv)
    if a.validate:
        try:
            errors = validate(load(a.scenarios))
        except (OSError, ValueError) as e:
            errors = [str(e)]
        for e in errors:
            print("INVALID: " + e)
        if not errors:
            print("manifest valid: %d cells" % len(load(a.scenarios)["cells"]))
        return 3 if errors else 0
    if a.run:
        need = ("stage", "candidate", "base", "repo", "evidence_dir", "work_dir")
        if a.stage != "hints" or any(not getattr(a, k) for k in need):
            print("INVALID: --run needs --stage hints and every input")
            return 3
        return run(a)
    if not (a.candidate and a.repo and a.evidence_dir):
        print("INVALID: --evaluate needs --candidate, --repo and --evidence-dir")
        return 3
    return evaluate_only(a)


if __name__ == "__main__":
    sys.exit(main())
