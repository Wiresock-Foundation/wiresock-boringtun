#!/usr/bin/env python3
# Copyright (c) 2026 Vadim Smirnov (doing business as WireSock). All rights reserved.
# SPDX-License-Identifier: BSD-3-Clause
"""DPLPMTUD Task 6 integration matrix: validation, orchestration, verdicts.

    python3 tests/pmtu/task6_matrix.py --validate --scenarios tests/pmtu/task6_scenarios.json
    python3 tests/pmtu/task6_matrix.py --run --candidate FULL_SHA --base BASE_SHA \
        --repo REPO --scenarios FILE --evidence-dir ABS_DIR --platform linux --all
    python3 tests/pmtu/task6_matrix.py --evaluate --candidate FULL_SHA --repo REPO \
        --scenarios FILE --evidence-dir ABS_DIR

The manifest declares intent: rows, subcases, where each observation comes
from and which metrics it must carry, and the bounds they are held to. It
never declares an outcome; a key such as `expected_status` is refused. A
verdict comes only from observations: `T6OBS` lines printed by the
in-process Device tests, the real-kernel lab driver (`task6_lab.py`, its
packet facts decoded by `task6_pcap.py`), the exit status of retained lab
scripts and of exactly named accepted tests.

Exit status: 0 when every mandatory subcase of the selected initial Linux
scope passed, 1 when any observation proved a failure, 3 when coverage,
prerequisites or run input were missing or invalid. `--validate` alone exits
0 for a valid manifest and claims nothing about any network or platform.
A run with --only can never return 0 for the full matrix: unselected
mandatory subcases make it INCOMPLETE.
"""

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time

HARNESS_VERSION = "task6-matrix/1"
SCHEMA_VERSION = 1
REQUIRED_ROWS = ["T6-%02d" % i for i in range(1, 19)]
ROW_ID = re.compile(r"^T6-(0[1-9]|1[0-8])$")
SUB_ID = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,79}$")
STATUSES = ("PASS", "FAIL", "UNQUALIFIED", "UNAVAILABLE", "DEFERRED_TASK7", "INCOMPLETE")
METHODS = {
    "in_process",
    "real_kernel",
    "unit_reused",
    "lab_script",
    "harness_unit",
    "deferred",
    "platform",
    "derived",
}
PLATFORMS = {"linux", "windows", "macos"}
SURFACES = {"device", "cli", "ffi", "controller", "codec", "inner", "harness", "platform", "jni"}
POLICIES = {"disabled", "endpoint_preferred", "endpoint_required", "mixed", "n/a"}
OPS = {"==", "!=", "<=", ">=", "<", ">"}
FORBIDDEN_KEYS = {"expected_status", "status", "result", "verdict"}
LAB_SCENARIOS = {
    "converge",
    "drop_raise",
    "asymmetry",
    "ack_outage",
    "inner_feedback",
    "legacy_oracle",
    "transport_controls",
}
LAB_SCRIPTS = {
    "task4_socket_smoke",
    "task5_ffi_conformance",
    "awg_go_interop",
    "hp_interop",
    "awg31_interop",
    "awg_interop_poc",
}
# Which (method, source kind) pairs mean something. Anything else is an
# unsupported combination and refused at validation.
COMBINATIONS = {
    "in_process": {"cargo_test"},
    "real_kernel": {"lab", "lab_script"},
    "unit_reused": {"cargo_test_existing"},
    "lab_script": {"lab_script"},
    "harness_unit": {"python_unittest"},
    "deferred": {"deferred_task7"},
    "platform": {"unqualified"},
    "derived": {"derived"},
}
NEEDS_METRICS = {"cargo_test", "lab"}


class ManifestError(Exception):
    pass


# ---------------------------------------------------------------- validation


def load(path):
    with open(path, encoding="utf-8") as f:
        try:
            return json.load(f)
        except ValueError as e:
            raise ManifestError("not JSON: %s" % e)


def _forbidden(obj, where, errors):
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in FORBIDDEN_KEYS:
                errors.append("%s: '%s' is an outcome, not intent" % (where, k))
            _forbidden(v, "%s.%s" % (where, k), errors)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            _forbidden(v, "%s[%d]" % (where, i), errors)


def _validate_source(sub, where, errors):
    src = sub.get("source")
    if not isinstance(src, dict):
        errors.append("%s: no source" % where)
        return
    kind = src.get("kind")
    method = sub.get("method")
    if kind not in COMBINATIONS.get(method, set()):
        errors.append("%s: method %r cannot use source %r" % (where, method, kind))
        return
    need = {
        "cargo_test": ("test", "obs_row", "obs_subcase"),
        "cargo_test_existing": ("test",),
        "lab": ("scenario", "obs_subcase"),
        "lab_script": ("script",),
        "python_unittest": ("module",),
        "deferred_task7": ("reason",),
        "unqualified": ("reason",),
        "derived": ("from",),
    }[kind]
    for k in need:
        if not src.get(k):
            errors.append("%s: source %s is unbound (no %s)" % (where, kind, k))
    if kind in ("cargo_test", "cargo_test_existing") and \
            src.get("build", "mock") not in BUILDS:
        errors.append("%s: unknown build %r" % (where, src.get("build")))
    if kind == "cargo_test" and not str(src.get("test", "")).startswith("task6_"):
        errors.append("%s: new in-process scenarios are task6_ tests" % where)
    if kind == "cargo_test_existing" and "::" not in str(src.get("test", "")):
        errors.append("%s: an accepted test is named by its full path" % where)
    if kind == "lab" and src.get("scenario") not in LAB_SCENARIOS:
        errors.append("%s: unknown lab scenario %r" % (where, src.get("scenario")))
    if kind == "lab_script" and src.get("script") not in LAB_SCRIPTS:
        errors.append("%s: unknown lab script %r" % (where, src.get("script")))
    if kind in ("deferred_task7", "unqualified") and sub.get("mandatory"):
        errors.append("%s: a %s cell cannot be mandatory" % (where, kind))
    if kind == "derived":
        if not isinstance(src.get("from"), list) or not src["from"]:
            errors.append("%s: derived cells name what they derive from" % where)


def _validate_metrics(sub, where, errors):
    kind = (sub.get("source") or {}).get("kind")
    m = sub.get("metrics")
    if kind not in NEEDS_METRICS:
        if m not in (None, {}):
            errors.append("%s: metrics on a %s source are never observed" % (where, kind))
        return
    if not isinstance(m, dict) or not m.get("required") or not m.get("checks"):
        errors.append("%s: missing expected metrics" % where)
        return
    req = m["required"]
    if len(set(req)) != len(req):
        errors.append("%s: duplicate required metric" % where)
    for i, c in enumerate(m["checks"]):
        cw = "%s.checks[%d]" % (where, i)
        if not isinstance(c, dict):
            errors.append("%s: not an object" % cw)
            continue
        if c.get("metric") not in req:
            errors.append("%s: metric %r is not required" % (cw, c.get("metric")))
        if c.get("op") not in OPS:
            errors.append("%s: unknown op %r" % (cw, c.get("op")))
        has_value, has_ref = "value" in c, "ref" in c
        if has_value == has_ref:
            errors.append("%s: exactly one of value/ref" % cw)
        if has_ref and c["ref"] not in req:
            errors.append("%s: ref %r is not required" % (cw, c["ref"]))
        if "offset" in c and not has_ref:
            errors.append("%s: offset needs a ref" % cw)


def validate(manifest):
    """A list of problems; empty for a valid manifest."""
    errors = []
    if not isinstance(manifest, dict):
        return ["manifest is not an object"]
    if manifest.get("schema_version") != SCHEMA_VERSION:
        errors.append("schema_version must be %d" % SCHEMA_VERSION)
    _forbidden(manifest, "manifest", errors)
    plan = manifest.get("plan_rows")
    rows = manifest.get("rows")
    if not isinstance(plan, list) or not plan:
        errors.append("plan_rows missing")
        plan = []
    if not isinstance(rows, list) or not rows:
        errors.append("rows missing")
        rows = []
    row_ids = []
    for r in rows:
        rid = r.get("id") if isinstance(r, dict) else None
        if not isinstance(rid, str) or not ROW_ID.match(rid):
            errors.append("unknown row id %r" % (rid,))
            continue
        if rid in row_ids:
            errors.append("duplicate row id %s" % rid)
        row_ids.append(rid)
    for rid in REQUIRED_ROWS:
        if rid not in row_ids:
            errors.append("required row %s missing" % rid)
    plan_ids = []
    for p in plan:
        pid = p.get("id") if isinstance(p, dict) else None
        if not pid:
            errors.append("plan row without id")
            continue
        if pid in plan_ids:
            errors.append("duplicate plan row %s" % pid)
        plan_ids.append(pid)
        if not p.get("text"):
            errors.append("plan row %s has no text" % pid)
        targets = p.get("mapped_to")
        if not isinstance(targets, list) or not targets:
            errors.append("plan row %s is not mapped" % pid)
            continue
        for t in targets:
            if t != "DEFERRED_TASK7" and t not in REQUIRED_ROWS:
                errors.append("plan row %s maps to unknown %r" % (pid, t))
    for r in rows:
        if not isinstance(r, dict) or not isinstance(r.get("id"), str):
            continue
        where = r["id"]
        if not r.get("title"):
            errors.append("%s: no title" % where)
        for pid in r.get("plan_rows", []):
            if pid not in plan_ids:
                errors.append("%s: unknown plan row %s" % (where, pid))
        subs = r.get("subcases")
        if not isinstance(subs, list) or not subs:
            errors.append("%s: no subcases" % where)
            continue
        seen = set()
        for s in subs:
            sid = s.get("id") if isinstance(s, dict) else None
            sw = "%s/%s" % (where, sid)
            if not isinstance(sid, str) or not SUB_ID.match(sid):
                errors.append("%s: bad subcase id" % sw)
                continue
            if sid in seen:
                errors.append("%s: duplicate subcase" % sw)
            seen.add(sid)
            if s.get("method") not in METHODS:
                errors.append("%s: unknown method %r" % (sw, s.get("method")))
            if s.get("platform") not in PLATFORMS:
                errors.append("%s: unknown platform %r" % (sw, s.get("platform")))
            if s.get("surface") not in SURFACES:
                errors.append("%s: unknown surface %r" % (sw, s.get("surface")))
            if s.get("policy") not in POLICIES:
                errors.append("%s: unknown policy %r" % (sw, s.get("policy")))
            if not isinstance(s.get("mandatory"), bool):
                errors.append("%s: mandatory must be true or false" % sw)
            if s.get("method") in ("in_process", "real_kernel") and s.get("platform") != "linux":
                errors.append("%s: only Linux has a measured lab" % sw)
            if s.get("method") == "platform" and s.get("platform") == "linux":
                errors.append("%s: Linux cells are measured, not declared" % sw)
            seeds = (s.get("params") or {}).get("seeds")
            if seeds is not None and (
                not isinstance(seeds, list) or not seeds or not all(isinstance(x, int) for x in seeds)
            ):
                errors.append("%s: seeds must be a non-empty list of integers" % sw)
            if not s.get("evidence"):
                errors.append("%s: no evidence obligation" % sw)
            _validate_source(s, sw, errors)
            _validate_metrics(s, sw, errors)
        # Derived references must name existing cells.
    all_cells = {
        "%s/%s" % (r.get("id"), s.get("id"))
        for r in rows
        if isinstance(r, dict)
        for s in r.get("subcases", [])
        if isinstance(s, dict)
    }
    for r in rows:
        if not isinstance(r, dict):
            continue
        for s in r.get("subcases", []):
            src = (s or {}).get("source") or {}
            if src.get("kind") == "derived":
                for ref in src.get("from") or []:
                    if ref not in all_cells:
                        errors.append("%s/%s: derives from unknown %s" % (r.get("id"), s.get("id"), ref))
    return errors


def cells(manifest):
    for r in manifest["rows"]:
        for s in r["subcases"]:
            yield r, s


def select(manifest, only):
    """The selected (row, subcase) pairs; raises on an empty selection."""
    chosen = []
    for r, s in cells(manifest):
        if not only or r["id"] in only or "%s/%s" % (r["id"], s["id"]) in only:
            chosen.append((r, s))
    unknown = [o for o in (only or []) if not any(
        o == r["id"] or o == "%s/%s" % (r["id"], s["id"]) for r, s in cells(manifest))]
    if unknown:
        raise ManifestError("unknown selection: %s" % ", ".join(unknown))
    if not chosen:
        raise ManifestError("empty selection")
    return chosen


# ---------------------------------------------------------------- evaluation


def _num(v):
    if isinstance(v, bool) or v is None:
        return v
    if isinstance(v, (int, float)):
        return v
    try:
        return int(v)
    except (TypeError, ValueError):
        try:
            return float(v)
        except (TypeError, ValueError):
            return v


def _compare(a, op, b):
    a, b = _num(a), _num(b)
    try:
        return {
            "==": a == b,
            "!=": a != b,
            "<=": a <= b,
            ">=": a >= b,
            "<": a < b,
            ">": a > b,
        }[op]
    except TypeError:
        return False


def evaluate_checks(sub, obs):
    """(status, reason) for one observation against the subcase's metrics."""
    if obs is None:
        return "INCOMPLETE", "no observation"
    if obs.get("unavailable"):
        return "UNAVAILABLE", str(obs["unavailable"])
    if obs.get("incomplete"):
        return "INCOMPLETE", str(obs["incomplete"])
    m = sub["metrics"]
    missing = [k for k in m["required"] if k not in obs]
    failed = []
    for c in m["checks"]:
        if c["metric"] not in obs or ("ref" in c and c["ref"] not in obs):
            continue
        left = obs[c["metric"]]
        right = c["value"] if "value" in c else _num(obs[c["ref"]])
        if "offset" in c and isinstance(right, (int, float)):
            right = right + c["offset"]
        if not _compare(left, c["op"], right):
            failed.append("%s=%r %s %r" % (c["metric"], left, c["op"], right))
    # A check that fails on what was observed is a proven failure, even if
    # other metrics are missing; missing metrics alone are a coverage gap.
    if failed:
        return "FAIL", "; ".join(failed)
    if missing:
        return "INCOMPLETE", "missing metrics: %s" % ", ".join(missing)
    return "PASS", "all checks hold"


def source_outcome(run, name):
    """("PASS"|"FAIL"|"INCOMPLETE", reason) for one Rust source process.

    PASS only for a complete libtest summary of exactly one selected test
    that passed, with exit 0. An assertion failure in the source is an
    observed FAIL; everything else that is not a clean pass (missing run,
    foreign evidence, unresolved name, zero or several selected tests, a
    missing or truncated summary, a timeout, a signal, a nonzero exit
    without a failure summary) is INCOMPLETE coverage.
    """
    if run is None:
        return "INCOMPLETE", "test %s was not run" % name
    if run.get("foreign"):
        return "INCOMPLETE", "foreign or stale evidence: %s" % run["foreign"]
    if run.get("missing"):
        return "INCOMPLETE", run["missing"]
    if run.get("timed_out"):
        return "INCOMPLETE", "test %s timed out (exit %s)" % (name, run.get("exit"))
    passed, failed, exit_code = run.get("passed"), run.get("failed"), run.get("exit")
    if passed is None or failed is None:
        return "INCOMPLETE", "test %s printed no complete summary (exit %s)" % (name, exit_code)
    if failed >= 1:
        return "FAIL", "test %s failed (exit %s)" % (name, exit_code)
    if passed + failed != 1 or run.get("selected", 1) != 1:
        return "INCOMPLETE", "test %s selected %s tests" % (name, passed + failed)
    if exit_code != 0:
        return "INCOMPLETE", "test %s exited %s after its summary" % (name, exit_code)
    return "PASS", "source passed"


def observation(run, src):
    """(observation, duplicate-reason) for a cell: exactly one record with
    the cell's identity, or a refusal. Duplicates are refused whatever their
    order or content; nothing is chosen first or last."""
    matches = [o for o in run.get("obs", [])
               if o.get("row") == src["obs_row"] and o.get("subcase") == src["obs_subcase"]]
    if len(matches) > 1:
        return None, "duplicate observations (%d) for %s/%s" % (
            len(matches), src["obs_row"], src["obs_subcase"])
    return (matches[0] if matches else None), None


def evaluate_cell(row, sub, ctx, done):
    """One cell's result record. `ctx` holds collected observations;
    `done` the results already computed (for derived cells)."""
    src = sub["source"]
    kind = src["kind"]
    rec = {
        "row": row["id"],
        "subcase": sub["id"],
        "method": sub["method"],
        "surface": sub["surface"],
        "platform": sub["platform"],
        "policy": sub["policy"],
        "mandatory": sub["mandatory"],
        "source": src,
    }
    status, reason, obs = "INCOMPLETE", "not run", None
    if kind in ("cargo_test", "cargo_test_existing"):
        run = ctx.get("cargo", {}).get(src["test"])
        outcome, why = source_outcome(run, src["test"])
        if outcome != "PASS":
            # A source that failed, timed out, was signalled, selected
            # anything but exactly one test, or never completed its summary
            # cannot pass a cell, whatever it printed first. Its
            # observation, if any, is kept for the record only.
            status, reason = outcome, why
            if kind == "cargo_test" and run is not None:
                obs, dup = observation(run, src)
                if obs is not None:
                    rec["observation_checks"] = evaluate_checks(sub, obs)[0]
        elif kind == "cargo_test_existing":
            status, reason = "PASS", "accepted test passed"
        else:
            obs, dup = observation(run, src)
            if dup:
                status, reason, obs = "INCOMPLETE", dup, None
            else:
                status, reason = evaluate_checks(sub, obs)
    elif kind == "lab":
        obs = ctx.get("lab", {}).get("%s/%s" % (src["scenario"], src["obs_subcase"]))
        status, reason = evaluate_checks(sub, obs)
    elif kind == "lab_script":
        run = ctx.get("scripts", {}).get(src["script"])
        if run is None:
            reason = "script %s was not run" % src["script"]
        elif run.get("unavailable"):
            status, reason = "UNAVAILABLE", run["unavailable"]
        elif run.get("incomplete"):
            reason = run["incomplete"]
        elif run.get("exit") == 0:
            status, reason = "PASS", "script exit 0"
        elif run.get("exit") == 3:
            reason = "script reported missing prerequisites (exit 3)"
        else:
            status, reason = "FAIL", "script exit %s" % run.get("exit")
    elif kind == "python_unittest":
        run = ctx.get("python", {}).get(src["module"])
        if run is None:
            reason = "unit tests %s were not run" % src["module"]
        elif run.get("exit") == 0 and run.get("ran", 0) > 0:
            status, reason = "PASS", "%d unit tests passed" % run["ran"]
        elif run.get("ran", 0) == 0:
            reason = "no unit tests ran"
        else:
            status, reason = "FAIL", "unit tests failed (exit %s)" % run.get("exit")
    elif kind == "deferred_task7":
        status, reason = "DEFERRED_TASK7", src["reason"]
    elif kind == "unqualified":
        status, reason = "UNQUALIFIED", src["reason"]
    elif kind == "derived":
        parts = [done.get(ref) for ref in src["from"]]
        if any(p is None for p in parts):
            reason = "derived from cells that were not evaluated"
        elif any(p["status"] == "FAIL" for p in parts):
            status, reason = "FAIL", "a source cell failed"
        elif all(p["status"] == "PASS" for p in parts):
            status, reason = "PASS", "every source cell passed"
        else:
            reason = "a source cell is not PASS"
    rec.update(status=status, reason=reason)
    if obs is not None:
        rec["observation"] = obs
    return rec


def evaluate(manifest, ctx, selected):
    """Results for every cell (unselected cells are INCOMPLETE)."""
    chosen = {"%s/%s" % (r["id"], s["id"]) for r, s in selected}
    done = {}
    results = []
    ordered = sorted(cells(manifest), key=lambda rs: rs[1]["source"]["kind"] == "derived")
    for r, s in ordered:
        key = "%s/%s" % (r["id"], s["id"])
        if key in chosen:
            rec = evaluate_cell(r, s, ctx, done)
        else:
            rec = {
                "row": r["id"],
                "subcase": s["id"],
                "method": s["method"],
                "surface": s["surface"],
                "platform": s["platform"],
                "policy": s["policy"],
                "mandatory": s["mandatory"],
                "source": s["source"],
                "status": "INCOMPLETE",
                "reason": "not selected in this run",
            }
        done[key] = rec
        results.append(rec)
    order = {"%s/%s" % (r["id"], s["id"]): i for i, (r, s) in enumerate(cells(manifest))}
    results.sort(key=lambda x: order["%s/%s" % (x["row"], x["subcase"])])
    return results


def verdict(results, platform="linux", sources=None):
    """(overall, exit) for the initial scope on `platform`.

    `sources` maps each Rust source run to its record; a mandatory cell's
    failed source is a failure of the run even if no cell recorded it."""
    mandatory = [x for x in results if x["mandatory"] and x["platform"] == platform]
    if not mandatory:
        return "INCOMPLETE", 3
    source_states = set()
    for x in mandatory:
        name = (x.get("source") or {}).get("test")
        if sources is not None and name is not None:
            source_states.add(source_outcome(sources.get(name), name)[0])
    if any(x["status"] == "FAIL" for x in mandatory) or "FAIL" in source_states:
        return "FAIL", 1
    if all(x["status"] == "PASS" for x in mandatory) and source_states <= {"PASS"}:
        return "PASS", 0
    return "INCOMPLETE", 3


def row_status(results, row, platform):
    rs = [x for x in results if x["row"] == row and x["platform"] == platform]
    if not rs:
        return "UNQUALIFIED"
    st = [x["status"] for x in rs]
    if "FAIL" in st:
        return "FAIL"
    mand = [x["status"] for x in rs if x["mandatory"]]
    if mand and all(s == "PASS" for s in mand):
        return "PASS"
    if mand:
        return "INCOMPLETE"
    for s in ("UNQUALIFIED", "UNAVAILABLE", "DEFERRED_TASK7", "INCOMPLETE", "PASS"):
        if s in st:
            return s
    return "INCOMPLETE"


def platform_table(manifest, results):
    """Row x platform statuses. A platform with no measured cell is
    UNQUALIFIED, whatever Linux shows."""
    table = []
    for r in manifest["rows"]:
        table.append({
            "row": r["id"],
            "title": r["title"],
            "linux": row_status(results, r["id"], "linux"),
            "windows": row_status(results, r["id"], "windows"),
            "macos": row_status(results, r["id"], "macos"),
        })
    return table


def summary_markdown(meta, manifest, results, overall):
    lines = ["# DPLPMTUD Task 6 matrix", ""]
    for k in ("candidate", "candidate_tree", "base", "harness_version", "started", "finished", "platform"):
        if k in meta:
            lines.append("- %s: `%s`" % (k, meta[k]))
    lines += ["- initial Linux scope: **%s**" % overall, "",
              "Exit 0 covers only the mandatory Linux cells below; it is not a",
              "platform-support claim. Other platforms are listed as measured.", "",
              "| Row | Linux | Windows | macOS | Title |", "| --- | --- | --- | --- | --- |"]
    for t in platform_table(manifest, results):
        lines.append("| %s | %s | %s | %s | %s |" % (t["row"], t["linux"], t["windows"], t["macos"], t["title"]))
    lines += ["", "| Cell | Method | Mandatory | Status | Reason |", "| --- | --- | --- | --- | --- |"]
    for x in results:
        lines.append("| %s/%s | %s | %s | %s | %s |" % (
            x["row"], x["subcase"], x["method"], "yes" if x["mandatory"] else "no",
            x["status"], str(x["reason"]).replace("|", "/")))
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------- observation collection


OBS = re.compile(r"T6OBS (\{.*\})\s*$")
RESULT = re.compile(r"test result: (ok|FAILED)\. (\d+) passed; (\d+) failed")
RUNNING = re.compile(r"^running (\d+) tests?$", re.M)


def parse_test_output(text):
    """Observations and counts from one libtest run's output."""
    obs = []
    for line in text.splitlines():
        m = OBS.search(line)
        if m:
            try:
                obs.append(json.loads(m.group(1)))
            except ValueError:
                pass
    passed = failed = None
    results = list(RESULT.finditer(text))
    if len(results) == 1:
        passed, failed = int(results[0].group(2)), int(results[0].group(3))
    running = [int(m.group(1)) for m in RUNNING.finditer(text)]
    return {"obs": obs, "passed": passed, "failed": failed,
            "selected": running[0] if len(running) == 1 else None,
            "summaries": len(results)}


def list_tests(listing):
    """Test names from `<binary> --list` output (`name: test`, also with an
    annotation such as `name: test (ignored)`); benchmarks are not tests."""
    names = []
    for line in listing.splitlines():
        m = re.match(r"^(\S+): test(?: .*)?$", line.strip())
        if m:
            names.append(m.group(1))
    return names


def resolve_names(present, names):
    """Each required name mapped to exactly one listed test, or an error.
    Accepted tests are named by their full path and must match it exactly;
    new task6_ scenarios by their final path segment."""
    resolved, errors = {}, {}
    for name in names:
        if "::" in name:
            full = [p for p in present if p == name]
        else:
            full = [p for p in present if p == name or p.endswith("::" + name)]
        if len(full) == 1:
            resolved[name] = full[0]
        else:
            errors[name] = "selected %d tests named %s" % (len(full), name)
    return resolved, errors


def thread_states(pid):
    """Each thread's name, wait channel and kernel stack (Linux), for a
    process the watchdog is about to terminate."""
    out = []
    base = "/proc/%d/task" % pid
    if not os.path.isdir(base):
        return "(no /proc thread data)\n"
    for tid in sorted(os.listdir(base)):
        parts = []
        for name in ("comm", "wchan", "stack"):
            try:
                with open(os.path.join(base, tid, name)) as fh:
                    parts.append(fh.read().strip())
            except OSError as e:
                parts.append("(%s)" % e)
        out.append("== %s %s %s\n%s" % (tid, parts[0], parts[1], parts[2]))
    return "\n".join(out) + "\n"


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def run_cmd(cmd, log, cwd=None, env=None, timeout=None):
    started = time.time()
    with open(log, "w", encoding="utf-8", errors="replace") as f:
        f.write("$ %s\n" % " ".join(cmd))
        f.flush()
        p = subprocess.Popen(cmd, cwd=cwd, env=env, stdout=f, stderr=subprocess.STDOUT)
        try:
            code = p.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            code = 124
            f.write("\nTIMEOUT after %ss: thread states before the kill\n" % timeout)
            f.write(thread_states(p.pid))
            f.flush()
            p.kill()
            p.wait()
    with open(log, encoding="utf-8", errors="replace") as f:
        text = f.read()
    return code, text, time.time() - started


def git(repo, *args):
    """Read-only git on `repo`; a lab running as another user than the
    repository owner names it safe for this one command only."""
    return ["git", "-c", "safe.directory=" + os.path.abspath(repo), "-C", repo] + list(args)


def export_candidate(repo, candidate, dest):
    """An exact export of `candidate` with a byte audit of every blob."""
    os.makedirs(dest)
    tree = subprocess.run(git(repo, "rev-parse", candidate + "^{tree}"),
                          capture_output=True, text=True, check=True).stdout.strip()
    archive = subprocess.run(git(repo, "archive", "--format=tar", candidate),
                             capture_output=True, check=True).stdout
    subprocess.run(["tar", "-xm", "-C", dest], input=archive, check=True)
    listing = subprocess.run(git(repo, "ls-tree", "-r", candidate),
                             capture_output=True, text=True, check=True).stdout
    files, bad = 0, []
    for line in listing.splitlines():
        meta, path = line.split("\t", 1)
        mode, kind, blob = meta.split()
        if kind != "blob" or mode == "120000":
            continue
        with open(os.path.join(dest, path), "rb") as f:
            data = f.read()
        got = hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()
        files += 1
        if got != blob:
            bad.append(path)
    return {"tree": tree, "files": files, "mismatches": bad}


# The lib test binaries a source may name. The scenarios need `mock-instant`
# (frozen per-thread WireGuard time beside a manual PMTU clock); the native
# fixture tests need one real clock for both, so a build without it.
BUILDS = {
    "mock": "device,ffi-bindings,mock-instant",
    "native": "device",
}


def source_build(src):
    return src.get("build", "mock")


def build_tests(src, target, log, features=BUILDS["mock"]):
    """The lib test binary of `src`, rebuilt (never a fresh cached one)."""
    cmd = ["cargo", "+stable", "test", "--locked", "-p", "boringtun", "--lib",
           "--no-default-features", "--features", features,
           "--no-run", "--message-format=json"]
    env = dict(os.environ, CARGO_TARGET_DIR=target)
    code, text, _ = run_cmd(cmd, log, cwd=src, env=env, timeout=3600)
    exe, fresh = None, None
    for line in text.splitlines():
        if not line.startswith("{"):
            continue
        try:
            j = json.loads(line)
        except ValueError:
            continue
        if j.get("reason") == "compiler-artifact" and j.get("executable") and \
                j.get("target", {}).get("name") == "boringtun" and j.get("profile", {}).get("test"):
            exe, fresh = j["executable"], j.get("fresh")
    return code, exe, fresh


def preflight_names(exe, names):
    """(resolved, errors) for every required Rust name against the binary's
    own inventory, before anything expensive runs."""
    listing = subprocess.run([exe, "--list"], capture_output=True, text=True).stdout
    return resolve_names(list_tests(listing), names)


def run_tests(exe, resolved, outdir, timeout=7200):
    """Each exactly named test alone, single-threaded, with its output."""
    os.makedirs(outdir, exist_ok=True)
    runs = {}
    for name, full in sorted(resolved.items()):
        log = os.path.join(outdir, full.replace("::", "__") + ".log")
        code, text, secs = run_cmd([exe, full, "--exact", "--nocapture", "--test-threads=1"],
                                   log, timeout=timeout)
        r = parse_test_output(text)
        r.update(exit=code, seconds=round(secs, 1), log=log, full_name=full,
                 timed_out=code == 124)
        runs[name] = r
    return runs


def run_python_unittests(src, module, log):
    code, text, _ = run_cmd([sys.executable, "-B", "-m", "unittest", "discover", "-s", "tests",
                             "-p", module + ".py"], log, cwd=src, timeout=600)
    m = re.search(r"Ran (\d+) tests?", text)
    return {"exit": code, "ran": int(m.group(1)) if m else 0, "log": log}


# The files a qualification run executes or is judged by, and where the
# candidate holds them. The manifest is the file actually passed as
# --scenarios, compared with the candidate's committed manifest.
IDENTITY_FILES = ("task6_matrix.py", "task6_lab.py", "task6_pcap.py", "task6_matrix.sh")
CANDIDATE_MANIFEST = "tests/pmtu/task6_scenarios.json"
# Every entry a qualification identity record must hold, and the hashes
# each entry must carry.
IDENTITY_ENTRIES = IDENTITY_FILES + ("manifest",)
IDENTITY_HASHES = ("running_sha256", "candidate_sha256")
SHA256_HEX = re.compile(r"^[0-9a-f]{64}$")


def read_selected_manifest(path):
    """(manifest, None) for a readable, parseable --scenarios file, or
    (None, reason) when it is missing, unreadable or not JSON. A run or
    evaluation that cannot read its selected manifest is incomplete."""
    try:
        return load(path), None
    except (OSError, ManifestError) as e:
        return None, "the selected manifest %s cannot be read: %s" % (path, e)


def candidate_blob(repo, candidate, rel):
    """The committed bytes of `rel` in commit `candidate`, or None."""
    try:
        p = subprocess.run(git(repo, "cat-file", "blob", "%s:%s" % (candidate, rel)),
                           capture_output=True)
    except OSError:
        return None
    return p.stdout if p.returncode == 0 else None


def _running_sha256(path):
    """(sha256, None) of a readable file, or (None, why it is unavailable)."""
    if not os.path.isfile(path):
        return None, "running file %s is missing" % path
    try:
        return sha256_file(path), None
    except OSError as e:
        return None, "running file %s cannot be read: %s" % (path, e)


def verify_identity(here, scenarios, repo, candidate):
    """(identity, errors): each running harness file in `here` and the
    selected manifest `scenarios`, against the candidate's committed bytes
    read from `repo`. Any missing or unequal identity is an error; equal
    bytes at another path are fine."""
    ident = {"candidate": candidate, "files": {}}
    errors = []
    pairs = [(n, os.path.join(here, n), "tests/pmtu/" + n) for n in IDENTITY_FILES]
    pairs.append(("manifest", os.path.abspath(scenarios), CANDIDATE_MANIFEST))
    for name, running, rel in pairs:
        mine, unavailable = _running_sha256(running)
        blob = candidate_blob(repo, candidate, rel)
        theirs = hashlib.sha256(blob).hexdigest() if blob is not None else None
        ident["files"][name] = {"running_path": running, "running_sha256": mine,
                                "candidate_path": rel, "candidate_sha256": theirs}
        if mine is None:
            errors.append("%s: %s" % (name, unavailable))
        elif theirs is None:
            errors.append("%s: %s is absent from candidate %s" % (name, rel, candidate))
        elif mine != theirs:
            errors.append("%s: %s (sha256 %s) differs from the candidate's %s (sha256 %s)"
                          % (name, running, mine, rel, theirs))
    ident["verified"] = not errors
    return ident, errors


def harness_identity(here, src):
    ident = {}
    for name in ("task6_matrix.py", "task6_lab.py", "task6_pcap.py", "task6_matrix.sh",
                 "task6_scenarios.json"):
        mine = os.path.join(here, name)
        theirs = os.path.join(src, "tests", "pmtu", name) if src else None
        ident[name] = {
            "running_sha256": sha256_file(mine) if os.path.exists(mine) else None,
            "candidate_sha256": sha256_file(theirs) if theirs and os.path.exists(theirs) else None,
        }
    return ident


def run(args):
    here = os.path.dirname(os.path.abspath(__file__))
    manifest, unreadable = read_selected_manifest(args.scenarios)
    if unreadable:
        print("INCOMPLETE:", unreadable)
        print("INCOMPLETE: nothing was exported, built or run")
        return 3
    errors = validate(manifest)
    if errors:
        for e in errors:
            print("INVALID:", e)
        return 3
    try:
        selected = select(manifest, args.only)
    except ManifestError as e:
        print("INVALID:", e)
        return 3
    ev = args.evidence_dir
    if not os.path.isabs(ev):
        print("INVALID: --evidence-dir must be absolute")
        return 3
    # Only the lab wrapper's own preflight files may precede a run.
    wrapper = {"harness.log", "environment.txt", "host-state-before.txt"}
    if os.path.exists(ev) and set(os.listdir(ev)) - wrapper:
        print("INVALID: evidence directory exists and is not empty (no stale evidence reuse)")
        return 3
    os.makedirs(ev, exist_ok=True)
    if not re.match(r"^[0-9a-f]{40}$", args.candidate or ""):
        print("INVALID: --candidate must be a full commit SHA")
        return 3
    # Identity preflight, before any export, build or lab scenario: the
    # running harness and the selected manifest must be the candidate's.
    identity, id_errors = verify_identity(here, args.scenarios, args.repo, args.candidate)
    if id_errors:
        with open(os.path.join(ev, "run-meta.json"), "w") as f:
            json.dump({"harness_version": HARNESS_VERSION, "candidate": args.candidate,
                       "identity": identity, "refused": id_errors}, f, indent=1)
        for e in id_errors:
            print("INCOMPLETE: identity:", e)
        print("INCOMPLETE: the running harness or manifest is not the candidate's; "
              "nothing was built or run")
        return 3
    meta = {
        "harness_version": HARNESS_VERSION,
        "candidate": args.candidate,
        "identity": identity,
        "base": args.base,
        "platform": args.platform,
        "started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "selection": args.only or "all",
        "uname": " ".join(os.uname()) if hasattr(os, "uname") else sys.platform,
        "python": sys.version.split()[0],
    }
    ctx = {"cargo": {}, "lab": {}, "scripts": {}, "python": {}}
    # Exports and build trees go to the work directory (local disk); logs,
    # captures and results to the evidence directory.
    work = args.work_dir or ev
    if not os.path.isabs(work):
        print("INVALID: --work-dir must be absolute")
        return 3
    if os.path.exists(os.path.join(work, "src")):
        print("INVALID: %s already holds an export (no stale tree reuse)" % work)
        return 3
    os.makedirs(work, exist_ok=True)
    args.work_dir = work
    meta["work_dir"] = work
    src = os.path.join(work, "src")
    audit = export_candidate(args.repo, args.candidate, src)
    meta["candidate_tree"] = audit["tree"]
    meta["byte_audit"] = {"files": audit["files"], "mismatches": audit["mismatches"]}
    meta["harness"] = harness_identity(here, src)
    for tool in (["rustc", "+stable", "--version"], ["cargo", "+stable", "--version"]):
        meta[tool[0]] = subprocess.run(tool, capture_output=True, text=True).stdout.strip()
    with open(os.path.join(ev, "run-meta.json"), "w") as f:
        json.dump(meta, f, indent=1)
    if audit["mismatches"]:
        print("INCOMPLETE: byte audit mismatches", audit["mismatches"][:5])
        return 3
    kinds = {s["source"]["kind"] for _, s in selected}
    by_build = {}
    for _, s in selected:
        if s["source"]["kind"] in ("cargo_test", "cargo_test_existing"):
            by_build.setdefault(source_build(s["source"]), set()).add(s["source"]["test"])
    # Every binary is built and every name resolved before any test runs.
    meta["test_binaries"], meta["name_preflight"], ready = {}, {}, {}
    for build in sorted(by_build):
        tests = sorted(by_build[build])
        code, exe, fresh = build_tests(src, os.path.join(work, "target-" + build),
                                       os.path.join(ev, "build-%s.log" % build), BUILDS[build])
        meta["test_binaries"][build] = {
            "features": BUILDS[build], "exit": code, "path": exe, "fresh": fresh,
            "sha256": sha256_file(exe) if exe and os.path.exists(exe) else None}
        if code != 0 or not exe or fresh:
            print("INCOMPLETE: %s test build failed or reused a fresh artifact" % build, code, fresh)
            for name in tests:
                ctx["cargo"][name] = {"missing": "%s build failed" % build}
            continue
        resolved, errors = preflight_names(exe, tests)
        meta["name_preflight"][build] = {"resolved": resolved, "errors": errors}
        if errors:
            # A required source that does not resolve to exactly one test
            # makes the run incomplete before any long execution.
            print("INCOMPLETE: unresolved %s test names:" % build, json.dumps(errors))
            for name, why in errors.items():
                ctx["cargo"][name] = {"missing": why}
        else:
            ready[build] = (exe, resolved)
    if any(build not in ready for build in by_build):
        kinds = set()
    else:
        for build, (exe, resolved) in sorted(ready.items()):
            ctx["cargo"].update(run_tests(exe, resolved, os.path.join(ev, "cargo-" + build)))
    if "python_unittest" in kinds:
        for _, s in selected:
            if s["source"]["kind"] == "python_unittest":
                mod = s["source"]["module"]
                ctx["python"][mod] = run_python_unittests(src, mod, os.path.join(ev, mod + ".log"))
    if "lab" in kinds or "lab_script" in kinds:
        if args.platform != "linux" or not hasattr(os, "geteuid") or os.geteuid() != 0:
            print("lab cells need the Linux lab as root; they stay INCOMPLETE")
        else:
            sys.path.insert(0, here)
            import task6_lab
            lab = task6_lab.Lab(ev, src, args)
            try:
                ctx["lab"] = lab.run_scenarios(sorted({s["source"]["scenario"] for _, s in selected
                                                       if s["source"]["kind"] == "lab"}))
                ctx["scripts"] = lab.run_scripts(sorted({s["source"]["script"] for _, s in selected
                                                         if s["source"]["kind"] == "lab_script"}))
            finally:
                lab.cleanup()
            meta["lab"] = lab.meta
    results = evaluate(manifest, ctx, selected)
    overall, code = verdict(results, args.platform, ctx["cargo"])
    meta["finished"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    meta["overall"] = overall
    out = {"meta": meta, "results": results, "platforms": platform_table(manifest, results),
           "sources": ctx["cargo"]}
    with open(os.path.join(ev, "results.json"), "w") as f:
        json.dump(out, f, indent=1)
    with open(os.path.join(ev, "summary.md"), "w") as f:
        f.write(summary_markdown(meta, manifest, results, overall))
    counts = {}
    for x in results:
        counts[x["status"]] = counts.get(x["status"], 0) + 1
    print("cells:", json.dumps(counts, sort_keys=True))
    print("initial Linux scope:", overall)
    return code


def recorded_identity_errors(meta, live):
    """Why a finished run's recorded identity does not bind it to the
    candidate bytes in `live` (from `verify_identity`); empty if it does."""
    errors = []
    # The canonical record must stand on its own: a mapping, `verified`
    # exactly the JSON boolean true, its own candidate, and all five
    # entries, each a mapping whose two hashes equal the candidate blob's
    # hash retrieved now. Nothing else may fill a gap in it.
    rec = meta.get("identity")
    files = {}
    if not isinstance(rec, dict):
        errors.append("the run recorded no verified identity mapping (identity is %s)"
                      % _kind(rec, "absent", "identity" in meta))
    else:
        if rec.get("verified") is not True:
            errors.append("the run recorded no verified identity: identity.verified is %s, "
                          "not the boolean true"
                          % _kind(rec.get("verified"), "absent", "verified" in rec))
        if rec.get("candidate") != live["candidate"]:
            errors.append("the recorded identity is for candidate %s, not %s"
                          % (_kind(rec.get("candidate"), "absent", "candidate" in rec),
                             live["candidate"]))
        if isinstance(rec.get("files"), dict):
            files = rec["files"]
        else:
            errors.append("identity.files is %s, not a mapping of the five identity entries"
                          % _kind(rec.get("files"), "absent", "files" in rec))
    for name in IDENTITY_ENTRIES:
        want = live["files"].get(name, {}).get("candidate_sha256")
        if name not in files:
            errors.append("%s: the run recorded no identity entry" % name)
            continue
        got = files[name]
        if not isinstance(got, dict):
            errors.append("%s: the recorded identity entry is %s, not a mapping"
                          % (name, _kind(got)))
            continue
        for field in IDENTITY_HASHES:
            value = got.get(field)
            if field not in got or not isinstance(value, str) or not SHA256_HEX.match(value):
                errors.append("%s: the recorded %s is %s, not a sha256"
                              % (name, field, _kind(value, "absent", field in got)))
            elif value != want:
                errors.append("%s: the run recorded %s %s, the candidate holds %s"
                              % (name, field, value, want or "(no blob)"))
    # The export audit's own record of the same code files, if the run kept
    # one, must agree as well; it never replaces the canonical record (its
    # manifest entry hashes the file beside the runner, not the one
    # selected). Its absence is not an error and rescues nothing.
    if "harness" in meta:
        harness = meta["harness"]
        if not isinstance(harness, dict):
            errors.append("the run's harness record is %s, not a mapping" % _kind(harness))
            harness = {}
        for name in IDENTITY_FILES:
            if name not in harness:
                continue
            h = harness[name]
            want = live["files"].get(name, {}).get("candidate_sha256")
            if not isinstance(h, dict):
                errors.append("%s: the run's harness record entry is %s, not a mapping"
                              % (name, _kind(h)))
                continue
            for field in IDENTITY_HASHES:
                if h.get(field) != want:
                    errors.append("%s: the run's harness record shows %s %s, the candidate "
                                  "holds %s" % (name, field,
                                                _kind(h.get(field), "absent", field in h),
                                                want or "(no blob)"))
    return errors


def _kind(value, absent="absent", present=True):
    """A short description of a recorded value for a refusal reason."""
    if not present:
        return absent
    if value is None:
        return "null"
    if isinstance(value, str):
        return "the string %s" % json.dumps(value[:80])
    if isinstance(value, bool):
        return "the boolean %s" % ("true" if value else "false")
    if isinstance(value, (int, float)):
        return "the number %s" % value
    if isinstance(value, dict):
        return "a mapping" if value else "an empty mapping"
    if isinstance(value, list):
        return "a list" if value else "an empty list"
    return "a %s" % type(value).__name__


def _shown(value, present=True):
    """A recorded or manifest value as JSON, shortened, for a refusal reason."""
    if not present:
        return "absent"
    text = json.dumps(value, sort_keys=True)
    return text if len(text) <= 120 else text[:117] + "..."


def _same_json(a, b):
    """Whether two JSON values are equal; 1 is never true, nor 1.0 an integer."""
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        return a.keys() == b.keys() and all(_same_json(a[k], b[k]) for k in a)
    if isinstance(a, list):
        return len(a) == len(b) and all(_same_json(x, y) for x, y in zip(a, b))
    return a == b


# The status a cell that is declared, not measured, is recorded with; no
# measured cell can carry either. Any cell left out of a selection is
# INCOMPLETE.
DECLARED_STATUS = {"deferred_task7": "DEFERRED_TASK7", "unqualified": "UNQUALIFIED"}
# The fields of a recorded Rust source run that `source_outcome` reads.
SOURCE_TEXTS = ("foreign", "missing")
SOURCE_COUNTS = ("passed", "failed", "selected", "exit")


def _cell_record_errors(rec, sub):
    """Why one recorded result does not carry the classification the
    manifest gives its cell `sub`, or a status and a reason the verdict and
    the summary can use."""
    errors = []
    for field in ("method", "surface", "platform", "policy"):
        got = rec.get(field)
        if not isinstance(got, str):
            errors.append("%s is %s, not a string" % (field, _kind(got, "absent", field in rec)))
        elif got != sub[field]:
            errors.append("%s is %s, the manifest says %s"
                          % (field, _shown(got), _shown(sub[field])))
    got = rec.get("mandatory")
    if not isinstance(got, bool):
        errors.append("mandatory is %s, not a boolean"
                      % _kind(got, "absent", "mandatory" in rec))
    elif got != sub["mandatory"]:
        errors.append("mandatory is %s, the manifest says %s"
                      % (_shown(got), _shown(sub["mandatory"])))
    # The manifest names the source a cell is bound to; a record that names
    # another, or none, cannot move or hide what its source showed.
    got, want = rec.get("source"), sub["source"]
    if not isinstance(got, dict):
        errors.append("source is %s, not a record" % _kind(got, "absent", "source" in rec))
    else:
        for k in sorted(set(got) | set(want)):
            if k not in got or k not in want or not _same_json(got[k], want[k]):
                errors.append("source.%s is %s, the manifest says %s"
                              % (k, _shown(got.get(k), k in got), _shown(want.get(k), k in want)))
    status, kind = rec.get("status"), want["kind"]
    if not isinstance(status, str) or status not in STATUSES:
        errors.append("status is %s, not one of %s"
                      % (_kind(status, "absent", "status" in rec), ", ".join(STATUSES)))
    elif (status not in (DECLARED_STATUS[kind], "INCOMPLETE") if kind in DECLARED_STATUS
          else status in DECLARED_STATUS.values()):
        errors.append("status %s is not one a %s cell can have" % (status, kind))
    reason = rec.get("reason")
    if not isinstance(reason, str) or not reason.strip():
        errors.append("reason is %s, not a stated reason"
                      % _kind(reason, "absent", "reason" in rec))
    return errors


def source_record_errors(manifest, old):
    """Why the recorded Rust source runs cannot be read by `source_outcome`.

    Only shape and types are judged. A source the manifest names and the
    record lacks is not an error here: it stays missing evidence, which the
    verdict counts as INCOMPLETE. Nothing is supplied in its place."""
    sources = old.get("sources")
    if not isinstance(sources, dict):
        return ["sources is %s, not a mapping of Rust test names to their run records"
                % _kind(sources, "absent", "sources" in old)]
    errors = []
    for name in sorted({s["source"]["test"] for _, s in cells(manifest) if "test" in s["source"]}):
        if name not in sources:
            continue
        run, where = sources[name], "sources[%s]" % name
        if not isinstance(run, dict):
            errors.append("%s is %s, not a run record" % (where, _kind(run)))
            continue
        for field in SOURCE_TEXTS:
            if run.get(field) is not None and not isinstance(run[field], str):
                errors.append("%s: %s is %s, not a string" % (where, field, _kind(run[field])))
        if "timed_out" in run and not isinstance(run["timed_out"], bool):
            errors.append("%s: timed_out is %s, not a boolean" % (where, _kind(run["timed_out"])))
        for field in SOURCE_COUNTS:
            if run.get(field) is not None and type(run[field]) is not int:
                errors.append("%s: %s is %s, not an integer" % (where, field, _kind(run[field])))
    return errors


def recorded_result_errors(manifest, old):
    """Why a finished run's record is not exactly one usable result for
    every cell of the selected manifest; empty if it is.

    The manifest, already validated and bound to the candidate, is the
    authority: it gives the set of (row, subcase) identities and each
    cell's method, surface, platform, policy, mandatory flag and source.
    The record's order is free. A missing, repeated or unknown identity, a
    classification that differs, an unusable status or reason and a
    malformed source record are each named. Nothing is deduplicated, chosen
    first or last, coerced or filled in, and what the recorded observations
    themselves say is not judged here."""
    errors = []
    platform = old["meta"].get("platform", "linux")
    if not isinstance(platform, str) or platform not in PLATFORMS:
        errors.append("meta.platform is %s, not one of %s"
                      % (_kind(platform), ", ".join(sorted(PLATFORMS))))
    expected = {(r["id"], s["id"]): s for r, s in cells(manifest)}
    found = {}
    for i, rec in enumerate(old["results"]):
        where = "results[%d]" % i
        if not isinstance(rec, dict):
            errors.append("%s is %s, not a result record" % (where, _kind(rec)))
            continue
        untyped = [f for f in ("row", "subcase") if not isinstance(rec.get(f), str)]
        for f in untyped:
            errors.append("%s: %s is %s, not a string"
                          % (where, f, _kind(rec.get(f), "absent", f in rec)))
        if untyped:
            continue
        key = (rec["row"], rec["subcase"])
        if key not in expected:
            errors.append("%s: %s/%s is not a cell of the selected manifest"
                          % (where, _shown(key[0]), _shown(key[1])))
            continue
        found.setdefault(key, []).append(i)
        errors += ["%s/%s (%s): %s" % (key[0], key[1], where, e)
                   for e in _cell_record_errors(rec, expected[key])]
    for key in expected:
        at = found.get(key, [])
        if not at:
            errors.append("%s/%s: no recorded result for this manifest cell" % key)
        elif len(at) > 1:
            errors.append("%s/%s: %d recorded results (%s) for one manifest cell"
                          % (key[0], key[1], len(at), ", ".join("results[%d]" % i for i in at)))
    return errors + source_record_errors(manifest, old)


def unrecorded_sources(manifest, sources, platform):
    """{test: first cell} for each Rust source of a mandatory `platform`
    cell that the record holds no run for."""
    absent = {}
    for r, s in cells(manifest):
        name = s["source"].get("test")
        if name is not None and s["mandatory"] and s["platform"] == platform \
                and name not in sources:
            absent.setdefault(name, "%s/%s" % (r["id"], s["id"]))
    return absent


def candidate_tree(repo, candidate):
    """(tree, None) of commit `candidate` in `repo`, the tree empty when
    Git does not know the commit; (None, why) when Git cannot be launched."""
    try:
        p = subprocess.run(git(repo, "rev-parse", candidate + "^{tree}"),
                           capture_output=True, text=True)
    except OSError as e:
        return None, "git cannot be launched to read candidate %s from %s: %s" % (
            candidate, repo, e)
    return p.stdout.strip(), None


# The wrapper's record of a completed final host check: written by
# task6_matrix.sh after cleanup and the after snapshot, bound to the run's
# results by hash. A run interrupted before that point has none.
CLEANUP_RECORD = "final-cleanup.json"


def cleanup_record_errors(ev, code=None):
    """Why `ev` holds no completed, successful final host check of this very
    run ([] when it does): the wrapper's record, its binding to this run's
    results.json, both snapshot files, their recorded hashes, and that they
    are equal -- recomputed here, never taken on trust. With `code`, the
    exit the recorded cells give, the run's terminal exits must also be
    present, normal and consistent (`terminal_exit_errors`)."""
    def digest(name):
        try:
            with open(os.path.join(ev, name), "rb") as f:
                return hashlib.sha256(f.read()).hexdigest()
        except OSError:
            return None
    path = os.path.join(ev, CLEANUP_RECORD)
    try:
        with open(path, encoding="utf-8") as f:
            rec = json.load(f)
    except FileNotFoundError:
        return ["no completed final host cleanup check is recorded (%s is absent): a run "
                "interrupted before its cleanup finished, or evidence older than this check, "
                "proves nothing about the host it ran on" % CLEANUP_RECORD]
    except (OSError, ValueError) as e:
        return ["the final host cleanup record %s cannot be read: %s" % (path, e)]
    if not isinstance(rec, dict) or rec.get("schema") != 1:
        return ["the final host cleanup record %s is not a schema-1 record" % path]
    errors = []
    if rec.get("completed") is not True:
        errors.append("the final host cleanup check did not complete")
    results = digest("results.json")
    if rec.get("results_sha256") != results:
        errors.append("the cleanup record is not this run's: it names results %s, the evidence "
                      "holds %s" % (rec.get("results_sha256"), results))
    before, after = digest("host-state-before.txt"), digest("host-state-after.txt")
    if before is None or after is None:
        errors.append("a host snapshot (host-state-before.txt, host-state-after.txt) is missing")
    else:
        if rec.get("before_sha256") != before or rec.get("after_sha256") != after:
            errors.append("the recorded snapshot hashes are not those of the snapshot files")
        if before != after:
            errors.append("the host state changed during the run (the before and after "
                          "snapshots differ)")
    if rec.get("host_state") != "unchanged":
        errors.append("the wrapper's final host verdict is %r, not 'unchanged'"
                      % rec.get("host_state"))
    if code is not None:
        errors += terminal_exit_errors(rec, code)
    return errors


def terminal_exit_errors(rec, code):
    """Why the run's recorded terminal exits are not those of a completed run
    whose cells give exit `code` ([] when they are): the matrix's own exit
    and the wrapper's final exit must both be recorded integers; the matrix
    must have ended normally (0, 1 or 3) and with the verdict its recorded
    cells give -- a run that wrote its cells and then failed (a summary it
    could not write, a crash, a signal) did not complete; and the wrapper's
    exit must be the matrix's, or 3 for a changed host."""
    m, h = rec.get("matrix_exit"), rec.get("harness_exit")
    if not all(isinstance(x, int) and not isinstance(x, bool) for x in (m, h)):
        return ["the record holds no valid matrix and harness exits (%r, %r): unsupported or "
                "older terminal evidence" % (m, h)]
    errors = []
    if m not in (0, 1, 3):
        errors.append("the matrix did not end normally (exit %d)" % m)
    elif m != code:
        errors.append("the matrix exit %d contradicts the verdict of the cells it recorded "
                      "(exit %d): it did not complete as recorded" % (m, code))
    expected = m if rec.get("host_state") == "unchanged" else 3
    if h != expected:
        errors.append("the recorded exits disagree: matrix %d, harness %d (expected %d)"
                      % (m, h, expected))
    return errors


def evaluate_only(args):
    """Re-evaluate a finished run's recorded observations (no new runs).

    Qualification re-evaluation: the running evaluator and the selected
    manifest must be the candidate's committed bytes (read from --repo), and
    the run must have recorded a verified identity of those same bytes, its
    candidate and candidate tree. The record must then hold exactly one
    usable result for every cell of that manifest, classified as the
    manifest classifies it. Otherwise exit 3 with the reason.

    A full PASS also needs the wrapper's completed final host check of this
    same run with terminal exits consistent with the recorded cells
    (`cleanup_record_errors`, `terminal_exit_errors`): both exits 0 and a
    passing verdict. Without it -- an interrupted or abnormally ended run,
    contradictory or missing exits, a changed host, older evidence -- the
    evaluation is INCOMPLETE (3) and no PASS is printed. A proven cell
    failure stays 1 when the record shows that same failed run (exits 1, 1)."""
    manifest, unreadable = read_selected_manifest(args.scenarios)
    if unreadable:
        print("INCOMPLETE:", unreadable)
        print("INCOMPLETE: not a qualification evaluation of this candidate")
        return 3
    errors = validate(manifest)
    if errors:
        for e in errors:
            print("INVALID:", e)
        return 3
    path = os.path.join(args.evidence_dir, "results.json")
    try:
        with open(path, encoding="utf-8") as f:
            old = json.load(f)
    except (OSError, ValueError) as e:
        print("INCOMPLETE: the run's results %s cannot be read: %s" % (path, e))
        print("INCOMPLETE: not a qualification evaluation of this candidate")
        return 3
    if not isinstance(old, dict) or not isinstance(old.get("meta"), dict) or \
            not isinstance(old.get("results"), list):
        print("INCOMPLETE: the run's results %s are not a record with meta and results" % path)
        print("INCOMPLETE: not a qualification evaluation of this candidate")
        return 3
    if old["meta"].get("candidate") != args.candidate:
        print("INVALID: foreign evidence (candidate %s)" % old["meta"].get("candidate"))
        return 3
    # Without a Git that can be launched nothing of the candidate can be
    # read; say so once instead of failing each lookup that follows.
    tree, no_git = candidate_tree(args.repo, args.candidate)
    if no_git:
        print("INCOMPLETE: identity:", no_git)
        print("INCOMPLETE: not a qualification evaluation of this candidate")
        return 3
    here = os.path.dirname(os.path.abspath(__file__))
    live, id_errors = verify_identity(here, args.scenarios, args.repo, args.candidate)
    id_errors += recorded_identity_errors(old["meta"], live)
    if not tree or old["meta"].get("candidate_tree") != tree:
        id_errors.append("the run's candidate tree %s is not the candidate's %s"
                         % (old["meta"].get("candidate_tree"), tree or "(unknown)"))
    if id_errors:
        for e in id_errors:
            print("INCOMPLETE: identity:", e)
        print("INCOMPLETE: not a qualification evaluation of this candidate")
        return 3
    # The recorded inventory and classification, against the manifest, before
    # any verdict or summary is derived from them.
    problems = recorded_result_errors(manifest, old)
    if problems:
        for e in problems:
            print("INCOMPLETE: results:", e)
        print("INCOMPLETE: the record is not exactly one usable result for each of the "
              "%d cells of the selected manifest" % sum(1 for _ in cells(manifest)))
        print("INCOMPLETE: not a qualification evaluation of this candidate")
        return 3
    platform, sources = old["meta"].get("platform", "linux"), old["sources"]
    overall, code = verdict(old["results"], platform, sources)
    if overall == "INCOMPLETE":
        for name, where in sorted(unrecorded_sources(manifest, sources, platform).items()):
            print("INCOMPLETE: sources: no run is recorded for %s, the source of mandatory "
                  "cell %s" % (name, where))
    cleanup = cleanup_record_errors(args.evidence_dir, code)
    if cleanup:
        for e in cleanup:
            print("INCOMPLETE: cleanup:", e)
        print("INCOMPLETE: the cells' verdict was %s; without a completed, successful final "
              "host check of this run it qualifies nothing" % overall)
        print(summary_markdown(old["meta"], manifest, old["results"], "INCOMPLETE"))
        return 3
    print(summary_markdown(old["meta"], manifest, old["results"], overall))
    return code


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--validate", action="store_true")
    mode.add_argument("--run", action="store_true")
    mode.add_argument("--evaluate", action="store_true")
    ap.add_argument("--scenarios", required=True)
    ap.add_argument("--candidate")
    ap.add_argument("--base")
    ap.add_argument("--repo")
    ap.add_argument("--evidence-dir")
    ap.add_argument("--work-dir", help="absolute local directory for exports and build trees")
    ap.add_argument("--platform", default="linux", choices=sorted(PLATFORMS))
    sel = ap.add_mutually_exclusive_group()
    sel.add_argument("--all", action="store_true")
    sel.add_argument("--only", action="append")
    ap.add_argument("--awg-go")
    ap.add_argument("--awg31-go")
    ap.add_argument("--old-ref", default="ea0f5f85946ed69fcb0ad2f4dadfb46a672e1c0d")
    ap.add_argument("--tag", default="t6m%d" % os.getpid())
    args = ap.parse_args(argv)
    if args.validate:
        try:
            errors = validate(load(args.scenarios))
        except (OSError, ManifestError) as e:
            print("INVALID:", e)
            return 3
        for e in errors:
            print("INVALID:", e)
        if errors:
            return 3
        m = load(args.scenarios)
        n = sum(1 for _ in cells(m))
        print("valid: schema %d, %d rows, %d cells, %d plan rows (no run, no network or "
              "platform claim)" % (m["schema_version"], len(m["rows"]), n, len(m["plan_rows"])))
        return 0
    for need in ("candidate", "evidence_dir"):
        if not getattr(args, need):
            print("INVALID: --%s is required" % need.replace("_", "-"))
            return 3
    if args.evaluate:
        if not args.repo:
            print("INVALID: --evaluate needs --repo to verify the candidate's bytes")
            return 3
        return evaluate_only(args)
    if not args.repo or not (args.all or args.only):
        print("INVALID: --run needs --repo and --all or --only")
        return 3
    try:
        return run(args)
    except (ManifestError, subprocess.CalledProcessError) as e:
        print("INCOMPLETE:", e)
        return 3


if __name__ == "__main__":
    sys.exit(main())
